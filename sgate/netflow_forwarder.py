import socket
import struct
import sys
import time
import datetime

LISTEN_IP = "127.0.0.1"
LISTEN_PORT = 2055
DEST_IP = "10.0.12.30"
DEST_PORT = 12055

# IANA IPFIX Information Element registry (subset shared with NetFlow v9 field IDs 1-127)
IE_NAMES = {
    1: "bytes", 2: "packets", 4: "protocol", 5: "tos", 6: "tcp_flags",
    7: "src_port", 8: "src_ip", 9: "src_mask", 10: "input_if",
    11: "dst_port", 12: "dst_ip", 13: "dst_mask", 14: "output_if",
    15: "next_hop", 16: "src_as", 17: "dst_as",
    21: "last_switched", 22: "first_switched",
    27: "src_ipv6", 28: "dst_ipv6", 29: "src_ipv6_mask", 30: "dst_ipv6_mask",
    32: "icmp_type", 61: "direction", 62: "next_hop_ipv6",
    150: "flow_start_sec", 151: "flow_end_sec", 152: "flow_start_ms", 153: "flow_end_ms",
}

# Column order kept identical to the original v5-only CSV so the existing
# collector at DEST_IP:DEST_PORT keeps parsing the same 20-field shape.
CSV_FIELD_ORDER = [
    "src_ip", "dst_ip", "next_hop", "input_if", "output_if", "packets", "bytes",
    "first_switched", "last_switched", "src_port", "dst_port", "tcp_flags",
    "protocol", "tos", "src_as", "dst_as", "src_mask", "dst_mask",
]

# IPv6 flows use separate IEs; they share the address columns with IPv4.
IPV6_COLUMNS = {
    "src_ipv6": "src_ip", "dst_ipv6": "dst_ip", "next_hop_ipv6": "next_hop",
    "src_ipv6_mask": "src_mask", "dst_ipv6_mask": "dst_mask",
}

# IPFIX sends flow times as epoch ms; the CSV columns hold uptime ms (v5/v9).
IPFIX_TIME_COLUMNS = {"flow_start_ms": "first_switched", "flow_end_ms": "last_switched"}

# templates[(exporter_ip, template_id)] = [(ie_id, field_len, enterprise_num_or_None), ...]
templates = {}


def int_to_ip(ip_int):
    return socket.inet_ntoa(struct.pack('!I', ip_int))


def decode_field_value(ie_id, raw):
    length = len(raw)
    if ie_id in (8, 12, 15) and length == 4:
        return int_to_ip(struct.unpack('!I', raw)[0])
    if ie_id in (27, 28, 62) and length == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    if length in (1, 2, 4, 8):
        return int.from_bytes(raw, 'big')
    return raw.hex()


def parse_template_set(exporter, data, offset, set_end):
    while offset + 4 <= set_end:
        template_id, field_count = struct.unpack('!HH', data[offset:offset + 4])
        offset += 4
        fields = []
        for _ in range(field_count):
            if offset + 4 > set_end:
                break
            ie_id, flen = struct.unpack('!HH', data[offset:offset + 4])
            offset += 4
            enterprise = None
            if ie_id & 0x8000:
                ie_id &= 0x7FFF
                if offset + 4 > set_end:
                    break
                (enterprise,) = struct.unpack('!I', data[offset:offset + 4])
                offset += 4
            fields.append((ie_id, flen, enterprise))
        templates[(exporter, template_id)] = fields


def parse_data_set(exporter, template_id, data, offset, set_end, timestamp, sys_uptime, rows):
    fields = templates.get((exporter, template_id))
    if not fields:
        return  # haven't seen this exporter's template yet -- can't know record boundaries
    if any(flen == 0xFFFF for _, flen, _ in fields):
        return  # variable-length fields need per-record length octets, not produced by this exporter
    record_len = sum(flen for _, flen, _ in fields)
    if record_len == 0:
        return
    pos = offset
    while pos + record_len <= set_end:
        rec = {}
        for ie_id, flen, enterprise in fields:
            raw = data[pos:pos + flen]
            pos += flen
            name = IE_NAMES.get(ie_id, f"field_{ie_id}") if enterprise is None else f"ent{enterprise}_field_{ie_id}"
            rec[name] = decode_field_value(ie_id, raw)
        rows.append((timestamp, sys_uptime, rec))


def parse_v5(data, sock_out):
    if len(data) < 24:
        return
    header = struct.unpack('!HHIIIIBBH', data[:24])
    count, sys_uptime, unix_secs = header[1], header[2], header[3]
    timestamp = datetime.datetime.fromtimestamp(unix_secs).strftime('%Y-%m-%d %H:%M:%S')
    offset = 24
    for _ in range(count):
        if offset + 48 > len(data):
            break
        record = struct.unpack('!IIIHHIIIIHHBBBBHHBBH', data[offset:offset + 48])
        csv_line = ",".join(str(x) for x in [
            timestamp, sys_uptime,
            int_to_ip(record[0]), int_to_ip(record[1]), int_to_ip(record[2]),
            record[3], record[4], record[5], record[6], record[7], record[8],
            record[9], record[10], record[12], record[13], record[14],
            record[15], record[16], record[17], record[18],
        ])
        sock_out.sendto(csv_line.encode('utf-8'), (DEST_IP, DEST_PORT))
        offset += 48


def normalize_record(rec, boot_epoch_ms):
    """Map IPv6 and IPFIX-only fields onto the CSV column names, in place."""
    for src, column in IPV6_COLUMNS.items():
        if src in rec:
            rec.setdefault(column, rec[src])
    for src, column in IPFIX_TIME_COLUMNS.items():
        if src in rec:
            # 32-bit wrap, same as the v5/v9 uptime counters
            rec.setdefault(column, (rec[src] - boot_epoch_ms) & 0xFFFFFFFF)


def parse_v9_or_ipfix(version, data, exporter, sock_out):
    boot_epoch_ms = 0
    if version == 9:
        if len(data) < 20:
            return
        _, count, sys_uptime, unix_secs, seq, source_id = struct.unpack('!HHIIII', data[:20])
        offset, msg_end = 20, len(data)
    else:
        if len(data) < 16:
            return
        _, msg_len, unix_secs, seq, obs_domain = struct.unpack('!HHIII', data[:16])
        # IPFIX headers carry no uptime. The exporter is this host's kernel
        # (we listen on loopback only), so the local clocks supply it.
        uptime_ms = int(time.monotonic() * 1000)
        boot_epoch_ms = int(time.time() * 1000) - uptime_ms
        sys_uptime = uptime_ms & 0xFFFFFFFF
        offset, msg_end = 16, min(msg_len, len(data))

    timestamp = datetime.datetime.fromtimestamp(unix_secs).strftime('%Y-%m-%d %H:%M:%S')
    rows = []
    while offset + 4 <= msg_end:
        set_id, set_len = struct.unpack('!HH', data[offset:offset + 4])
        set_start, set_end = offset + 4, offset + set_len
        if set_len < 4 or set_end > msg_end:
            break
        if set_id == 2:  # Template Set
            parse_template_set(exporter, data, set_start, set_end)
        elif set_id == 3:  # Options Template Set -- different layout, not needed, skip safely
            pass
        elif set_id >= 256:  # Data Set, set_id doubles as the Template ID it matches
            parse_data_set(exporter, set_id, data, set_start, set_end, timestamp, sys_uptime, rows)
        offset = set_end

    for ts, up, rec in rows:
        normalize_record(rec, boot_epoch_ms)
        values = [rec.get(k, "") for k in CSV_FIELD_ORDER]
        csv_line = ",".join(str(v) for v in [ts, up] + values)
        sock_out.sendto(csv_line.encode('utf-8'), (DEST_IP, DEST_PORT))


def main():
    sock_in = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock_in.bind((LISTEN_IP, LISTEN_PORT))
    except Exception as e:
        print(f"Error binding to {LISTEN_PORT}: {e}")
        sys.exit(1)

    sock_out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(f"Forwarding NetFlow v5/v9/IPFIX from {LISTEN_IP}:{LISTEN_PORT} -> {DEST_IP}:{DEST_PORT}")

    while True:
        try:
            data, addr = sock_in.recvfrom(8192)
            if len(data) < 2:
                continue
            version = struct.unpack('!H', data[:2])[0]
            if version == 5:
                parse_v5(data, sock_out)
            elif version in (9, 10):
                parse_v9_or_ipfix(version, data, addr[0], sock_out)
        except Exception as e:
            print(f"Error: {e}")


if __name__ == "__main__":
    main()
