# NetFlow on Sgate

How Sgate records its network traffic, how the parts fit into the system, and how the Sgate web interface controls them.

This describes the running Sgate as checked on 25 December 2026: SafeGate 23.05.3 (OpenWrt), x86/64, 4 CPUs, 4 GB RAM, kernel 5.15.150, `ipt_NETFLOW` 2.5.1.

## 1. Overview

Sgate counts every IPv4 packet it routes, sends or receives, and groups the packets into **flows**. A flow is one direction of a conversation: same addresses, ports, protocol, type of service and input interface. Each finished flow becomes one row at the collector.

```mermaid
flowchart LR
    subgraph Sgate
        NIC["eth0 to eth3, VPN"] --> IPT["iptables-legacy rules<br/>INPUT, FORWARD, OUTPUT"]
        IPT --> MOD["Kernel module<br/>ipt_NETFLOW"]
        MOD -- "IPFIX over UDP<br/>127.0.0.1:2055" --> REL["Relay<br/>netflow_forwarder"]
        REL <--> BUF[("Disk buffer<br/>192 MB")]
        MOD -. "/proc/net/stat" .-> UI1["Web page: NetFlow"]
        UI2["Web page:<br/>NetFlow Configurator"] -. "settings" .-> MOD
        UI2 -. "collector address" .-> REL
    end
    REL -- "CSV rows over TCP<br/>through vpn-fortivpn" --> COL["Collector<br/>10.0.12.30:2055"]
    COL -- "confirmations" --> REL
    COL --> K["Kafka topic<br/>flow-records"]
```

| Part | Job | Location |
|---|---|---|
| Kernel module | Counts packets and builds flows | `/lib/modules/5.15.150/ipt_NETFLOW.ko` |
| iptables extension | Lets iptables use `-j NETFLOW` | `/usr/lib/xtables/libipt_NETFLOW.so` |
| iptables rules | Choose which packets are counted | `/etc/rc.local`, or the Configurator page |
| Relay | Turns flows into rows and delivers them | `/root/netflow_forwarder` |
| Disk buffer | Holds rows until the collector confirms them | `/root/netflow_forwarder.buf` |
| Services | Start and supervise the parts | `/etc/init.d/netflow_socket`, `netflow_forwarder`, `ipt_netflow` |
| Web pages | Show live flows, change settings | LuCI, Network menu |

The collector and Kafka run outside Sgate and are covered here only where Sgate depends on them.

## 2. How the module works with the system

### 2.1 Where packets are counted

The module does nothing until an iptables rule hands it packets. Sgate has three rules:

```sh
iptables-legacy -I FORWARD -j NETFLOW   # traffic passing through Sgate
iptables-legacy -I INPUT -j NETFLOW     # traffic addressed to Sgate
iptables-legacy -I OUTPUT -j NETFLOW    # traffic sent by Sgate
```

`NETFLOW` only observes. The packet continues to the next rule and is never blocked or changed by it.

- **Relation to the firewall.** The Sgate firewall (`fw4`) uses nftables. The NetFlow rules live in the separate iptables-legacy tables, so reloading the firewall does not remove them.
- **Use `iptables-legacy`, not `iptables`.** On Sgate, `iptables` writes nftables rules. If the same rules exist in both places, every packet is counted twice.
- **Addresses and NAT.** In `FORWARD`, source NAT has not been applied yet. Outbound flows therefore show the real LAN address.
- **Flow offloading must stay off** (`firewall.@defaults[0].flow_offloading='0'`). Offloaded packets skip `FORWARD` and would not be counted.
- **IPv6 is not counted.** There are no `ip6tables` rules.

### 2.2 From packets to flows

The module keeps active flows in a memory table and exports one when:

- no packet arrived for the **inactive timeout** (15 seconds), or
- it has been open for the **active timeout** (30 seconds). A long connection therefore produces a row about every 30 seconds, each holding only the traffic since the previous one.

The table holds at most 2,000,000 flows (`maxflows`). Above that, new flows are not counted.

Flows leave as IPFIX (protocol 10) over UDP to `127.0.0.1:2055`. IPFIX describes its record layout in *templates*, which are repeated every 20 packets.

### 2.3 Module settings

Settings are kernel parameters under `net.netflow`, readable with `sysctl net.netflow`.

| Parameter | Current value | Meaning |
|---|---|---|
| `destination` | `127.0.0.1:2055` | Always the local relay |
| `protocol` | `10` | 5, 9 or 10 (IPFIX) |
| `active_timeout` | `30` | Seconds |
| `inactive_timeout` | `15` | Seconds |
| `maxflows` | `2000000` | Limit on flows in memory |
| `sndbuf` | `212992` | Export socket buffer, bytes |
| `refresh-rate` | `20` | Packets between templates |
| `timeout-rate` | `30` | Minutes between templates |
| `debug` | `0` | Logs to `dmesg` |
| `flush` | `0` | Write `1` to export all flows now |

The installed module was built **without** VLAN, MAC address, NAT event and promiscuous support. The build recipe requests them, but the module's own feature list shows only `llist`. See section 5.

### 2.4 Relay and buffer

The relay (`netflow_forwarder.cpp`) receives IPFIX, writes one CSV row per flow to the buffer, and sends rows to the collector over TCP.

1. A row is written to the buffer file first, then sent. The file is synced to disk every second.
2. The collector answers with the number of rows it has stored in Kafka.
3. Only then does the relay free the space. If the connection drops, unconfirmed rows are sent again.

| Event | Effect |
|---|---|
| VPN, collector or Kafka outage | Rows wait on disk; the relay retries every second |
| Relay restart | Nothing lost; `netflow_socket` keeps the UDP port open and packets queue in the kernel |
| Normal reboot | The kernel's open flows are exported first, then buffered rows survive on disk |
| Power cut | About the last second of rows, plus flows still open in the kernel |
| Outage longer than the buffer | New rows are dropped and counted in the log |

The buffer holds about 1.4 million rows, roughly 5 to 8 hours of normal traffic. After a broken connection the collector can receive a few rows twice.

### 2.5 Row format

22 comma-separated columns, no header:

```
export_time, uptime_ms, src_ip, dst_ip, next_hop, input_if, output_if, packets, bytes,
first_switched, last_switched, src_port, dst_port, tcp_flags, protocol, tos, src_as, dst_as,
src_mask, dst_mask, capture_point, vlan
```

- Times are `YYYY-MM-DD HH:MM:SS` in Sgate's time zone, which is **UTC**. Add 7 hours for Vietnam time.
- `capture_point` is always `Sgate`.
- `vlan` is always empty with the installed module.
- `input_if` and `output_if` are interface numbers: 2 `eth0`, 3 `eth1`, 4 `eth2`, 5 `eth3`. The value 65535 means "no interface": the traffic started or ended on Sgate itself. VPN interface numbers can change when the VPN reconnects.

### 2.6 Startup and shutdown

| Order | Step | Effect |
|---|---|---|
| Early | `/etc/modules.d/90-ipt_netflow` | Loads the module |
| 90 | `netflow_socket` | Opens UDP 127.0.0.1:2055 and holds it |
| 91 | `netflow_forwarder` | Starts the relay with the saved collector address |
| 95 | `/etc/rc.local` | Adds the three rules and sets first values |
| 99 | `ipt_netflow` | Sets destination, protocol 10, timeouts 30 and 15 seconds |

`rc.local` sets timeouts of 1 and 10 seconds, but `ipt_netflow` runs later and replaces them. `ipt_netflow` reads `/etc/config/ipt_netflow`, which does not exist on Sgate, so it uses its built-in defaults.

At shutdown, `netflow_forwarder` flushes the module's flows and then stops the relay. `procd` restarts the relay and the socket holder if they fail.

## 3. How it integrates with the Sgate web interface

The web interface is LuCI. NetFlow adds two pages to the **Network** menu, and both require a login:

| Menu entry | Address | Purpose |
|---|---|---|
| NetFlow | `/cgi-bin/luci/admin/network/ipt_netflow` | View live traffic |
| NetFlow Configurator | `/cgi-bin/luci/admin/network/netflow_config` | Change settings |

Each page has two files. A **controller** (Lua, runs on Sgate as root) registers the menu entry and answers data requests. A **view** (HTML and JavaScript, runs in the browser) draws the page.

| Page | Controller, in `/usr/lib/lua/luci/controller/` | View, in `/usr/lib/lua/luci/view/` |
|---|---|---|
| NetFlow | `ipt_netflow.lua` | `ipt_netflow/realtime.htm` |
| NetFlow Configurator | `netflow_config.lua` | `netflow/config.htm` |

LuCI finds the menu entries in each controller's `index()` function and caches them. After changing a controller, run `rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache*`.

### 3.1 NetFlow page (live view)

This page reads the kernel module directly. It does not use the relay or collector, so it keeps working when they are down.

| Request | Source on Sgate | Used for | Interval |
|---|---|---|---|
| `graph_data` | `/proc/net/stat/ipt_netflow`, `Rate:` line | Traffic graph, last 60 samples | 1 second |
| `csv_data` | `/proc/net/stat/ipt_netflow_flows` | Connection table, newest 200 rows | 2 seconds |
| `arp_map` | `/proc/net/arp` | MAC address under each IP | On page load |
| `iface_map` | Fixed list in the controller | Interface names | On page load |
| `dns_lookup` | `ubus` service `network.rrdns` | Host names, up to 50 addresses at a time | As needed |

The table shows flows still open in the kernel. Finished flows go to the collector and are not kept on Sgate.

### 3.2 NetFlow Configurator page

**Loading.** The page requests `netflow_config_action?action=status`. The controller returns live values from `sysctl`, the collector address from UCI, saved choices from `/etc/netflow_*`, the interface list, and whether the relay is running.

**Saving.** The *Apply & Restart Service* button posts the form to the same address:

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as netflow_config.lua
    participant K as Kernel module
    participant R as Relay service
    B->>C: POST action=save, with session token
    C->>C: Check every field
    alt A field is invalid
        C-->>B: Error naming the field, nothing changed
    else All fields valid
        C->>K: sysctl: protocol, timeouts, limits
        C->>K: Replace the NETFLOW iptables rules
        C->>C: Save interface choices in /etc/netflow_*
        C->>R: Save collector address in UCI, reload
        C-->>B: Configuration Applied!
    end
```

- **Safety.** The values are used in commands run as root. The controller therefore accepts only valid IPv4 addresses, ports, numbers and existing interface names, and requires LuCI's session token for a save.
- **Collector change.** The relay restarts only if its address changed. Buffered rows go to the new collector.
- **Interfaces.** With none selected, everything is counted. With some selected, forwarded packets pass through the `NETFLOW_SELECT` chain, which counts a packet once even if it enters and leaves through selected interfaces.
- **Fixed destination.** The module always exports to the local relay. *Collector IP* and *Port* set where the relay sends rows.

### 3.3 What survives a reboot

| Setting | After a reboot |
|---|---|
| Collector IP and port | **Kept**, in `/etc/config/netflow_forwarder` |
| Protocol, active and inactive timeout | Reset to 10, 30 seconds, 15 seconds |
| Interface selection | Reset to all traffic, although the page still shows the old selection |
| Max flows, socket buffer, template settings, debug | Reset to module defaults |

To change timeouts or protocol permanently, create the file that `ipt_netflow` reads:

```sh
touch /etc/config/ipt_netflow
uci set ipt_netflow.main=ipt_netflow
uci set ipt_netflow.main.active_timeout=60
uci commit ipt_netflow
/etc/init.d/ipt_netflow reload
```

## 4. Operation

### Check that it works

```sh
# Rules: exactly one each for INPUT, FORWARD and OUTPUT (when no interface is selected)
iptables-legacy -S | grep NETFLOW
nft list ruleset | grep -c NETFLOW          # must be 0

# Module: rates, drops and export errors
cat /proc/net/stat/ipt_netflow

# Relay: two processes, and an ESTABLISHED connection to the collector
ps w | grep '[n]etflow_forwarder'
netstat -anp | grep 2055
logread | grep netflow_forwarder
```

In the module statistics, `drop`, `Errors` and `Traffic lost` should be 0.

### Relay messages

| Message | Meaning |
|---|---|
| `Connected to collector, N bytes waiting` | Normal; N bytes are being caught up |
| `Collector unavailable (...), rows are kept` | Outage; rows wait on disk and no action is needed if it is short |
| `buffer full, new rows are being lost` | The outage lasted longer than the buffer; restore the collector |
| `Buffer has room again, N rows were lost` | Exact loss from a full buffer |
| `No socket holder; packets are lost while this program restarts` | `netflow_socket` is not running; start it |
| `in use by another relay` | A second relay was started; keep only the service |

### Common problems

| Symptom | Check |
|---|---|
| No rows at the collector | The `vpn-fortivpn` interface, then the relay log |
| Live page is empty | `lsmod \| grep ipt_NETFLOW` and the iptables rules |
| All counts doubled | NETFLOW rules also present in nftables |
| Counts far too low | Flow offloading was switched on |

### Restart

```sh
/etc/init.d/netflow_forwarder restart    # safe: buffered rows are kept
```

Avoid restarting `netflow_socket` alone. The running relay keeps the old socket, so restart the relay afterwards too.

### Firmware upgrade

`/etc/sysupgrade.conf` does not list the NetFlow files. Before an upgrade, back up the relay, the web pages and the init scripts, then reinstall them and the two packages. A new kernel version needs a rebuilt module.

## 5. Known limitations

**Configurator page**

1. *Active Timeout (min)* is labelled in minutes, but the module uses **seconds**.
2. *NAT Events* has no effect: the installed module has no such setting.
3. *Promiscuous Mode* does not add other hosts' traffic to the counts. It only switches the selected interfaces to promiscuous mode, and Linux discards those packets before iptables sees them.
4. Most settings are lost at reboot (section 3.3).

**NetFlow page**

1. The *Time* column shows the flow's row number in the kernel table, not a time.
2. Interface names are a fixed list. `eth3`, `tailscale0` and `vpn-fortivpn` appear as numbers.
3. The label `fortinet` marks traffic with **no** interface on that side, which means Sgate itself. It is not VPN traffic.

**Collection**

1. IPv6 traffic is not counted.
2. VLAN numbers are not recorded. This needs a module rebuilt with VLAN support.
3. Packet counts for Tailscale (UDP 41641) are low, because the kernel merges those packets before they are counted.
