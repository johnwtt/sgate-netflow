// NetFlow v5/v9/IPFIX -> CSV relay for Sgate: one flow record in, one 22-column CSV line out
// over TCP. The collector (flow_ingestion/sources/sgate.py) reads this order:
//   export_time,uptime_ms,src_ip,dst_ip,next_hop,input_if,output_if,packets,bytes,
//   first_switched,last_switched,src_port,dst_port,tcp_flags,protocol,tos,src_as,dst_as,
//   src_mask,dst_mask,capture_point,vlan
// Times are "YYYY-MM-DD HH:MM:SS" in local time. Fields the exporter does not send are empty.
//
// Rows wait in a buffer file until the collector confirms them, so a VPN, collector or Kafka
// outage delays rows but does not lose them. The file is on disk and synced every second: it
// survives a restart of this program and a reboot; a power cut costs at most the last second.
// Rows whose confirmation was cut off are sent again, so the
// collector can receive a few rows twice. The collector confirms with lines holding the number
// of rows it has settled since the connection opened.
//
//   netflow_forwarder [listen_port [dest_ip dest_port]]
//   netflow_forwarder --hold-socket
//
// The second form runs as its own service. It owns the receiving socket and hands it to each new
// relay, so packets queue in the kernel while the relay restarts. It never reads them itself.
//
// Build (uses the libstdc++ and libgcc already installed on Sgate):
//   STAGING_DIR=staging_dir staging_dir/toolchain-x86_64_gcc-12.3.0_musl/bin/x86_64-openwrt-linux-musl-g++ -O2 -std=c++17 -s netflow_forwarder.cpp -o netflow_forwarder
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <unordered_map>
#include <vector>

namespace {

constexpr const char *LISTEN_IP = "127.0.0.1";
constexpr uint16_t LISTEN_PORT = 2055;
constexpr const char *DEST_IP = "10.0.12.30";
constexpr uint16_t DEST_PORT = 2055;
constexpr const char *CAPTURE_POINT = "Sgate";

constexpr int RX_BATCH = 32;
constexpr size_t RX_SIZE = 65536;
constexpr const char *BUFFER_FILE = "/root/netflow_forwarder.buf";
constexpr uint64_t BUFFER_SIZE = 192ull << 20;  // about 1.4 million rows
constexpr const char *BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id";
constexpr const char *HOLDER_SOCKET = "/var/run/netflow_forwarder.sock";
constexpr int RX_BUFFER = 32 << 20;  // packets kept while the relay restarts
constexpr uint64_t SYNC_MS = 1000;
constexpr uint64_t RETRY_MS = 1000;
constexpr uint64_t SILENCE_MS = 30000;  // the collector reports every few seconds while busy
constexpr size_t MAX_WAITING_BYTES = 4 << 20;
constexpr size_t LINE_SIZE = 512;  // 22 columns; the longest are three IPv6 addresses

uint16_t be16(const uint8_t *p) { return uint16_t(p[0] << 8 | p[1]); }
uint32_t be32(const uint8_t *p) { return uint32_t(p[0]) << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
uint64_t be_n(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    while (n--) v = v << 8 | *p++;
    return v;
}

uint64_t clock_ms(clockid_t id) {
    timespec t;
    clock_gettime(id, &t);
    return uint64_t(t.tv_sec) * 1000 + uint64_t(t.tv_nsec) / 1000000;
}

// Errors can repeat per packet; print at most one line a second.
void log_error(const char *what, int err) {
    static time_t last = 0;
    const time_t now = time(nullptr);
    if (now == last) return;
    last = now;
    fprintf(stderr, "Error: %s: %s\n", what, strerror(err));
}

// ---- CSV output ---------------------------------------------------------------------------

class Line {
public:
    void reset() { len_ = 0; }
    const char *data() const { return buf_; }
    size_t size() const { return len_; }
    void comma() { put(','); }
    void put(char c) { if (len_ < LINE_SIZE) buf_[len_++] = c; }
    void text(const char *s, size_t n) {
        n = std::min(n, LINE_SIZE - len_);
        memcpy(buf_ + len_, s, n);
        len_ += n;
    }
    void num(uint64_t v) {
        auto r = std::to_chars(buf_ + len_, buf_ + LINE_SIZE, v);
        if (r.ec == std::errc()) len_ = size_t(r.ptr - buf_);
    }
    void ipv4(const uint8_t *p) {
        for (int i = 0; i < 4; i++) { if (i) put('.'); num(p[i]); }
    }
    void ipv6(const uint8_t *p) {
        char s[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, p, s, sizeof s)) text(s, strlen(s));
    }

private:
    size_t len_ = 0;
    char buf_[LINE_SIZE];
};

// Ring of newline-terminated rows in a shared file mapping. Positions only grow; the place in the
// ring is position % BUFFER_SIZE. head and acked always lie between rows.
//
// The kernel writes pages to disk in any order, so after a reboot head may point past rows that
// never reached the disk. durable_head and durable_acked only move once the rows are on disk,
// and are what counts when the file was last used in another boot.
class Buffer {
public:
    void open(const char *path) {
        const int fd = ::open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        struct stat st;
        if (fd < 0 || fstat(fd, &st) < 0) fail(path, errno);
        if (flock(fd, LOCK_EX | LOCK_NB) < 0) fail("in use by another relay", errno);
        const size_t total = PAGE + BUFFER_SIZE;
        if (st.st_size != off_t(total) && ftruncate(fd, 0) < 0) fail(path, errno);
        // Reserve all of it now: running out of space later would kill the process on a write.
        if (const int e = posix_fallocate(fd, 0, off_t(total))) {
            unlink(path);
            fail(path, e);
        }
        void *m = mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) fail(path, errno);
        // fd stays open: it holds the lock.
        h_ = static_cast<Header *>(m);
        ring_ = static_cast<char *>(m) + PAGE;
        char boot[sizeof h_->boot] = {};
        const int b = ::open(BOOT_ID_FILE, O_RDONLY | O_CLOEXEC);
        if (b < 0 || read(b, boot, sizeof boot - 1) <= 0) fail(BOOT_ID_FILE, errno);
        close(b);
        if (h_->magic == MAGIC && memcmp(h_->boot, boot, sizeof boot) != 0) {
            h_->head = h_->durable_head;
            h_->acked = h_->durable_acked;
        }
        if (h_->magic != MAGIC || h_->acked > h_->head || h_->head - h_->acked > BUFFER_SIZE) *h_ = {};
        h_->magic = MAGIC;
        memcpy(h_->boot, boot, sizeof boot);
        // Rows from before a crash of this program may still be unsynced; sync() covers them,
        // as durable_head was not moved.
        sync();
        sent_ = h_->acked;
    }

    void append(const char *row, size_t n) {
        // Never overwrite what a power cut would bring back.
        if (h_->head - h_->durable_acked + n + 1 > BUFFER_SIZE && h_->acked > h_->durable_acked) sync();
        if (h_->head - h_->durable_acked + n + 1 > BUFFER_SIZE) {
            if (!lost_++) fprintf(stderr, "Error: buffer full, new rows are being lost\n");
            return;
        }
        if (lost_) fprintf(stderr, "Buffer has room again, %llu rows were lost\n",
                           static_cast<unsigned long long>(lost_));
        lost_ = 0;
        put(h_->head, row, n);
        put(h_->head + n, "\n", 1);
        // The row must be complete before it counts, in case the process is killed here.
        __atomic_store_n(&h_->head, h_->head + n + 1, __ATOMIC_RELEASE);
    }

    // Write everything to disk: first the rows, then the positions that vouch for them.
    void sync() {
        const uint64_t head = h_->head, acked = h_->acked;
        if (head == h_->durable_head && acked == h_->durable_acked) return;
        for (uint64_t pos = std::max(h_->durable_head, acked); pos < head;) {
            const uint64_t at = pos % BUFFER_SIZE, n = std::min(head - pos, BUFFER_SIZE - at);
            const uint64_t page = at / PAGE * PAGE;
            if (msync(ring_ + page, size_t(at - page + n), MS_SYNC) < 0) return log_error("buffer sync", errno);
            pos += n;
        }
        __atomic_store_n(&h_->durable_head, head, __ATOMIC_RELEASE);
        __atomic_store_n(&h_->durable_acked, acked, __ATOMIC_RELEASE);
        if (msync(h_, PAGE, MS_SYNC) < 0) log_error("buffer sync", errno);
    }

    uint64_t unacked() const { return h_->head - h_->acked; }
    bool in_flight() const { return sent_ > h_->acked; }
    bool unsent() const { return sent_ < h_->head; }
    void resend_unacked() { sent_ = h_->acked; }

    // Next contiguous piece to send.
    const char *piece(size_t &n) const {
        const uint64_t at = sent_ % BUFFER_SIZE;
        n = size_t(std::min(h_->head - sent_, BUFFER_SIZE - at));
        return ring_ + at;
    }
    void sent(size_t n) { sent_ += n; }

    // Forget the oldest `rows` rows. False if that many complete rows were never sent.
    bool ack(uint64_t rows) {
        uint64_t pos = h_->acked;
        while (rows) {
            const uint64_t at = pos % BUFFER_SIZE;
            const size_t n = size_t(std::min(sent_ - pos, BUFFER_SIZE - at));
            if (!n) return false;
            const void *nl = memchr(ring_ + at, '\n', n);
            if (nl) rows--;
            pos += nl ? size_t(static_cast<const char *>(nl) - (ring_ + at)) + 1 : n;
        }
        h_->acked = pos;
        return true;
    }

private:
    struct Header { uint64_t magic, head, acked, durable_head, durable_acked; char boot[40]; };
    static constexpr uint64_t MAGIC = 0x3242464e54415753;
    static constexpr size_t PAGE = 4096;
    static_assert(sizeof(Header) <= PAGE);

    [[noreturn]] static void fail(const char *path, int err) {
        fprintf(stderr, "Error: buffer %s: %s\n", path, strerror(err));
        exit(1);
    }
    void put(uint64_t pos, const char *p, size_t n) {
        const uint64_t at = pos % BUFFER_SIZE;
        const size_t first = size_t(std::min<uint64_t>(n, BUFFER_SIZE - at));
        memcpy(ring_ + at, p, first);
        memcpy(ring_, p + first, n - first);
    }

    Header *h_ = nullptr;
    char *ring_ = nullptr;
    uint64_t sent_ = 0;
    uint64_t lost_ = 0;  // since the buffer filled up
};

class Sender {
public:
    Sender(const sockaddr_in &dest) : dest_(dest) { buffer_.open(BUFFER_FILE); }

    Line &next() {
        flush();
        open_row_ = true;
        line_.reset();
        return line_;
    }
    void flush() {
        if (open_row_) buffer_.append(line_.data(), line_.size());
        open_row_ = false;
    }

    void sync() { buffer_.sync(); }

    // What poll() should wait for on the collector connection; fd -1 is ignored by poll().
    pollfd wants() const {
        const bool write = connecting_ || buffer_.unsent();
        return {fd_, short(POLLIN | (write ? POLLOUT : 0)), 0};
    }

    // Call regularly with what poll() reported.
    void work(short events) {
        const uint64_t now = clock_ms(CLOCK_MONOTONIC);
        if (fd_ < 0) {
            if (now >= retry_at_) connect_now(now);
            return;
        }
        if (connecting_) {
            if (events & (POLLOUT | POLLERR | POLLHUP)) {
                int err = 0;
                socklen_t len = sizeof err;
                getsockopt(fd_, SOL_SOCKET, SO_ERROR, &err, &len);
                if (err) return disconnect(strerror(err), now);
                connecting_ = false;
                heard_at_ = now;
                fprintf(stderr, "Connected to collector, %llu bytes waiting\n",
                        static_cast<unsigned long long>(buffer_.unacked()));
            } else if (now - heard_at_ > SILENCE_MS) {
                return disconnect("connection timed out", now);
            } else {
                return;
            }
        }
        if (events & (POLLIN | POLLERR | POLLHUP) && !read_acks(now)) return;
        if (!buffer_.in_flight()) heard_at_ = now;  // nothing to confirm, so silence is fine
        else if (now - heard_at_ > SILENCE_MS) return disconnect("no confirmation", now);
        while (buffer_.unsent()) {
            size_t n;
            const char *p = buffer_.piece(n);
            const ssize_t r = send(fd_, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (r > 0) { buffer_.sent(size_t(r)); continue; }
            if (r < 0 && errno == EINTR) continue;
            if (r < 0 && errno != EAGAIN) disconnect(strerror(errno), now);
            return;
        }
    }

private:
    // A new socket each time: the route goes through a VPN that is re-created at times.
    void connect_now(uint64_t now) {
        fd_ = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd_ < 0) return disconnect(strerror(errno), now);
        const int on = 1;
        setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
        connecting_ = true;
        heard_at_ = now;
        settled_ = number_ = 0;
        buffer_.resend_unacked();
        if (connect(fd_, reinterpret_cast<const sockaddr *>(&dest_), sizeof dest_) < 0 && errno != EINPROGRESS)
            disconnect(strerror(errno), now);
    }

    void disconnect(const char *why, uint64_t now) {
        static uint64_t logged = 0;
        if (!logged || now - logged >= 60000) {  // an outage retries every second
            fprintf(stderr, "Collector unavailable (%s), rows are kept\n", why);
            logged = now;
        }
        if (fd_ >= 0) close(fd_);
        fd_ = -1;
        connecting_ = false;
        retry_at_ = now + RETRY_MS;
        buffer_.resend_unacked();
    }

    // False if the connection was closed.
    bool read_acks(uint64_t now) {
        char in[4096];
        for (;;) {
            const ssize_t r = recv(fd_, in, sizeof in, MSG_DONTWAIT);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0 && errno == EAGAIN) return true;
            if (r <= 0) { disconnect(r ? strerror(errno) : "closed by collector", now); return false; }
            heard_at_ = now;
            for (ssize_t i = 0; i < r; i++) {
                if (in[i] >= '0' && in[i] <= '9') { number_ = number_ * 10 + uint64_t(in[i] - '0'); continue; }
                if (in[i] != '\n' || number_ < settled_ || !buffer_.ack(number_ - settled_)) {
                    disconnect("invalid confirmation", now);
                    return false;
                }
                settled_ = number_;
                number_ = 0;
            }
        }
    }

    Buffer buffer_;
    sockaddr_in dest_;
    Line line_;
    bool open_row_ = false;
    int fd_ = -1;
    bool connecting_ = false;
    uint64_t retry_at_ = 0, heard_at_ = 0;
    uint64_t settled_ = 0, number_ = 0;  // rows confirmed on this connection; number being read
};

// "YYYY-MM-DD HH:MM:SS" in local time. Rows share few distinct seconds, so keep recent ones.
void put_timestamp(Line &out, uint32_t secs) {
    struct Entry { uint32_t secs; size_t len; char text[32]; };
    static Entry cache[256];
    Entry &e = cache[secs % 256];
    if (!e.len || e.secs != secs) {
        const time_t t = secs;
        tm local;
        localtime_r(&t, &local);
        e.len = strftime(e.text, sizeof e.text, "%Y-%m-%d %H:%M:%S", &local);
        e.secs = secs;
    }
    out.text(e.text, e.len);
}

// v5/v9 give flow times as 32-bit uptime ms; the header ties uptime to the wall clock.
uint32_t uptime_to_epoch(uint32_t export_secs, uint32_t export_uptime, uint32_t flow_uptime) {
    return uint32_t((uint64_t(export_secs) * 1000 - uint32_t(export_uptime - flow_uptime)) / 1000);
}

// ---- Templates (v9 / IPFIX) ---------------------------------------------------------------

enum class Kind : uint8_t { Plain, IPv4, IPv6, EpochMs, UptimeMs };

struct Field {
    uint16_t offset = 0;
    uint16_t len = 0;  // 0: column absent, left empty
    Kind kind = Kind::Plain;
};

// CSV columns 3-20 and the VLAN: the information element for each, and the one used when it is absent.
// IPv6 flows share the address columns; IPFIX sends times as epoch ms, v9 as uptime ms.
struct Column { uint16_t ie; uint16_t fallback; };
constexpr Column COLUMNS[] = {
    {8, 27}, {12, 28}, {15, 62},          // src_ip, dst_ip, next_hop
    {10, 0}, {14, 0}, {2, 0}, {1, 0},     // input_if, output_if, packets, bytes
    {22, 152}, {21, 153},                 // first_switched, last_switched
    {7, 0}, {11, 0}, {6, 0}, {4, 0}, {5, 0},  // src_port, dst_port, tcp_flags, protocol, tos
    {16, 0}, {17, 0}, {9, 29}, {13, 30},  // src_as, dst_as, src_mask, dst_mask
    {243, 58},                            // vlan (dot1qVlanId, or SRC_VLAN in v9)
};
constexpr size_t NCOL = sizeof COLUMNS / sizeof COLUMNS[0];
constexpr size_t VLAN_COLUMN = NCOL - 1;  // printed after the capture point

struct Template {
    uint32_t record_len = 0;  // 0: known but not decodable (withdrawn or variable length)
    Field columns[NCOL];
};

std::unordered_map<uint64_t, Template> templates;  // key: exporter address << 16 | template id

Kind kind_of(uint16_t ie, uint16_t len) {
    if ((ie == 8 || ie == 12 || ie == 15) && len == 4) return Kind::IPv4;
    if ((ie == 27 || ie == 28 || ie == 62) && len == 16) return Kind::IPv6;
    if ((ie == 152 || ie == 153) && len == 8) return Kind::EpochMs;
    if ((ie == 21 || ie == 22) && len == 4) return Kind::UptimeMs;
    return Kind::Plain;
}

void parse_template_set(uint32_t exporter, const uint8_t *p, const uint8_t *end) {
    while (end - p >= 4) {
        const uint16_t id = be16(p), count = be16(p + 2);
        p += 4;
        if (id < 256) return;  // padding
        Template t;
        Field primary[NCOL], fallback[NCOL];
        uint32_t offset = 0;
        bool variable = false;
        for (uint16_t i = 0; i < count; i++) {
            if (end - p < 4) return;  // truncated: a partial layout would misread every record
            const uint16_t raw = be16(p), len = be16(p + 2);
            p += 4;
            const bool enterprise = raw & 0x8000;
            if (enterprise) {
                if (end - p < 4) return;
                p += 4;
            }
            if (len == 0xFFFF) variable = true;
            if (!enterprise && !variable && offset + len <= 0xFFFF)
                for (size_t c = 0; c < NCOL; c++) {
                    const Field f{uint16_t(offset), len, kind_of(raw, len)};
                    if (raw == COLUMNS[c].ie) primary[c] = f;
                    else if (raw == COLUMNS[c].fallback) fallback[c] = f;
                }
            offset += len;
        }
        if (!variable && offset <= 0xFFFF) t.record_len = offset;
        for (size_t c = 0; c < NCOL; c++) t.columns[c] = primary[c].len ? primary[c] : fallback[c];
        templates[uint64_t(exporter) << 16 | id] = t;
    }
}

void put_field(Line &out, const Field &f, const uint8_t *rec, uint32_t export_secs, uint32_t uptime) {
    const uint8_t *p = rec + f.offset;
    switch (f.kind) {
    case Kind::IPv4: out.ipv4(p); return;
    case Kind::IPv6: out.ipv6(p); return;
    case Kind::EpochMs: put_timestamp(out, uint32_t(be_n(p, 8) / 1000)); return;
    case Kind::UptimeMs: put_timestamp(out, uptime_to_epoch(export_secs, uptime, be32(p))); return;
    case Kind::Plain:
        if (f.len <= 8) out.num(be_n(p, f.len));  // wider values fit no column; left empty
    }
}

// ---- Export packets -----------------------------------------------------------------------

// Columns 21-22; the caller fills in the VLAN when it has one.
void put_capture_point(Line &out) {
    out.comma(); out.text(CAPTURE_POINT, strlen(CAPTURE_POINT));
    out.comma();
}

void parse_v5(const uint8_t *d, size_t n, Sender &tx) {
    if (n < 24) return;
    const uint16_t count = be16(d + 2);
    const uint32_t uptime = be32(d + 4), secs = be32(d + 8);
    const uint8_t *r = d + 24, *end = d + n;
    for (uint16_t i = 0; i < count && end - r >= 48; i++, r += 48) {
        Line &out = tx.next();
        put_timestamp(out, secs);
        out.comma(); out.num(uptime);
        for (int o : {0, 4, 8}) { out.comma(); out.ipv4(r + o); }
        for (int o : {12, 14}) { out.comma(); out.num(be16(r + o)); }           // interfaces
        for (int o : {16, 20}) { out.comma(); out.num(be32(r + o)); }           // packets, bytes
        for (int o : {24, 28}) { out.comma(); put_timestamp(out, uptime_to_epoch(secs, uptime, be32(r + o))); }
        for (int o : {32, 34}) { out.comma(); out.num(be16(r + o)); }           // ports
        for (int o : {37, 38, 39}) { out.comma(); out.num(r[o]); }              // flags, protocol, tos
        for (int o : {40, 42}) { out.comma(); out.num(be16(r + o)); }           // AS numbers
        for (int o : {44, 45}) { out.comma(); out.num(r[o]); }                  // masks
        put_capture_point(out);
    }
}

void put_records(const Template &t, const uint8_t *body, const uint8_t *end, uint32_t secs,
                 uint32_t uptime, Sender &tx) {
    if (!t.record_len) return;
    for (; size_t(end - body) >= t.record_len; body += t.record_len) {
        Line &out = tx.next();
        put_timestamp(out, secs);
        out.comma(); out.num(uptime);
        for (size_t c = 0; c < VLAN_COLUMN; c++) {
            out.comma();
            if (t.columns[c].len) put_field(out, t.columns[c], body, secs, uptime);
        }
        put_capture_point(out);
        if (t.columns[VLAN_COLUMN].len) put_field(out, t.columns[VLAN_COLUMN], body, secs, uptime);
    }
}

// After a restart, data arrives before the exporter repeats its templates. Keep it until then.
struct WaitingSet { uint64_t key; uint32_t secs, uptime; std::vector<uint8_t> body; };
std::deque<WaitingSet> waiting;
size_t waiting_bytes = 0;

void hold(WaitingSet set) {
    waiting_bytes += set.body.size();
    waiting.push_back(std::move(set));
    while (waiting_bytes > MAX_WAITING_BYTES) {
        waiting_bytes -= waiting.front().body.size();
        waiting.pop_front();
    }
}

void release_waiting(Sender &tx) {
    for (auto it = waiting.begin(); it != waiting.end();) {
        const auto t = templates.find(it->key);
        if (t == templates.end()) { ++it; continue; }
        put_records(t->second, it->body.data(), it->body.data() + it->body.size(), it->secs, it->uptime, tx);
        waiting_bytes -= it->body.size();
        it = waiting.erase(it);
    }
}

void parse_v9_or_ipfix(uint16_t version, const uint8_t *d, size_t n, uint32_t exporter, Sender &tx) {
    const bool v9 = version == 9;
    const size_t header = v9 ? 20 : 16;
    if (n < header) return;
    const uint8_t *end = d + (v9 ? n : std::min<size_t>(be16(d + 2), n));
    const uint32_t secs = be32(d + (v9 ? 8 : 4));
    // IPFIX headers carry no uptime. The exporter is this host's kernel (we listen on loopback
    // only), so the local clock supplies it.
    const uint32_t uptime = v9 ? be32(d + 4) : uint32_t(clock_ms(CLOCK_MONOTONIC));
    const uint16_t template_set = v9 ? 0 : 2;

    for (const uint8_t *p = d + header; end - p >= 4;) {
        const uint16_t set_id = be16(p), set_len = be16(p + 2);
        if (set_len < 4 || set_len > end - p) break;
        const uint8_t *body = p + 4, *set_end = p + set_len;
        p = set_end;
        if (set_id == template_set) {
            parse_template_set(exporter, body, set_end);
            release_waiting(tx);
        } else if (set_id >= 256) {  // data set; its id is the template id
            const uint64_t key = uint64_t(exporter) << 16 | set_id;
            const auto it = templates.find(key);
            if (it != templates.end()) put_records(it->second, body, set_end, secs, uptime, tx);
            else hold({key, secs, uptime, std::vector<uint8_t>(body, set_end)});
        }  // options templates and their data are not needed
    }
}

sockaddr_in address(const char *ip, uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
        fprintf(stderr, "bad address: %s\n", ip);
        exit(2);
    }
    return a;
}

uint16_t port(const char *s) {
    char *end;
    const long v = strtol(s, &end, 10);
    if (*end || v < 1 || v > 65535) {
        fprintf(stderr, "bad port: %s\n", s);
        exit(2);
    }
    return uint16_t(v);
}

// ---- Receiving socket ---------------------------------------------------------------------

int bind_receiver(uint16_t listen_port) {
    const int in = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (in < 0) { perror("socket"); exit(1); }
    // The forced variant needs root and ignores net.core.rmem_max.
    if (setsockopt(in, SOL_SOCKET, SO_RCVBUFFORCE, &RX_BUFFER, sizeof RX_BUFFER) < 0)
        setsockopt(in, SOL_SOCKET, SO_RCVBUF, &RX_BUFFER, sizeof RX_BUFFER);
    const sockaddr_in local = address(LISTEN_IP, listen_port);
    if (bind(in, reinterpret_cast<const sockaddr *>(&local), sizeof local) < 0) {
        fprintf(stderr, "Error binding to %u: %s\n", unsigned(listen_port), strerror(errno));
        exit(1);
    }
    return in;
}

sockaddr_un holder_address() {
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, HOLDER_SOCKET, sizeof a.sun_path - 1);
    return a;
}

// One byte of data carrying one file descriptor.
struct FdMessage {
    char byte = 0;
    iovec iov{&byte, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    msghdr msg{};
    FdMessage() {
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof control;
    }
};

[[noreturn]] void hold_socket() {
    int in = bind_receiver(LISTEN_PORT);
    const int l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const sockaddr_un a = holder_address();
    unlink(HOLDER_SOCKET);
    umask(0077);
    if (l < 0 || bind(l, reinterpret_cast<const sockaddr *>(&a), sizeof a) < 0 || listen(l, 4) < 0) {
        perror(HOLDER_SOCKET);
        exit(1);
    }
    fprintf(stderr, "Holding %s:%u\n", LISTEN_IP, unsigned(LISTEN_PORT));
    for (;;) {
        const int c = accept4(l, nullptr, nullptr, SOCK_CLOEXEC);
        if (c < 0) { log_error("accept", errno); poll(nullptr, 0, 100); continue; }
        FdMessage m;
        cmsghdr *h = CMSG_FIRSTHDR(&m.msg);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN(sizeof in);
        memcpy(CMSG_DATA(h), &in, sizeof in);
        if (sendmsg(c, &m.msg, MSG_NOSIGNAL) < 0) log_error("hand over socket", errno);
        close(c);
    }
}

// The held socket, or -1 if no holder answers within a few seconds.
int receiver_from_holder() {
    const sockaddr_un a = holder_address();
    for (int attempt = 0; attempt < 30; attempt++) {
        const int c = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        FdMessage m;
        const bool ok = c >= 0 && connect(c, reinterpret_cast<const sockaddr *>(&a), sizeof a) == 0 &&
                        recvmsg(c, &m.msg, MSG_CMSG_CLOEXEC) == 1;
        if (c >= 0) close(c);
        const cmsghdr *h = ok ? CMSG_FIRSTHDR(&m.msg) : nullptr;
        if (h && h->cmsg_type == SCM_RIGHTS) {
            int in;
            memcpy(&in, CMSG_DATA(h), sizeof in);
            return in;
        }
        poll(nullptr, 0, 100);
    }
    return -1;
}

volatile sig_atomic_t stopping = 0;

}  // namespace

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--hold-socket")) hold_socket();
    if (argc != 1 && argc != 2 && argc != 4) {
        fprintf(stderr, "usage: %s [listen_port [dest_ip dest_port]] | --hold-socket\n", argv[0]);
        return 2;
    }
    const uint16_t listen_port = argc > 1 ? port(argv[1]) : LISTEN_PORT;
    const char *dest_ip = argc > 3 ? argv[2] : DEST_IP;
    const uint16_t dest_port = argc > 3 ? port(argv[3]) : DEST_PORT;

    struct sigaction stop{};
    stop.sa_handler = [](int) { stopping = 1; };
    sigaction(SIGTERM, &stop, nullptr);
    sigaction(SIGINT, &stop, nullptr);

    static Sender tx(address(dest_ip, dest_port));
    int in = listen_port == LISTEN_PORT ? receiver_from_holder() : -1;
    if (in < 0) {
        fprintf(stderr, "No socket holder; packets are lost while this program restarts\n");
        in = bind_receiver(listen_port);
    }
    std::vector<uint8_t> buf(RX_BATCH * RX_SIZE);
    static mmsghdr msgs[RX_BATCH];
    static iovec iov[RX_BATCH];
    static sockaddr_in from[RX_BATCH];
    fprintf(stderr, "Forwarding NetFlow v5/v9/IPFIX from %s:%u -> %s:%u\n", LISTEN_IP,
            unsigned(listen_port), dest_ip, unsigned(dest_port));

    uint64_t synced_at = 0;
    for (;;) {
        const bool last_round = stopping;
        pollfd fds[2] = {{in, POLLIN, 0}, tx.wants()};
        poll(fds, 2, last_round ? 0 : int(SYNC_MS));
        tx.work(fds[1].revents);
        for (int i = 0; i < RX_BATCH; i++) {
            iov[i] = {buf.data() + size_t(i) * RX_SIZE, RX_SIZE};
            msgs[i] = {};
            msgs[i].msg_hdr.msg_iov = &iov[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
            msgs[i].msg_hdr.msg_name = &from[i];
            msgs[i].msg_hdr.msg_namelen = sizeof from[i];
        }
        const int n = recvmmsg(in, msgs, RX_BATCH, MSG_DONTWAIT, nullptr);
        if (n < 0) {
            if (errno != EINTR && errno != EAGAIN) log_error("receive", errno);
            if (last_round && errno != EINTR) break;  // everything received is in the buffer
        }
        for (int i = 0; i < n; i++) {
            const uint8_t *d = static_cast<const uint8_t *>(iov[i].iov_base);
            const size_t len = msgs[i].msg_len;
            if (len < 2) continue;
            const uint16_t version = be16(d);
            if (version == 5) parse_v5(d, len, tx);
            else if (version == 9 || version == 10)
                parse_v9_or_ipfix(version, d, len, ntohl(from[i].sin_addr.s_addr), tx);
        }
        tx.flush();
        const uint64_t now = clock_ms(CLOCK_MONOTONIC);
        if (now - synced_at >= SYNC_MS) {
            tx.sync();
            synced_at = now;
        }
    }
    tx.sync();
}
