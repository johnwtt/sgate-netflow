# Tóm tắt: Hệ thống NetFlow & Discovery trên Sgate (OpenWrt)

## 1. Vấn đề cần giải quyết

- **Mù traffic (no visibility):** Router/firewall OpenWrt không có cách nào để biết traffic đang đi đâu, ai nói chuyện với ai, port/protocol nào đang chạy qua — cần đẩy dữ liệu flow về SIEM để phân tích, phát hiện bất thường (port-scan, brute-force, exfiltration...).
- **Không có bản đồ tài sản (no asset inventory):** Không biết chính xác có bao nhiêu thiết bị, loại gì, đang mở port gì trên cả mạng LAN nội bộ và mạng qua VPN — dẫn tới không phát hiện được host cấu hình sai (MySQL public, SSH lỗi thời, thiết bị lạ).
- **Ràng buộc hạ tầng:** Phải chạy được ngay trên router OpenWrt tài nguyên thấp (RAM/CPU hạn chế), không có ngân sách license, và phải tương thích kernel 5.15 + `nf_tables` (không phải `iptables` cổ điển mà hầu hết tài liệu/tool cũ giả định).

## 2. Công nghệ sử dụng & cách giải quyết

| Bài toán | Giải pháp | Cách hoạt động |
|---|---|---|
| Xuất flow mạng | `ipt_NETFLOW` (kernel module mã nguồn mở, build lại + 3 patch tương thích kernel 5.15) | Hook trực tiếp vào tầng kernel (`x_tables`), xuất NetFlow v5/v9/IPFIX ra UDP — **không cần** thiết bị TAP/SPAN riêng |
| Đưa dữ liệu ra SIEM | `netflow_forwarder.py` (relay nhẹ) + dashboard LuCI tự viết | Forward flow tới collector trung tâm, đồng thời hiển thị real-time ngay trên router qua web UI |
| Dò quét & kiểm kê tài sản | `endpoint_agent_cpp` (C++17, zero-dependency, 17 phương pháp: ARP, mDNS, NetBIOS, SSDP, banner grabbing SSH/HTTP...) | Tự quét toàn subnet, gộp đa nguồn thành 1 JSON, không cần Nmap hay thư viện ngoài |
| Lưu trữ & hiển thị tài sản | `xdr_collector.py` (Python, port 9753) + `agent-dashboard/` | Nhận JSON qua `/ingest`, gộp trạng thái, phục vụ dashboard web |

→ Điểm mấu chốt: **toàn bộ hệ thống chạy được ngay trong chính con router**, không cần thêm server/appliance, không tốn phí license.

## 3. Số liệu nổi bật & so sánh với vendor quốc tế

| Tiêu chí | Hệ thống Sgate (tự phát triển) | Giải pháp thương mại điển hình |
|---|---|---|
| Chi phí license | **$0** (mã nguồn mở) | Cisco Stealthwatch/SolarWinds NTA: hàng chục nghìn USD/năm; Darktrace/Vectra (NDR có AI): thường **$50K+/năm** |
| Footprint agent discovery | **< 5 MB RAM**, không phụ thuộc thư viện | CrowdStrike Falcon, SentinelOne: agent thường **50–150 MB**, cần cloud backend |
| Phần cứng cần thêm | **Không** — chạy trong chính firewall | Cisco Stealthwatch Flow Sensor, Fortinet FortiAnalyzer: cần appliance/VM riêng |
| Số phương pháp discovery | **17** kỹ thuật tích hợp sẵn (active probing) | Axonius/Rapid7: chủ yếu **tổng hợp qua API** từ các nguồn khác, ít probe trực tiếp |
| Khả năng chịu tải flow | 2.000.000 flow đồng thời, hash 502.721 bucket (~3,9 MB RAM), **0 gói mất, 0 lỗi export** ghi nhận thực tế | Tương đương hoặc cao hơn ở enterprise, nhưng đòi hỏi appliance chuyên dụng |
| Phát hiện bất thường bằng AI/ML | **Không có** — cần viết rule SIEM thủ công (đã có tài liệu tham chiếu protocol/TCP-flag) | Darktrace, Vectra AI: có engine ML/AI phát hiện bất thường tự động (điểm mạnh rõ rệt của vendor) |
| Hỗ trợ/SLA chính thức | Không (tự vận hành, tự vá lỗi) | Có SLA, support 24/7, nhưng đi kèm chi phí |
| Tính nhất quán cấu hình qua reboot | ⚠️ Có lỗ hổng đã phát hiện (init script mặc định sai v9→v5, chưa đồng bộ ngược vào workspace) | Vendor lớn thường có cơ chế quản lý cấu hình tập trung, ít rủi ro drift |

**Nhận định:** Hệ thống tự phát triển thắng về **chi phí và footprint** (gần như miễn phí, chạy được trên phần cứng router yếu), thua về **khả năng phát hiện bất thường bằng AI** và **độ tin cậy vận hành** (không có cơ chế quản lý cấu hình tập trung như vendor lớn) — đúng như đã ghi nhận trong sự cố mất dữ liệu ngày 06-08-2026.

## 4. Sơ đồ triển khai

```
                              ┌────────────────────────────────────────────┐
                              │   Sgate — OpenWrt Firewall (k5.15.150)     │
                              │   LAN: 10.1.65.115  |  Tailscale: 100.68.250.90  │
                              │                                             │
   Internet ───────────────► │  ┌─────────────┐      ┌──────────────────┐ │
                              │  │ ipt_NETFLOW │      │ endpoint_agent   │ │
                              │  │ (kernel mod)│      │ _cpp (17 methods)│ │
                              │  └──────┬──────┘      └────────┬─────────┘ │
                              │         │127.0.0.1:2055         │POST/JSON  │
                              │         ▼                       ▼           │
                              │  ┌─────────────┐      ┌──────────────────┐ │
                              │  │netflow_     │      │ xdr_collector.py │ │
                              │  │forwarder.py │      │ (:9753 /ingest)  │ │
                              │  └──────┬──────┘      └────────┬─────────┘ │
                              │         │                      │           │
                              │         │              ┌───────▼────────┐  │
                              │         │              │ agent-dashboard│  │
                              │         │              │ (LuCI/web UI)  │  │
                              │         │              └────────────────┘  │
                              └─────────┼─────────────────────────────────┘
                                        │ UDP CSV
                                        ▼
                        ┌───────────────────────────────┐
                        │  Collector / SIEM: 10.0.12.30  │
                        │  (10.0.12.30:12055)            │
                        └───────────────────────────────┘

   Vùng được quét/giám sát:
   • 10.1.65.0/24   — LAN nội bộ Sgate (15 host, domain Windows thật)
   • 192.168.88.0/24 — phân đoạn qua VPN (27 host, deep-scan Nmap)
```
