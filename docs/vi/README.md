# Tài liệu tiếng Việt: Agentic Attack Detections

Repo này là **bộ nội dung phát hiện** (rule, truy vấn săn tìm, IOC) dành cho đội phòng thủ, nhắm vào các framework giao việc xâm nhập cho AI agent. Nó **không phải phần mềm chạy được**: bạn nạp rule vào Suricata, SIEM, WAF hoặc Zeek của mình.

Công cụ chạy được đi kèm là [AgentWarden](../../agentwarden/README.md): đọc log, dùng lại rule và IOC của repo, thêm phát hiện hành vi, chấm điểm "có phải AI không", bẫy, tự chặn (mặc định tắt) và dashboard web.

> Repo gốc là `ThreatDefence/agentic-attack-detections`, giấy phép MIT. Tài liệu viết theo commit `d1c71d9` (03/12/2026).

## Mục lục

| # | Tài liệu | Trả lời câu hỏi |
|---|---|---|
| 1 | [Repo hoạt động ra sao](01-repo-hoat-dong-ra-sao.md) | Có gì trong repo, rule được tạo, kiểm tra và phát hành thế nào |
| 2 | [Cách phát hiện](02-cach-phat-hien.md) | Vì sao một rule bắt được AI agent, tin nó tới đâu, khi nào nó trượt |
| 3 | [Các framework hoạt động ra sao](03-cac-framework.md) | Một AI attacker vận hành thế nào, phân tích 8 framework chính |
| 3b | [Danh mục 80 framework](03b-danh-muc-80-framework.md) | Tra cứu nhanh từng framework |
| 4 | [Vận hành và kiểm thử](04-van-hanh-va-kiem-thu.md) | Lệnh để thử, triển khai, thêm rule |
| 5 | [AgentWarden đứng ở đâu](05-vi-tri-va-cau-hinh.md) | Sơ đồ đường đi của gói tin, cấu hình cho từng kiểu hệ thống |
| 6 | [Dùng với ModSecurity](06-modsecurity.md) | Cài rule vào WAF miễn phí, nối với AgentWarden |
| 7 | [AgentWarden](../../agentwarden/README.md) | Công cụ phát hiện và ngăn chặn |

## Thứ tự đọc

### Lần đầu tiếp cận, khoảng một giờ

1. Trang này, rồi [tài liệu 1](01-repo-hoat-dong-ra-sao.md).
2. Phần "Vòng đời của một cuộc tấn công" và ARTEX trong [tài liệu 3](03-cac-framework.md).
3. Mở song song ba file gốc của ARTEX. Mọi thư mục framework khác lặp lại đúng bố cục này:
   1. [`frameworks/artex/README.md`](../../frameworks/artex/README.md): nó là gì, ai dùng.
   2. [`frameworks/artex/source-code-signals.md`](../../frameworks/artex/source-code-signals.md): **file quan trọng nhất**, dấu vết nào đến từ dòng mã nào.
   3. [`frameworks/artex/suricata/artex.rules`](../../frameworks/artex/suricata/artex.rules): dấu vết đó thành rule ra sao.
4. [Tài liệu 2](02-cach-phat-hien.md), nhất là phần giới hạn.
5. Chạy thử hai lệnh đầu của [tài liệu 4](04-van-hanh-va-kiem-thu.md).

### Theo vai trò

| Bạn là | Đọc theo thứ tự |
|---|---|
| **Phân tích viên SOC** | [Tài liệu 2](02-cach-phat-hien.md) → [`frameworks/artex/hunting-order.md`](../../frameworks/artex/hunting-order.md) → [`behaviors/sentinel/hunting/`](../../behaviors/sentinel/hunting) → [`general/sentinel/hunting/`](../../general/sentinel/hunting) → [danh mục](03b-danh-muc-80-framework.md) khi có cảnh báo |
| **Kỹ sư phát hiện** | [Tài liệu 1](01-repo-hoat-dong-ra-sao.md) → `source-code-signals.md` của vài framework → [`docs/suricata-behaviour-rules.md`](../suricata-behaviour-rules.md) → [`docs/adding-a-framework.md`](../adding-a-framework.md) → [`tests/`](../../tests) |
| **Kỹ sư hạ tầng, DevOps** | [Tài liệu 4](04-van-hanh-va-kiem-thu.md) → "Running inline (IPS)" trong [README gốc](../../README.md) → [`waf/README.md`](../../waf/README.md) → [AgentWarden](../../agentwarden/README.md) |
| **Threat intelligence** | [Tài liệu 3](03-cac-framework.md) → [`iocs/indicators.csv`](../../iocs/indicators.csv) → [`docs/threat-intelligence-platforms.md`](../threat-intelligence-platforms.md) → [`exposure/README.md`](../../exposure/README.md) |
| **Quản lý** | [Tài liệu 3](03-cac-framework.md), phần đầu → [`docs/attack-coverage.md`](../attack-coverage.md) → phần giới hạn của [tài liệu 2](02-cach-phat-hien.md) |

### Chưa cần đọc

`generated/`, `deploy/`, `feeds/` và các file `*-ip.rules` đều do máy sinh ra. Đọc nguồn của chúng (`sigma/`, `iocs/indicators.csv`) là đủ, và **đừng sửa tay**: lần build sau sẽ ghi đè.

## Thuật ngữ

| Từ | Nghĩa trong repo |
|---|---|
| Agentic attack | Cuộc tấn công mà mô hình AI tự lập kế hoạch, chạy công cụ thật, đọc kết quả rồi quyết định bước tiếp |
| Signal | Một dấu vết quan sát được: user agent, đường dẫn, dòng lệnh, nhịp request |
| IOC (indicator) | Giá trị cụ thể để so khớp: IP, tên miền, hash, chuỗi |
| Hunt | Truy vấn chạy tay để tìm dấu vết, không tự cảnh báo |
| Analytics rule | Truy vấn chạy theo lịch và tạo cảnh báo |
| Near miss | Ca thử gần giống tấn công nhưng rule phải im lặng |
| Fragility | Kẻ tấn công phải làm gì để xoá dấu vết đó |
| SID | Số hiệu rule Suricata, ở repo này là 3800000–3819999 |
| MCP | Giao thức để mô hình AI gọi công cụ bên ngoài |
| Tripwire | Bẫy: thứ mà người dùng bình thường không bao giờ chạm vào |
