# 2. Cách phát hiện

[← Mục lục](README.md) · Trước: [Repo hoạt động ra sao](01-repo-hoat-dong-ra-sao.md) · Tiếp: [Các framework](03-cac-framework.md)

## Ba lớp

| Lớp | Câu hỏi | Ví dụ | Điểm mạnh | Điểm yếu |
|---|---|---|---|---|
| **Tên** (`frameworks/`, IOC) | Đây là framework nào? | UA `HexStrike-HTTP-Framework/1.0`, container `pentagi-terminal-7` | Ít báo nhầm, biết ngay đối thủ là gì | Đổi một chuỗi là mất |
| **Hành vi agent** (`behaviors/`) | Có phải AI không? | Claude Code khởi chạy sqlmap; ba họ user agent từ một IP trong một phút | Sống sót khi framework đổi tên | Cần baseline |
| **Hành vi xâm nhập** (`general/`) | Có phải tấn công không? | Máy chủ gọi ngược về IP vừa gửi request cho nó | Bắt được cả người lẫn AI | Không nói gì về AI |

Nên dùng cả ba. Lớp một cho cảnh báo chắc chắn, lớp hai và ba bắt phần còn lại.

## Độ tin cậy

| Mức | Nghĩa | Làm gì | Chặn tự động? |
|---|---|---|---|
| **High** | Chỉ framework hoặc chiến dịch này mới có | Cảnh báo | Được, sau khi đã chạy trên lưu lượng của bạn mà không báo nhầm |
| **Medium** | Gặp trong tấn công nhưng dễ đổi hoặc dùng chung | Baseline trước | Chỉ sau baseline |
| **Low** | Phổ biến, hợp pháp (API mô hình AI, webhook.site) | Chỉ làm ngữ cảnh | **Không bao giờ** |

IP có `review_by` là 180 ngày sau ngày báo cáo. Quá hạn thì bị loại khỏi feed, vì VPS được cấp lại cho người khác.

## Fragility: dấu vết sống được bao lâu

| Loại | Kẻ tấn công phải làm gì | Ví dụ |
|---|---|---|
| *code* | Sửa mã và build lại | WebFetch của ARTEX gửi `norma/0.4` |
| *config* | Đổi biến môi trường hay file compose | Cổng console, user agent mục tiêu |
| *flag* | Thêm một tham số dòng lệnh | User agent của sqlmap |
| *operator* | Phụ thuộc người vận hành | Tên realm Basic auth đặt trước console |
| *prompt* | Sửa một câu trong prompt | Canary XSS mà prompt bảo agent dùng |

Khi chọn rule để đầu tư công sức tinh chỉnh, ưu tiên *code*, rồi tới hành vi.

## Điều gì làm lộ một AI agent

| Đặc điểm | Vì sao agent có nó | Rule trong repo | Trong AgentWarden |
|---|---|---|---|
| Nhiều họ user agent từ một IP | Mỗi lệnh là một công cụ khác: curl, Python, trình duyệt, scanner | Hunt 04 | AW-B01 |
| Nhiều loại tấn công trong một phút | Mô hình thử theo danh sách đã học | SID 3801134 | AW-B02 |
| Hành động, nghỉ, hành động | Agent dừng để chờ mô hình trả lời | Mô tả ở ARTEX, chưa có rule | AW-B04 |
| Bị chặn thì đổi kỹ thuật ngay | Mô hình đọc lỗi và chọn cách khác, scanner thì không | Chưa có | AW-B05 |
| Rải mật khẩu đúng nhịp khoảng một giây | Script do agent viết | Hunt 05 | AW-B08 |
| Coding agent là tiến trình cha của công cụ tấn công | Cairn và các bộ điều phối khác | Hunt 01, Sigma | AW-B10 |
| Máy chủ gọi API mô hình | Agent chạy ngay trên máy đã chiếm | Hunt 02 | AW-B12 |
| Nhiều khoá AWS được kiểm tra cùng lúc | Agent thử hết những gì nó nhặt được | Hunt 08 | AW-B14 |
| Đọc và làm theo văn bản trong trang | Mô hình hiểu ngôn ngữ tự nhiên | Nằm trong kế hoạch | AW-T2, AW-T3 |

**Tốc độ nhanh không đủ để kết luận là AI.** ffuf nhanh hơn mọi agent. Dấu hiệu tốt là *phản ứng có suy luận*: đổi cách theo kết quả, nghỉ để suy nghĩ, hiểu văn bản.

## Tín hiệu theo nguồn log

| Bạn có | Thấy được | Không thấy được |
|---|---|---|
| Access log web | User agent, đường dẫn, payload trong URL, nhịp | Nội dung POST, header lạ |
| WAF hoặc proxy giải mã TLS | Thêm body và header | |
| Suricata, Zeek trên lưu lượng mã hoá | DNS, SNI, cổng, thời điểm, dung lượng | Mọi thứ trong HTTP |
| Sysmon, EDR | Cây tiến trình, dòng lệnh, file | Tấn công chưa vào được máy |
| CloudTrail, Entra ID, Okta | Danh tính, API, đăng nhập | Lớp mạng |
| Cổng AI, proxy tới API mô hình | Prompt và tên tool của framework | |

Chỉ bật được một nguồn thì chọn access log của ứng dụng hướng ra internet. Nguồn thứ hai nên là log tiến trình trên máy chủ: đó là chỗ "bị dò" trở thành "bị xâm nhập".

## Khi có cảnh báo

1. **Có phải kiểm thử được phép không?** Pentester hợp pháp dùng chính các framework này. Hỏi trước khi chặn.
2. **Mức tin cậy nào?** Low một mình thì dừng ở ghi chú.
3. **Request có thành công không?** Tìm mã 200 hoặc 500 ngay sau payload, và tiến trình con lạ của web server.
4. **Máy chủ có gọi ra ngoài không?** Nhất là về chính IP vừa tấn công, hay tên miền out-of-band như interactsh.
5. **Danh tính nào liên quan?** Thu hồi phiên và khoá, đừng chỉ đổi mật khẩu.
6. **Mở rộng tìm kiếm** theo `hunting-order.md`. Theo repo, Storm-0940 đi từ lần chạm đầu tiên tới quyền cao trên cloud trong chưa đầy ba giờ, nên bước này phải nhanh.

## Giới hạn cần biết

- **Chưa rule nào được thử trên bản ghi một vụ xâm nhập thật.** Repo gốc tự ghi như vậy và đề nghị coi mọi rule là thử nghiệm.
- Phần lớn rule viết từ việc *đọc* mã, framework không được chạy. Có thể thực tế khác.
- Chỉ phiên bản 2.7.0 từng chạy trên dữ liệu production (30 ngày). Đa số rule hiện nay ra đời sau đó.
- Pcap mẫu là lưu lượng tự tạo, không phải tấn công thật.
- Rule HTTP cần lưu lượng không mã hoá hoặc đã giải mã.
- Trúng tên framework nghĩa là *công cụ đó được dùng*, không có nghĩa là *kẻ xấu*.
- Vân tay TLS được đo nhưng cố ý không dùng làm rule: nó nhận ra thư viện TLS, không nhận ra framework.
