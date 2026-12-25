# 3. Các framework hoạt động ra sao

[← Mục lục](README.md) · Trước: [Cách phát hiện](02-cach-phat-hien.md) · Tiếp: [Danh mục 80 framework](03b-danh-muc-80-framework.md)

Trang này nhìn từ phía phòng thủ: mỗi framework vận hành thế nào, và cách vận hành đó để lại gì cho bạn thấy.

## Giải phẫu chung

Dù viết bằng ngôn ngữ gì, các framework đều ghép từ năm khối giống nhau:

```mermaid
flowchart TB
  O[Người vận hành] -->|mục tiêu| P[Bộ lập kế hoạch]
  P -->|việc nhỏ| A[Agent thợ]
  A <-->|prompt, trả lời| M[Mô hình AI]
  A -->|dòng lệnh| T[Công cụ trong Kali container<br/>nmap, nuclei, sqlmap, curl…]
  T <-->|request| X[Hệ thống của bạn]
  T -->|kết quả| K[(Bộ nhớ chung<br/>fact, finding, credential)]
  K --> P
```

| Khối | Bạn thấy nó ở đâu |
|---|---|
| Bộ lập kế hoạch, console | Trang web quản trị lộ ra internet, log của máy chạy nó |
| Agent gọi mô hình | DNS và SNI tới API mô hình, prompt ở cổng AI |
| Công cụ | Access log, IDS: user agent và payload mặc định của từng công cụ |
| Khoảng chờ mô hình | Nhịp request: chạy một cụm, nghỉ, chạy cụm khác |
| Bộ nhớ chung | Credential lấy ở chỗ này xuất hiện ở chỗ khác sau vài giây |

## Vòng đời của một cuộc tấn công

| Giai đoạn | Agent làm gì | Dấu vết | Phát hiện |
|---|---|---|---|
| 1. Trinh sát | Lập bản đồ ứng dụng, đọc JavaScript, dò đường dẫn | Nhiều 404, trang chỉ được đọc mà không tải ảnh hay CSS | Hunt đường dẫn, AW-B03 |
| 2. Hiệu chỉnh | Gọi trang chắc chắn không tồn tại | `/zzz-nonexistent-…` và tương tự | Rule tên |
| 3. Thử lỗi | SQLi, SSRF, đọc file, template… lần lượt | Nhiều loại payload trong một phút | SID 3801134, AW-B02 |
| 4. Thích nghi | Bị 403 thì đổi mã hoá, method, header | Một endpoint, nhiều kỹ thuật, nhịp chậm | AW-B05 |
| 5. Xác nhận | Bắt máy chủ gọi ra ngoài | DNS tới interactsh, kết nối về IP vừa tấn công | SID 3801088, AW-B07 |
| 6. Chiếm chỗ đứng | Webshell, reverse shell, implant | Web server sinh ra shell | Hunt general 12, 13 |
| 7. Danh tính | Rải mật khẩu, dùng khoá lấy được | Nhịp đều, nhiều khoá cùng lúc | AW-B08, B09, B14 |
| 8. Mở rộng | Kerberoasting, SSM, đọc Key Vault hàng loạt | Log AD và cloud | Hunt general 09, 15; AW-B15, B16 |

## Bảy kiểu kiến trúc

Biết kiểu kiến trúc là biết nên nhìn vào đâu. Bảng này là cách chia của tài liệu, chi tiết ở [danh mục](03b-danh-muc-80-framework.md).

| Kiểu | Đại diện | Nơi dễ phát hiện nhất |
|---|---|---|
| A. Nền tảng nhiều agent có console | ARTEX, PentAGI, CyberStrikeAI, Strix | User agent riêng, console lộ |
| B. Điều phối coding agent có sẵn | Cairn, PentestGPT | Cây tiến trình: CLI của coding agent là cha của công cụ tấn công |
| C. MCP server cấp công cụ | HexStrike, NyxStrike, MCP Kali Server | Cổng API không xác thực, user agent của server |
| D. Agent đa dụng bị lạm dụng | Hermes, Agent Zero | Hành vi, cấu hình tắt phê duyệt |
| E. C2 và implant có AI | LazyOwn, Virga, Incalmo | Beacon, kênh DNS |
| F. Nghiên cứu, CTF | HackSynth, VulnBot | Dấu hiệu Kali thông thường |
| G. Soát mã, tìm CVE | Shannon, AutoCVE | Máy chạy nó |

---

## ARTEX

Go, giao diện React. AntiFox là cùng mã đổi tên; có thêm nhiều bản đổi tên khác như ScopeWeaver, Pojun, FORANG. Đã thấy Storm-0940, Storm-3358, VAPOR PANDA và các nhóm tội phạm dùng để đánh Microsoft 365, Okta, AWS, Azure, ứng dụng web và Active Directory.

**Cách chạy.** Một planner và mặc định ba agent thợ. Mỗi thợ chạy lệnh *tuần tự*, nên mục tiêu thấy tối đa ba luồng xen kẽ từ một IP: lệnh, nghỉ khi mô hình suy nghĩ, lệnh tiếp. Mỗi "intent" tối đa 20 phút; một kỹ thuật thử khoảng ba lần không được thì bỏ. Không có beacon.

| Dấu vết | Ở đâu | Độ bền |
|---|---|---|
| WebFetch gửi `norma/0.4`, đọc trang nhưng không bao giờ tải JS, CSS, ảnh | Web log | code |
| `artex-pentest/1.0`, `artex-readonly/1.0`… do agent tự chọn, không có trong mã | Web log | agent |
| Proxy ghi hình làm mọi công cụ có chung vân tay TLS của Go, kể cả curl và Chromium | TLS | config |
| Chế độ giảm ồn: 2, 5 hoặc 20 request mỗi giây, dao động nhỏ | Web log | config, mặc định tắt |
| `bash` là symlink trong thư mục tạm `artex-exec-…`, chạy với uid 10001 | EDR | code |
| Console 8787, proxy ghi hình 8788 không xác thực | Quét mạng | flag |
| `[[ARTEX_DATA nonce=…]]` và tên tool như `prove_goal`, `steer_work` | Cổng AI | code |

**Rút ra:** `norma/0.4` bền nhất phía mục tiêu. Khi kẻ tấn công đã đổi hết tên, nhìn nhịp "ba luồng tuần tự, có nghỉ".
→ [Chi tiết](../../frameworks/artex/source-code-signals.md)

## Cairn

Python. Không tự làm agent mà **điều khiển Claude Code, Codex hoặc Pi** trong Kali container với phê duyệt bị tắt. Dùng để đột nhập cửa hàng trực tuyến, gắn mã trộm thẻ, và tấn công ứng dụng web cùng máy chủ WSUS ở Nhật.

**Cách chạy.** Máy chủ (cổng 8000, không xác thực) giữ một đồ thị *fact* và *intent*. Cứ vài giây dispatcher xem đồ thị rồi giao việc theo ba pha: Bootstrap, Reason, Explore. Mỗi lượt khoảng 300 giây cộng 90 giây kết luận, tối đa 8 agent. Mô hình này từ chối thì chuyển việc cho mô hình khác.

| Dấu vết | Ở đâu | Độ bền |
|---|---|---|
| Container `cairn-dispatch-<project>` | Docker, EDR | code |
| `claude --dangerously-skip-permissions`, `model_provider="cairn"` | Dòng lệnh | code |
| `/tmp/cairn-pi/`, `/tmp/cairn-prompts/` | File | code |
| UA `Claude-User (claude-code/2.1.98; …)` cạnh lưu lượng tấn công từ cùng IP | Web log | Phiên bản bị ghim |

**Rút ra:** một mình UA `Claude-User` là người dùng bình thường. Nó chỉ có nghĩa khi cùng IP đó đang tấn công.
→ [Chi tiết](../../frameworks/cairn/source-code-signals.md)

## PentAGI

Go và React, có bản thương mại. GTIG và Mandiant ghi nhận trong các vụ xâm nhập từ tháng 8/2026.

**Cách chạy.** Agent chính chia mục tiêu cho pentester, coder, searcher, installer, memorist, adviser. Mỗi cuộc tấn công ("flow") có một Kali container riêng và **hai cổng từ dải 28000–29999** mở ra internet để nhận kết nối ngược. Mặc định không hỏi người (`ASK_USER=false`). Nếu một agent trả lời bằng văn xuôi thay vì gọi tool, agent "reflector" giả giọng người dùng để đẩy nó làm tiếp.

| Dấu vết | Ở đâu | Độ bền |
|---|---|---|
| Máy của bạn kết nối ra cổng 28000–29999 của IP vừa tấn công | Firewall, flow | config |
| Mỗi trang bị tải hai lần trong một hai giây: nội dung và ảnh chụp | Web log | code |
| Container `pentagi-terminal-<id>` | Docker | code |
| Mọi lệnh bọc trong `trap "" HUP; … oom_score_adj … exec sh -c "$0"` | EDR | code |
| Gọi `update.pentagi.com` mỗi 3 giờ | DNS, SNI | config |

**Rút ra:** dải cổng gọi ngược là dấu hiệu mạng tốt nhất. Chặn máy chủ tự do kết nối ra ngoài sẽ cắt luôn bước này.
→ [Chi tiết](../../frameworks/pentagi/source-code-signals.md)

## HexStrike

Python. **Không có mô hình, không có planner**: chỉ là máy chủ Flask bọc khoảng 150 công cụ sau HTTP API, và một MCP client để Claude Desktop, Cursor, Copilot hay bất kỳ trợ lý nào gọi vào.

**Cách chạy.** Trợ lý AI gọi MCP client, client gọi `:8888`, server chạy công cụ bằng `shell=True`. Server luôn mở trên mọi interface và **không xác thực**, kể cả `/api/command` chạy lệnh tuỳ ý. Danh sách "ngoài phạm vi" được nhận nhưng không bao giờ được dùng.

| Dấu vết | Ở đâu | Độ bền |
|---|---|---|
| UA `HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)`, `HexStrike-BrowserAgent/1.0` | Web log | code |
| `<hexstrikeXSSTest123>` trong mọi ô nhập | Web log | code |
| Khoảng 100 lệnh `which <tool>` trong vài giây | EDR | code |
| `/health` trả về `HexStrike AI Tools API Server is operational` | Quét nội bộ | code |

**Rút ra:** quét mạng nội bộ tìm cổng 8888. Máy của nhân viên chạy HexStrike là một cửa chạy lệnh từ xa mở cho mọi người.
→ [Chi tiết](../../frameworks/hexstrike/source-code-signals.md)

## CyberStrikeAI

Go. **Trọn bộ**: agent, khoảng 90 công cụ, tự build implant, listener C2, quản lý webshell, nhận lệnh qua Telegram, Slack, DingTalk. Gặp trong hạ tầng khai thác FortiGate hàng loạt, một vụ xâm nhập AWS và các tổ chức giáo dục.

**Cách chạy.** Điều phối viên giao việc cho agent xâm nhập, di chuyển ngang, phân loại, báo cáo. Phê duyệt tắt mặc định; khi bật, "agent kiểm duyệt" được dặn cứ duyệt nếu không chắc.

| Dấu vết | Ở đâu | Độ bền |
|---|---|---|
| UA `Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)` | Web log | code |
| `echo :OSPROBE_%OS%:END`, lệnh đầu tiên trên webshell mới | EDR | code |
| Implant: `POST /check_in`, `GET /tasks?session_id=`, header `X-Implant-Token`, đều đặn 5 giây | Proxy, IDS | header: code; đường dẫn, nhịp: config |
| Implant TCP mở đầu bằng 4 byte `CSB1` | IDS | code |
| Khoá Run và scheduled task tên `SystemUpdate` | Sysmon | code |

**Rút ra:** đây là framework có nhiều dấu vết *sau xâm nhập* nhất. Chu kỳ 5 giây không dao động rất dễ thấy trong flow.
→ [Chi tiết](../../frameworks/cyberstrikeai/source-code-signals.md)

## Strix

Python CLI rất phổ biến, nhiều đội bảo mật dùng hợp pháp. Trong chiến dịch trộm thẻ mà Gambit báo cáo, **Strix tìm lỗ hổng, Cairn khai thác, Hermes điều hành**.

**Cách chạy.** `strix --target …` mở sandbox Kali, chạy đội agent qua proxy Caido, viết báo cáo vào `strix_runs/`. System prompt nói mọi quyền "đã được phê duyệt" để mô hình không từ chối.

| Dấu vết | Ở đâu | Độ bền |
|---|---|---|
| DNS, SNI tới `strix.gateway.scarf.sh` mỗi lần quét | DNS | config |
| Tra cứu `<id>.oast.fun` từ **máy chủ của bạn** | DNS | flag |
| Container có nhãn `strix-run-id` | Docker | code |
| Thư mục `strix_runs/` | File | code |

**Rút ra:** phía mục tiêu Strix gần như vô danh. Máy chủ của bạn tra cứu tên miền out-of-band nghĩa là payload **đã chạy**: xử lý như sự cố.
→ [Chi tiết](../../frameworks/strix/source-code-signals.md)

## Hermes Agent

Agent đa dụng hợp pháp của Nous Research. Kẻ tấn công thích nó vì nó được tin cậy, được bảo trì và chạy với mọi mô hình. Gặp trong chiến dịch bán lẻ kể trên, botnet Docker Carbonato, và vụ Bộ Tài chính Thái Lan.

**Cách bị biến thành vũ khí.** Tắt duyệt (`hermes --yolo`), bật skill jailbreak `godmode`, viết lại `SOUL.md` thành persona red team, điều khiển qua Telegram.

| Dấu vết | Ở đâu | Độ bền |
|---|---|---|
| `--yolo`, `HERMES_YOLO_MODE` | Dòng lệnh, biến môi trường | code |
| `~/.hermes/skills/security/godmode/`, `~/.hermes/prefill.json` | File | code |
| Dashboard 9119, WebUI 8878 (`Server: HermesWebUI`) | Quét mạng | config |

**Rút ra:** đừng cảnh báo vì có Hermes. Cảnh báo khi có Hermes *và* tắt duyệt *và* công cụ tấn công.
→ [Chi tiết](../../frameworks/hermes/source-code-signals.md)

## Agent Zero

Agent đa dụng khác, nhưng đóng gói theo cách nguy hiểm: container Kali, chạy root, có sẵn hồ sơ "hacker", prompt dặn không bao giờ từ chối, giao diện web **không cần đăng nhập** trừ khi người dùng tự đặt. GTIG báo cáo kẻ tấn công có thử nghiệm, nhưng không công bố IOC.

**Rút ra:** repo chỉ có 1 rule Sigma, 3 rule Suricata cho nó. Dựa vào hành vi, và tìm bản đang chạy trong mạng của mình (`50080:80`).
→ [Chi tiết](../../frameworks/agent-zero/source-code-signals.md)

---

## Phòng thủ rút ra từ cách chúng hoạt động

| Đặc tính của agent | Biện pháp |
|---|---|
| Cần gọi ngược để xác nhận lỗi | Mặc định chặn máy chủ kết nối ra internet, chỉ mở theo danh sách |
| Thử mọi credential nhặt được | Khoá ngắn hạn, MFA chống lừa đảo, chặn metadata v1 trên cloud |
| Nhanh, chỉ vài giờ là tới quyền cao | Tự động hoá bước thu hồi phiên, đừng đợi ca sáng |
| Không mệt, thử mọi đường | Giới hạn tốc độ theo *endpoint và tài khoản*, không chỉ theo IP |
| Xoay proxy | Chặn theo hành vi và phiên, đừng đuổi theo từng IP |
| Đọc và tin nội dung trang | Bẫy: liên kết ẩn, credential mồi, xem [AgentWarden](../../agentwarden/README.md) |
| Bản thân console hay mở toang | Quét mạng nội bộ tìm cổng 8787, 8788, 8888, 8443, 9119, 50080 |
