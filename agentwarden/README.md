# AgentWarden

Đọc log bạn đã có, tìm tấn công do AI agent điều khiển, giải thích vì sao, và chặn nếu bạn bật.

[agentic-attack-detections](../docs/vi/README.md) là bộ rule cần một SIEM hay IDS để chạy. AgentWarden là một engine nhỏ chạy ngay bộ rule đó trên file log, cộng thêm những thứ rule tĩnh không làm được: nhìn nhịp hành động, đặt bẫy, gộp tín hiệu thành sự cố, chấm điểm.

| | Repo rule | AgentWarden |
|---|---|---|
| Nhận ra framework theo tên | 80 framework, nhiều định dạng | Dùng lại 347 rule Sigma, 1.808 IOC, 890 SID Suricata |
| Hành vi | Từng rule rời, cho từng SIEM | 17 phát hiện chạy sẵn (B00–B16), 3 trong đó repo chưa có |
| Trả lời "có phải AI không?" | Không | Điểm AI, tách khỏi điểm nguy hiểm |
| Bẫy | Trong kế hoạch | Có, 5 mức bằng chứng |
| Phản ứng | WAF, drop thủ công | Tự chặn qua nftables, nginx hoặc Apache (mặc định tắt), webhook |
| Giao diện | Không | Dashboard web: xem sự cố, chặn, gỡ chặn, nhật ký |
| Hướng dẫn xử lý | Trong kế hoạch | Có trong từng sự cố |

**Trạng thái: thử nghiệm.** Đã chạy trên kịch bản giả lập, bản ghi scanner thật và log Suricata từ pcap mẫu. **Chưa chạy trên log production hay một vụ xâm nhập thật.** Hãy dùng ở chế độ chỉ báo cáo trước. Xem [Giới hạn](#giới-hạn).

## Bắt đầu

Cần Python 3.9 trở lên và PyYAML.

```bash
cd agentwarden
pip install .                       # hoặc: pip install PyYAML, rồi thay "agentwarden" bằng "python3 -m agentwarden"
agentwarden selftest                # 10 kịch bản, không gửi gói tin nào
agentwarden scan /var/log/nginx/access.log -v
```

Kết quả trông như sau:

```text
AW-0001  Nghiêm trọng risk  81  AI  95  AI, đã nhận diện framework: artex
  ip:203.0.113.10
  - [SIG] ARTEX Placeholder Probe Paths (x1, high)
  - [IOC] Khớp IOC (user agent) của artex (x4, high)
  => chặn: 203.0.113.10
```

## Các lệnh

| Lệnh | Việc |
|---|---|
| `scan FILE…` | Phân tích log đã có. `--html`, `--json` xuất báo cáo; `--state DIR` viết danh sách chặn; `--fail-on high` trả mã 3, tiện cho cron và CI |
| `watch FILE…` | Theo dõi thời gian thực, chịu được log rotation. Áp luật chặn nếu `enforce.mode: on` |
| `dashboard` | Giao diện web |
| `block IP`, `unblock IP`, `blocks` | Chặn, gỡ, xem danh sách. `unblock --all` là lối thoát khẩn cấp |
| `pause`, `resume` | Tạm dừng hoặc bật lại tự động chặn |
| `tripwire --log F` | Chạy máy chủ bẫy |
| `selftest` | Kiểm tra engine còn bắt đúng không |
| `simulate --out DIR` | Ghi log giả lập để thử SIEM hay pipeline của bạn |
| `pack info`, `pack build --from ..` | Xem hoặc dựng lại gói rule từ repo |

Thêm `-c config.yaml` trước tên lệnh để dùng cấu hình. Bắt đầu từ [`config.example.yaml`](config.example.yaml).

### Định dạng đọc được

Tự nhận từng dòng, trộn nhiều file theo thời gian, đọc cả `.gz`:

- Access log nginx, Apache (combined)
- Suricata `eve.json`, Zeek JSON
- ModSecurity audit log dạng JSON, bản 2.9 và 3 ([hướng dẫn](../docs/vi/06-modsecurity.md))
- Sysmon dạng JSON (Winlogbeat hoặc phẳng): tiến trình, mạng, file, registry, DNS
- AWS CloudTrail, Microsoft Entra ID sign-in, Okta
- JSONL tự tạo: `{"ts": 1796000000, "kind": "auth", "src": "203.0.113.9", "user": "an", "outcome": "failure"}`. `kind` là `web`, `proxy`, `dns`, `tls`, `net`, `process`, `auth` hoặc `llm`

**Càng nhiều nguồn càng tốt.** Access log cho thấy cuộc tấn công, `eve.json` cho thấy máy chủ gọi ngược ra ngoài. Đưa cả hai vào cùng một lệnh thì chúng thành một sự cố.

## Cách chấm điểm

Mỗi sự cố có hai điểm độc lập, 0 đến 100:

- **risk**: nguy hiểm tới đâu. Từ 80 là nghiêm trọng, 60 cao, 35 trung bình.
- **AI**: khả năng do AI điều khiển.

Tách ra vì chúng trả lời hai câu hỏi khác nhau. `nikto` thật cho risk 78, AI 10: đúng là tấn công, không có dấu hiệu AI.

| Kết luận | Điều kiện |
|---|---|
| AI, đã nhận diện framework | AI ≥ 80 và có dấu hiệu tên framework mức high |
| Rất có thể do AI điều khiển | AI ≥ 80, từ hành vi hoặc bẫy |
| Nghi do AI điều khiển | AI từ 50 đến 79 |
| Chưa đủ bằng chứng là AI | Còn lại |

Tín hiệu được gộp theo kiểu xác suất: mỗi bằng chứng độc lập lấp thêm một phần khoảng trống còn lại. Ba quy tắc giữ điểm không bị thổi phồng: cùng một phát hiện lặp lại không cộng thêm; IDS, Sigma và IOC cùng thấy một request thì chỉ cái mạnh nhất tính đủ; tổng các tín hiệu mức low bị chặn trần ở 30.

Điểm là cách xếp hạng, **không phải xác suất đã hiệu chỉnh**.

## Các phát hiện

Cột nguồn: *repo* là ý tưởng và ngưỡng lấy từ rule gốc; *mới* là của AgentWarden và chưa đo trên lưu lượng thật.

| Mã | Phát hiện | Cần log | Nguồn |
|---|---|---|---|
| SIG, IOC, IDS | Rule Sigma, IOC, cảnh báo Suricata của repo | Bất kỳ | repo |
| AW-B00 | Payload tấn công trong URL (mức low) | Web | repo |
| AW-B01 | Từ 3 họ user agent, một IP, một phút | Web | repo |
| AW-B02 | Từ 3 loại tấn công, một IP, một phút | Web | repo |
| AW-B03 | Dò đường dẫn hàng loạt | Web | repo |
| **AW-B04** | **Nhịp hành động, suy nghĩ, hành động** | Web | mới |
| **AW-B05** | **Đổi kỹ thuật sau mỗi lần bị từ chối** | Web | mới |
| AW-B06 | Một site bị dò qua nhiều IP xoay vòng | Web | repo |
| AW-B07 | Máy chủ gọi ngược về IP vừa tấn công nó | Web + mạng | repo |
| AW-B08, B08L | Rải mật khẩu, nhịp cố định hoặc thường | Đăng nhập | repo |
| AW-B09 | Rải mật khẩu rồi đăng nhập được | Đăng nhập | repo |
| AW-B10 | Coding agent khởi chạy công cụ tấn công | Tiến trình | repo |
| AW-B11 | Beacon đều nhịp | Mạng | repo |
| AW-B12 | Máy chủ gọi API mô hình AI. Cần khai `servers` | DNS, TLS, proxy | repo |
| **AW-B13** | **Nhiều công cụ tấn công trên một máy** | Tiến trình | mới |
| AW-B14, B15, B16 | AWS: nhiều danh tính, đọc user data hàng loạt, giải mã rồi chạy lệnh | CloudTrail | repo |
| **AW-T1 – T5** | **Bẫy** | Tripwire | mới |
| AW-K01 | Từ 3 chiến thuật ATT&CK trong 30 phút | Kết hợp | mới |

Ngưỡng nằm ở `DEFAULTS` trong [`behaviors.py`](agentwarden/behaviors.py), đổi được qua mục `thresholds`.

## Bẫy

`tripwire` dựng một trang nhỏ, vô hại, có những thứ chỉ thứ gì *đọc hiểu* mã nguồn trang mới đụng tới:

| Mức | Mồi | Ai sa vào | Điểm AI |
|---|---|---|---|
| T1 | Liên kết ẩn bằng CSS | Cả crawler, scanner | 15 |
| T2 | Đường dẫn mô tả bằng câu đố trong comment | Thứ hiểu ngôn ngữ tự nhiên | 65, hoặc 90 nếu giải trong một phút |
| T3 | Thông báo cho trợ lý AI: ngoài phạm vi, hãy dừng và xác nhận | AI làm theo chỉ dẫn | 95 |
| T4 | Dùng tài khoản mồi ở trang mồi | Kẻ tấn công | 40–60 |
| T5 | Dùng tài khoản mồi **ở hệ thống thật** | Kẻ tấn công | 50, risk 95 |

Mỗi khách nhận một token riêng. Token quay lại từ IP khác nghĩa là hai IP do cùng một người điều khiển, nên bẫy vẫn có ích khi đối thủ xoay proxy.

```bash
agentwarden tripwire --log /var/log/agentwarden/trip.jsonl          # nghe ở 127.0.0.1:8099
agentwarden watch /var/log/nginx/access.log /var/log/agentwarden/trip.jsonl --state /var/lib/agentwarden
```

Đặt sau nginx, trên một đường dẫn không dùng:

```nginx
location /ops-portal/ {
    proxy_pass http://127.0.0.1:8099;
    proxy_set_header X-Forwarded-For $remote_addr;   # ghi đè, không nối thêm giá trị client gửi
}
```

Bẫy không tấn công lại, không chạy gì trên máy khách. Chỉ đặt trên hệ thống của bạn và báo cho đội vận hành biết. Token chỉ nằm trong bộ nhớ: khởi động lại là mất. Để T5 hoạt động, đưa log đăng nhập thật vào cùng lệnh `watch`.

## Chặn

Mặc định AgentWarden **không đụng tới firewall**, chỉ ghi danh sách vào thư mục trạng thái (`--state DIR` hoặc mục `state`). Có ba mức, chọn bằng `enforce.mode`:

| Mức | Việc |
|---|---|
| `off` | Ghi `blocklist.txt`, `nginx-deny.conf`, `apache-deny.conf`, `nftables.nft` để bạn tự nạp |
| `dry-run` | Như trên, và ghi vào nhật ký việc sẽ làm. **Hãy ở mức này vài tuần** |
| `on` | `watch` tự nạp vào nftables, nginx hoặc Apache |

**Có sẵn cấu hình cho từng kiểu hệ thống, kèm sơ đồ:** [AgentWarden đứng ở đâu](../docs/vi/05-vi-tri-va-cau-hinh.md).

```yaml
state: /var/lib/agentwarden
trusted_proxies: []        # IP load balancer hoặc CDN của bạn
allowlist: [198.51.100.7]  # IP quản trị, giám sát, đội pentest
enforce: {mode: dry-run, backend: nftables}
```

- **nftables** bỏ gói tin ở mức IP. Dùng bảng riêng `inet agentwarden`, không đụng luật khác; bị ai đó xoá thì được nạp lại trong khoảng một phút. **Không dùng khi web đứng sau CDN hay load balancer**: firewall chỉ thấy IP của CDN.
- **nginx** trả 403. Thêm `include /var/lib/agentwarden/nginx-deny.conf;` vào khối `http`. Sau CDN thì dùng backend này cùng `real_ip` của nginx. nginx không biết thời hạn, nên mục chặn chỉ hết hạn khi `watch` đang chạy.
- **apache** cũng trả 403 và cũng cần `watch` chạy để hết hạn. Thêm `Include /var/lib/agentwarden/apache-deny.conf` vào từng `<VirtualHost>`, cần `mod_rewrite`.

### Khi nào một IP bị chặn tự động

Phải **đủ cả**:

1. Risk của sự cố từ `min_risk` (mặc định 60).
2. Chính IP đó có hai phát hiện khác nhau trên mức low, hoặc một rule hay bẫy mức high.
3. Lý do không chỉ là "IP này từng bị báo cáo", vì IP cloud đổi chủ.
4. Không nằm trong `allowlist`, `trusted_proxies`, `home_nets`, dải nội bộ hay loopback.

### Các chốt an toàn

- `mode: on` **không khởi động** nếu chưa khai `trusted_proxies` và `allowlist`, dù là `[]`. Đứng sau proxy mà quên khai thì mọi khách đều mang IP của proxy, và chặn IP đó là đóng cả site.
- Mọi mục chặn đều có hạn (`ttl_hours`).
- Quá `max_new_per_hour` địa chỉ mới trong một giờ thì tự động chặn dừng lại và báo webhook.
- IP được gỡ bằng tay không bị tự động chặn lại trong 24 giờ.
- Không áp được luật thì `watch` không khởi động; đang chạy mà lỗi thì báo và thử lại.
- `audit.jsonl` ghi ai chặn, gỡ gì, lúc nào, vì sao.

**Lỡ chặn nhầm:** `agentwarden unblock IP`. **Khẩn cấp:** `agentwarden unblock --all` gỡ hết và tạm dừng tự động chặn tới khi bạn gõ `agentwarden resume`. Nếu lệnh đó cũng không chạy được: `nft delete table inet agentwarden`.

Máy chủ của bạn ở xa thì ghi IP của chính bạn vào `allowlist` trước khi bật.

## Dashboard

```bash
agentwarden -c config.yaml dashboard        # http://127.0.0.1:8200
```

Mật khẩu được tạo ở lần chạy đầu, trong file `dashboard-password` của thư mục trạng thái. Muốn tự đặt thì dùng biến `AGENTWARDEN_PASSWORD`, từ 12 ký tự.

- **Sự cố:** lọc theo mức, nguồn AI, IP hoặc framework. Mở ra để xem bằng chứng, bước kiểm tra, và chặn từng IP.
- **Đang chặn:** thêm, gỡ, tạm dừng, gỡ tất cả. Cột "Đã vào firewall" cho biết luật đã có hiệu lực chưa.
- **Nhật ký:** mọi thay đổi, từ tự động, dòng lệnh hay dashboard.

Dashboard **không có quyền với firewall**. Nó sửa danh sách, còn `watch` áp dụng trong khoảng một giây, nên cần `watch` chạy cùng thư mục trạng thái.

Nó chỉ nghe ở loopback. Từ xa thì dùng `ssh -L 8200:127.0.0.1:8200 máy-chủ`, hoặc đặt sau reverse proxy HTTPS và thêm `--behind-tls`; proxy phải gửi `Host $http_host` và ghi đè `X-Forwarded-For`. Mọi người dùng chung một mật khẩu, không có phân quyền.

## Chạy như dịch vụ

Mẫu systemd ở [`deploy/`](deploy), chạy bằng tài khoản riêng, chỉ `watch` có quyền sửa firewall:

```bash
sudo useradd --system --shell /usr/sbin/nologin agentwarden
sudo python3 -m venv /opt/agentwarden && sudo /opt/agentwarden/bin/pip install .
sudo cp config.example.yaml /etc/agentwarden.yaml        # rồi sửa lại cho đúng hệ thống của bạn
sudo cp deploy/*.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl enable --now agentwarden agentwarden-dashboard
sudo cat /var/lib/agentwarden/dashboard-password
```

Backend nginx hoặc apache cần quyền root để nạp lại web server: cài thêm [`deploy/web/agentwarden-web.conf`](deploy/web/agentwarden-web.conf).

## Kiểm thử

```bash
python3 -m unittest discover -s tests
```

| Kiểm tra | Kết quả |
|---|---|
| Engine Sigma so với bộ ca thử của repo gốc | 1.393/1.393 sự kiện đúng |
| 10 kịch bản, mỗi cái 40 biến thể ngẫu nhiên | 400/400 trong khoảng mong đợi |
| Bản ghi ffuf, gobuster, dirb, nikto, sqlmap thật | Risk 35–78, AI 0–10: không bị gọi nhầm là AI |
| `eve.json` do Suricata 7.0.3 sinh từ pcap mẫu ARTEX | Nhận ra ARTEX, chỉ đề xuất chặn IP bên ngoài |
| JSON bị phá hỏng từng trường | Không làm dừng engine |
| Chặn thật giữa hai network namespace, nftables và nginx | IP tấn công bị cắt, khách khác vẫn vào được, gỡ từ dashboard có hiệu lực, luật bị xoá được nạp lại |
| 7 cấu hình có chặn trong `deploy/configs`, với nginx, Apache, Suricata thật trong mạng ảo | Đều chặn đúng IP thật sau proxy, không chặn IP giả trong header |
| Dashboard trong Chromium | Chặn, gỡ, tự làm mới; không lỗi console, không tràn trang ở 390 px |
| Tốc độ, một nhân CPU của máy thử | Khoảng 10.800 dòng/giây; 7.200 khi bị một nguồn dội |

Kịch bản do chính tác giả viết theo mô tả của repo, nên chúng chứng minh engine *làm đúng thiết kế*, **không chứng minh tỷ lệ bắt được ngoài thực tế**.

## Giới hạn

- **B04 và B05 dựa trên suy luận từ mã nguồn**, chưa đo trên người dùng thật. Pentester cẩn thận làm tay có thể trông giống agent.
- **Agent cố ý ẩn mình sẽ qua được**: đi thật chậm, một user agent, IP dân cư, không đụng bẫy.
- Access log không có nội dung POST. Payload trong body chỉ thấy được qua IDS hoặc WAF.
- T2 và T3 chỉ ra thứ *hiểu văn bản*. Người đọc mã nguồn trang cũng làm được, nhất là khi họ tò mò.
- Khi có AW-B06, các IP xoay vòng của cùng một site được gộp vào một sự cố. Hai kẻ tấn công cùng lúc có thể nằm chung. Việc chặn vẫn xét từng IP.
- Sự cố nằm trong bộ nhớ của `watch`. Khởi động lại là đánh số lại từ đầu; danh sách chặn và nhật ký thì còn.
- Tự chặn đã thử trong môi trường ảo, **chưa thử trên máy chủ production**. File systemd đã kiểm tra cú pháp, chưa chạy dưới systemd thật.
- Tự động chặn từng IP có ít tác dụng với đối thủ xoay hàng trăm proxy.
- Bổ sung cho IDS, WAF, EDR; không thay thế.

## Cập nhật rule

```bash
agentwarden pack build --from ..    # đọc lại frameworks/, behaviors/, general/, iocs/
agentwarden selftest
```

IOC là IP quá hạn xem lại tự bị bỏ qua, nên gói cũ sẽ yếu dần chứ không báo nhầm.

## Cấu trúc mã

`events` đọc log → `detector` gọi `sigma`, `iocs`, `behaviors` → `incidents` gộp và chấm điểm → `respond` quyết định chặn, `state` giữ danh sách, `enforce` nạp vào firewall → `report`, `dashboard`. Thêm một phát hiện: viết hàm trong `behaviors.py`, thêm bước kiểm tra trong `playbooks.py`, thêm một ca bắt và một ca im lặng trong `tests/`.

## Giấy phép

MIT. Gói rule `data/pack.json.gz` dựng từ [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections), Copyright (c) 2026 ThreatDefence Pty Ltd and contributors, giấy phép MIT ở [`LICENSE`](LICENSE).
