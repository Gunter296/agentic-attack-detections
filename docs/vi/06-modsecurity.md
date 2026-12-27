# Dùng với ModSecurity

ModSecurity là WAF miễn phí, chạy bên trong nginx hoặc Apache. Nó xem từng request **trước khi** tới ứng dụng, nên chặn được ngay request đầu tiên. AgentWarden bắt phần lọt qua.

```mermaid
flowchart LR
  A[Người gửi] --> M
  subgraph W[nginx hoặc Apache]
    M[ModSecurity<br/>rule của repo + OWASP CRS] --> D[Danh sách chặn<br/>của AgentWarden]
  end
  D --> U[Ứng dụng]
  M -. trúng rule: trả 403 .-> A
  W -. access.log .-> G[AgentWarden]
  M -. audit.log .-> G
  G -- IP cần chặn --> D
```

| | Bắt gì | Chặn khi nào |
|---|---|---|
| Rule của repo | Dấu vết riêng của framework AI: user agent, đường dẫn dò, header, nội dung POST | Ngay request đầu |
| OWASP CRS | Tấn công web nói chung: SQL injection, XSS, đọc file | Ngay request đầu |
| AgentWarden | Hành vi qua nhiều request, IP cứ quay lại | Sau vài request, cắt cả IP |

Nên dùng cả ba. Rule của repo chỉ nhận dấu vết đã biết, không thay được CRS.

## Cài đặt trên Ubuntu, Debian

Chạy từ thư mục gốc của repo.

```bash
# nginx
sudo apt install libnginx-mod-http-modsecurity modsecurity-crs logrotate
# Apache
sudo apt install libapache2-mod-security2 modsecurity-crs logrotate
sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
```

Cả hai:

```bash
sudo install -d /etc/modsecurity/td
sudo cp waf/modsecurity/* /etc/modsecurity/td/
sudo cp agentwarden/deploy/modsecurity/td-local.conf /etc/modsecurity/
sudo cp agentwarden/deploy/modsecurity/logrotate /etc/logrotate.d/modsecurity
sudo install -d -o root -g adm -m 2750 /var/log/modsecurity
```

**Apache:** xong, vì nó tự đọc `/etc/modsecurity/*.conf` và CRS. Chạy `sudo apache2ctl -t && sudo systemctl restart apache2`.

**nginx:** thêm vào cuối `/etc/nginx/modsecurity_includes.conf`

```
include /etc/modsecurity/td-local.conf
include /etc/modsecurity/crs/crs-setup.conf
include /usr/share/modsecurity-crs/rules/*.conf
```

tạo `/etc/nginx/conf.d/modsecurity.conf`

```
modsecurity on;
modsecurity_rules_file /etc/nginx/modsecurity_includes.conf;
```

rồi chạy `sudo nginx -t && sudo systemctl restart nginx`.

## Thử xem đã chạy chưa

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://localhost/zzz-nonexistent-xyz123
sudo grep -c "td-agentic/probe-markers" /var/log/modsecurity/audit.log      # phải từ 1 trở lên
```

Lúc này chưa có gì bị chặn: mặc định mọi thứ chỉ ghi log.

## Bật chặn

Để chạy thử một thời gian, xem `audit.log` có khách thật nào bị trúng rule không. Rồi đổi **cả hai**:

1. `SecRuleEngine DetectionOnly` thành `SecRuleEngine On`, trong `/etc/nginx/modsecurity.conf` (nginx) hoặc `/etc/modsecurity/modsecurity.conf` (Apache). Công tắc này bật chặn cho **cả CRS**, phần dễ chặn nhầm nhất.
2. Công tắc trong `/etc/modsecurity/td/td-agentic-setup.conf`, từ 0 thành 1:

| Công tắc | Chặn gì | Nên bật? |
|---|---|---|
| `td_block` | Dấu vết không có lý do hợp lệ. Kiểm tra trước nếu ứng dụng của bạn dùng JWT không chữ ký | Có |
| `td_challenge` | Công cụ quét, và IP từng bị báo cáo | Cân nhắc: IP thuê đổi chủ, có thể chặn nhầm khách |
| `td_opt_in` | Dịch vụ WSUS | Chỉ khi site đứng trước máy chủ WSUS |

Reload web server. Muốn tắt gấp: đổi `SecRuleEngine` về `DetectionOnly` rồi reload.

## Nối với AgentWarden

Cho `watch` đọc **cả hai** log:

```bash
agentwarden -c /etc/agentwarden.yaml watch /var/log/nginx/access.log /var/log/modsecurity/audit.log
```

- `access.log` là nguồn chính. Nó có mọi request, kể cả request bị ModSecurity chặn.
- `audit.log` thêm cái `access.log` không có: rule nào đã trúng, header lạ, nội dung POST.
- Một request trúng cùng dấu vết ở hai log chỉ tính là một bằng chứng.

Muốn AgentWarden chặn luôn IP thì dùng cấu hình ở [tài liệu 5](05-vi-tri-va-cau-hinh.md). Chạy như dịch vụ thì thêm đường dẫn `audit.log` vào dòng `ExecStart`.

## Lưu ý

- **Sau Cloudflare hay load balancer:** phải lấy đúng IP thật trước, theo [tài liệu 5](05-vi-tri-va-cau-hinh.md). ModSecurity sẽ dùng theo IP đó.
- **Log có dữ liệu nhạy cảm:** `audit.log` có cookie và token trong header. File cấu hình đã bỏ nội dung POST và chỉ cho nhóm `adm` đọc, nhưng đoạn trúng rule vẫn được ghi.
- **Xoay log:** đừng bỏ `copytruncate`. ModSecurity trên nginx giữ file cũ kể cả khi reload.
- **Múi giờ:** log của ModSecurity 3 không ghi múi giờ. Hãy chạy AgentWarden trên cùng máy với nginx.
- **Cập nhật rule:** chép lại `td-agentic.conf` và `td-agentic-ips.txt`. **Đừng** chép đè `td-agentic-setup.conf`, vì nó giữ công tắc của bạn.

## Đã thử thế nào

`tests/waf/run_modsecurity.py` gửi 281 request qua nginx với ModSecurity 3.0 và Apache với ModSecurity 2.9 thật: mỗi request trúng đúng nhóm rule mong đợi, bật `td_block` thì chỉ nhóm đó bị chặn. Các bước cài ở trên đã chạy trên Ubuntu cùng CRS 3.3 và AgentWarden, kể cả xoay log. Chưa thử trên máy chủ production, và chưa thử với Coraza.
