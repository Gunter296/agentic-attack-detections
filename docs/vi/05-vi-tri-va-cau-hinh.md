# AgentWarden đứng ở đâu, và cấu hình cho từng trường hợp

![Đường đi của gói tin và vị trí của AgentWarden](so-do-vi-tri.svg)

## Đọc sơ đồ

1. Gói tin đi qua card mạng, firewall của kernel, web server rồi tới ứng dụng. **AgentWarden không nằm trên đường này**, nên nó hỏng thì web vẫn chạy.
2. Web server ghi mỗi request vào `access.log`. Nếu có Suricata, nó nghe bản sao gói tin và ghi `eve.json`. AgentWarden chỉ đọc hai loại log đó (**điểm 1**).
3. Khi đủ bằng chứng, IP vào danh sách chặn (**điểm 2**). Bạn cũng thêm và gỡ được từ dashboard.
4. Lệnh `watch` nạp danh sách vào một trong hai nơi: firewall (**3a**) hoặc web server (**3b**). Từ đó chính firewall hay web server là thứ chặn.

**Hệ quả:** những request đầu tiên, dùng làm bằng chứng, đã vào tới ứng dụng rồi. Mặc định `watch` xử lý log mỗi 5 giây; với `--every 1`, thử nghiệm cho thấy từ request tấn công tới lúc bị chặn mất 0,2 đến 0,7 giây. Muốn chặn ngay request đầu tiên thì cần WAF, xem [`waf/`](../../waf).

### Vì sao có CDN thì phải chặn ở 3b

Sau Cloudflare hay load balancer, mọi gói tin tới máy chủ đều mang **IP của Cloudflare**. Chặn ở firewall thì hoặc không trúng ai, hoặc trúng tất cả. IP thật chỉ nằm trong header HTTP, và chỉ web server đọc được.

## Chọn cấu hình

| Hệ thống của bạn | File cấu hình | Chặn ở | Cấu hình web server đi kèm |
|---|---|---|---|
| nginx hoặc Apache, khách vào thẳng | [`1-web-truc-tiep.yaml`](../../agentwarden/deploy/configs/1-web-truc-tiep.yaml) | 3a, nftables | Không cần |
| nginx sau Cloudflare | [`2-nginx-sau-cloudflare.yaml`](../../agentwarden/deploy/configs/2-nginx-sau-cloudflare.yaml) | 3b, nginx | [`nginx-cloudflare.conf`](../../agentwarden/deploy/web/nginx-cloudflare.conf) |
| nginx sau load balancer | [`3-nginx-sau-load-balancer.yaml`](../../agentwarden/deploy/configs/3-nginx-sau-load-balancer.yaml) | 3b, nginx | [`nginx-load-balancer.conf`](../../agentwarden/deploy/web/nginx-load-balancer.conf) |
| Apache sau Cloudflare | [`4-apache-sau-cloudflare.yaml`](../../agentwarden/deploy/configs/4-apache-sau-cloudflare.yaml) | 3b, Apache | [`apache-cloudflare.conf`](../../agentwarden/deploy/web/apache-cloudflare.conf) |
| Apache sau load balancer | [`5-apache-sau-load-balancer.yaml`](../../agentwarden/deploy/configs/5-apache-sau-load-balancer.yaml) | 3b, Apache | [`apache-load-balancer.conf`](../../agentwarden/deploy/web/apache-load-balancer.conf) |
| Web trong Docker, khách vào thẳng | [`6-docker.yaml`](../../agentwarden/deploy/configs/6-docker.yaml) | 3a, nftables của máy chủ | Không cần |
| Gateway Linux có Suricata | [`7-gateway-suricata.yaml`](../../agentwarden/deploy/configs/7-gateway-suricata.yaml) | 3a, nftables của gateway | Không cần |
| Log cloud, Sysmon, Windows, hoặc mới thử | [`8-chi-phat-hien.yaml`](../../agentwarden/deploy/configs/8-chi-phat-hien.yaml) | Không chặn | Không cần |

Các file 1 đến 7 đều để `mode: dry-run`: chỉ ghi nhật ký, chưa chặn ai.

## Các bước

1. Chép file cấu hình thành `/etc/agentwarden.yaml`, sửa mọi dòng có chữ `SỬA`. Quan trọng nhất là `allowlist`: ghi IP của chính bạn.
2. Tạo sẵn các file chặn rỗng: `sudo agentwarden -c /etc/agentwarden.yaml blocks`.
3. Trường hợp 2 đến 5: thêm file cấu hình web server theo hướng dẫn ở đầu file đó, kiểm tra bằng `nginx -t` hoặc `apache2ctl -t`, rồi reload.
4. Mở `access.log`, xem cột đầu có phải IP thật của khách không. **Nếu vẫn là IP của Cloudflare hay load balancer thì dừng lại**, bước 3 chưa đúng.
5. Chạy `watch` với file log của bạn. Muốn chạy như dịch vụ thì xem [README của AgentWarden](../../agentwarden/README.md#chạy-như-dịch-vụ); trường hợp 2 đến 5 cần thêm [`agentwarden-web.conf`](../../agentwarden/deploy/web/agentwarden-web.conf).
6. Sau vài tuần xem nhật ký không có ai bị oan thì đổi `mode: on` và khởi động lại `watch`.

## Lưu ý theo trường hợp

- **Cloudflare:** dải IP trong file lấy ngày 25/12/2026. Thỉnh thoảng đối chiếu với <https://www.cloudflare.com/ips/>, và sửa ở cả hai file. Nên chỉ cho Cloudflare vào cổng 80 và 443, vì ai biết IP gốc có thể đi vòng qua nó.
- **Apache:** dòng `Include` phải nằm trong **từng** `<VirtualHost>`, kể cả cổng 443. VirtualHost thiếu dòng đó thì không được bảo vệ, và tool không phát hiện được.
- **Docker:** nếu log toàn IP nội bộ như 172.17.0.1 thì Docker đang che IP khách. Đọc chú thích trong file 6.
- **Gateway:** Suricata không đọc được nội dung HTTPS, nên chỉ thấy tên miền và kết nối. Muốn phát hiện tấn công web qua HTTPS thì chạy thêm AgentWarden trên máy web.
- **Nhiều máy chủ web:** mỗi máy giữ một danh sách riêng, chưa tự đồng bộ.

## Đã thử thế nào

Cấu hình 1 đến 7 được chạy với `mode: on` trong mạng ảo, dùng nginx, Apache và Suricata thật, có proxy giả làm Cloudflare hoặc load balancer. Lần nào kẻ tấn công cũng bị chặn, khách khác vẫn vào được, IP giả trong header không bị chặn oan, và gỡ chặn có hiệu lực. Docker được mô phỏng bằng luật chuyển cổng giống của nó, không phải Docker thật. Chưa thử với Cloudflare thật hay máy chủ production.
