# 1. Repo hoạt động ra sao

[← Mục lục](README.md) · Tiếp: [Cách phát hiện](02-cach-phat-hien.md)

## Ý tưởng

Các framework tấn công bằng AI đa phần có mã nguồn mở. Tác giả repo đọc mã ở một commit cụ thể, tìm những thứ framework **buộc phải để lại** (user agent, đường dẫn thăm dò, tên container, chuỗi trong prompt), rồi viết rule cho chúng. Phần này trả lời "đây là framework nào".

Kẻ tấn công có thể đổi tên mọi thứ, nên có lớp thứ hai: rule cho **hành vi** mà agent nào cũng có, như tốc độ, nhịp hay việc một coding agent khởi chạy sqlmap.

## Dây chuyền

```mermaid
flowchart LR
  A[Mã nguồn framework<br/>ở một commit] --> S[source-code-signals.md]
  B[Báo cáo công khai] --> S
  B --> C[(iocs/indicators.csv)]
  S --> C
  S --> R[Rule viết tay<br/>Sigma, KQL, Suricata,<br/>Zeek, YARA]
  C -->|build_feeds.py| F[feeds/, *-ip.rules,<br/>Zeek intel, STIX]
  R -->|convert.py| G[generated/<br/>SPL, KQL, ES-QL, Lucene]
  C -->|build_waf.py| W[waf/]
  G -->|build_sentinel, build_splunk,<br/>build_elastic| D[deploy/ và bản import Elastic]
  R --> T{tests/ + validate.py}
  F --> T
  T -->|build_release.py| P[File phát hành]
```

Hai nguồn do người viết là **rule** và **`iocs/indicators.csv`**. Mọi thứ khác được sinh ra, và CI kiểm tra bản sinh ra có khớp bản đã commit không.

## Cấu trúc thư mục

| Thư mục | Nội dung | Ai viết |
|---|---|---|
| `frameworks/<tên>/` | 80 thư mục, mỗi framework một cái | Người |
| `behaviors/` | Hành vi chỉ ra AI agent, không phụ thuộc framework | Người |
| `general/` | Bước xâm nhập mà ai cũng làm, người hay AI. Trúng rule này **không nói gì về AI** | Người |
| `iocs/indicators.csv` | 1.808 IOC: 722 high, 766 medium, 320 low | Người |
| `waf/` | Rule cho Cloudflare, AWS WAF, Azure WAF, dựng từ `signatures.yaml` | Lẫn lộn |
| `feeds/`, `generated/`, `deploy/` | Bản chuyển đổi cho từng nền tảng | Máy |
| `exposure/` | Danh sách console tấn công đang mở trên internet. **Không phải feed để chặn** | Máy, từ Shodan |
| `lab/` | Splunk/Elastic bằng Docker, bản ghi nmap, ffuf, gobuster, dirb, nikto, sqlmap thật | Lẫn lộn |
| `retired/` | Framework không còn đáng theo dõi (MAPTA, MCP for Security) | Người |
| `tests/`, `tools/` | Kiểm thử và các script dựng | Người |

### Bên trong một thư mục framework

| File | Vai trò |
|---|---|
| `README.md` | Tóm tắt, ai dùng, cách cài nhanh |
| `source-code-signals.md` | Từng dấu vết, kèm file và dòng mã nguồn, cùng cột **Fragility** |
| `coverage.md` | Bảng dấu vết nào được rule nào phủ |
| `hunting-order.md` | Nên săn theo thứ tự nào |
| `sentinel/hunting/*.kql`, `sentinel/analytics/*.yaml` | Truy vấn Microsoft Sentinel và Defender XDR |
| `sigma/` | Rule trung lập, chuyển được sang mọi SIEM |
| `suricata/<tên>.rules` | Rule mạng viết tay |
| `suricata/<tên>-ip.rules`, `zeek/intel/` | Sinh từ CSV |
| `yara/` | Quét file, lớp container, `/tmp`, web root |

Không phải thư mục nào cũng đủ: 62 trên 80 có `coverage.md` và `hunting-order.md`, và 11 thư mục mới chỉ có mô tả ([danh sách](03b-danh-muc-80-framework.md)).

## Theo dấu một tín hiệu từ đầu đến cuối

Trước mỗi lượt dò đường dẫn, agent của ARTEX gọi thử một trang chắc chắn không tồn tại để biết "không tìm thấy" trông ra sao. Nó hay chọn `/zzz-nonexistent-xyz123`.

| Bước | Ở đâu | Có gì |
|---|---|---|
| 1. Nguồn | Báo cáo của Wiz Research, 22/10/2026 | Thấy trong các vụ của nhóm Storm-0940 |
| 2. Ghi nhận | `frameworks/artex/source-code-signals.md` | Kèm ghi chú: agent tự chọn chuỗi này, **không có trong mã nguồn** |
| 3. IOC | `iocs/indicators.csv` | `uri_string,/zzz-nonexistent-xyz123,high,…,artex` |
| 4. Rule mạng | `frameworks/artex/suricata/artex.rules` | SID 3800020, tìm chuỗi trong `http.uri` |
| 5. Rule log | `frameworks/artex/sigma/web/web_artex_placeholder_probe_paths.yml` | Cùng ý, cho access log |
| 6. WAF | `waf/signatures.yaml` | Đưa vào nhóm chặn |
| 7. Bản sinh ra | `generated/splunk/…`, `generated/elastic_esql/…`, `deploy/sentinel/…` | Truy vấn cho từng SIEM |
| 8. Kiểm thử | `tests/sigma/fixtures/`, `tests/suricata/` | Có ca phải bắt và ca phải im lặng |

Nắm được bảng này là hiểu cả repo: 80 framework đều đi đúng con đường đó.

## Các script trong `tools/`

| Script | Việc |
|---|---|
| `build_feeds.py` | CSV → STIX, watchlist, danh sách trơn, rule IP, Zeek intel. Lọc theo độ tin cậy và hạn xem lại |
| `convert.py` | Sigma → SPL, KQL, ES\|QL, Lucene |
| `build_sentinel.py`, `build_splunk.py`, `build_elastic.py` | Gói cài cho từng nền tảng |
| `build_waf.py` | Rule cho ba loại WAF |
| `build_attack.py` | Bảng phủ MITRE ATT&CK và layer cho Navigator |
| `build_tls_table.py` | Bảng vân tay TLS, chỉ để tham khảo |
| `exposure_snapshot.py` | Cập nhật danh sách console bị lộ, cần Shodan |
| `build_release.py` | File phát hành trong `dist/` |
| `validate.py` | Kiểm tra cú pháp, SID trùng, IOC thiếu nguồn, file sinh ra bị cũ |

## File phát hành cho Suricata

| File | Chứa | Dùng để |
|---|---|---|
| `agentic-attack-detections.rules` | High và Medium | Cảnh báo |
| `…-hunting.rules` | Low | Chỉ săn tìm |
| `…-addresses.rules` | IP đã được báo cáo | Chỉ cảnh báo, vì IP cloud hay đổi chủ |
| `…-all.rules` | Gộp cả ba | Tiện thử, **đừng đặt thành drop** |

## Kế hoạch của repo gốc và phần AgentWarden bổ sung

Repo gốc ghi trong README những việc chưa làm. AgentWarden thử làm bốn việc trong số đó:

| Việc còn mở | AgentWarden |
|---|---|
| Nhiều công cụ tấn công trên một máy | Phát hiện `AW-B13` |
| Bẫy mà agent sẽ sa vào còn người thì không | Lệnh `tripwire`, phát hiện `AW-T1` đến `AW-T5` |
| Bộ tái tạo dấu vết an toàn | Lệnh `simulate`, `selftest` |
| Hướng dẫn cần kiểm tra gì khi rule báo | Mục "Kiểm tra" trong từng sự cố |
