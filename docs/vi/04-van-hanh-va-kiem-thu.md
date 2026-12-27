# 4. Vận hành và kiểm thử

[← Mục lục](README.md) · Trước: [Danh mục framework](03b-danh-muc-80-framework.md) · Tiếp: [AgentWarden](../../agentwarden/README.md)

Mọi lệnh chạy từ thư mục gốc của repo.

## Thử trong một phút

```bash
# Rule mạng trên pcap mẫu (cần Suricata)
mkdir -p out
suricata -r frameworks/artex/tests/artex-sample.pcap -S frameworks/artex/suricata/artex.rules -l out -k none
cat out/fast.log          # 25 cảnh báo

# AgentWarden trên kịch bản giả lập (cần Python 3.9+, PyYAML)
cd agentwarden && python3 -m agentwarden selftest
```

## Triển khai theo nền tảng

| Bạn có | Làm gì |
|---|---|
| **Suricata** | Nạp `frameworks/*/suricata/*.rules` và `behaviors/suricata/*.rules`, hoặc file phát hành |
| **Microsoft Sentinel** | Triển khai `deploy/sentinel/agentic-attack-detections.json`. Analytics rule được tạo ở trạng thái **tắt**, bật dần sau baseline |
| **Defender XDR** | Dán `frameworks/*/sentinel/hunting/*.kql` vào advanced hunting |
| **Splunk** | Cài app từ file phát hành, trỏ macro `aad_indexes` vào index của bạn |
| **Elastic** | Import file `.ndjson`, mọi rule ở trạng thái tắt |
| **SIEM khác có Sigma** | `sigma convert` trên `frameworks/*/sigma`, `behaviors/sigma`, `general/sigma` |
| **Zeek** | `zkg install` repo, đặt `server_nets`, nạp `zeek/intel/*.intel` |
| **WAF** | [`waf/README.md`](../../waf/README.md). Bắt đầu ở chế độ ghi log |
| **Chỉ có file log** | [AgentWarden](../../agentwarden/README.md) |

### Lộ trình gợi ý

1. **Tuần 1.** Bật rule High ở chế độ cảnh báo. Chạy truy vấn quét IOC trên 90 ngày log cũ.
2. **Tuần 2–3.** Chạy từng rule Medium và hành vi trên 30 ngày log. Ghi lại nguồn hợp pháp (scanner thuê ngoài, giám sát, NAT văn phòng) vào danh sách loại trừ.
3. **Tuần 4.** Chuyển thành cảnh báo những rule đã yên. Cân nhắc chặn, chỉ với High và chỉ khi chưa báo nhầm.
4. **Hằng tháng.** Cập nhật repo và kiểm tra IOC hết hạn.

## Chạy bộ kiểm thử của repo

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r tools/requirements.txt
```

Cột cuối là kết quả khi viết tài liệu này, ở commit `d1c71d9` với Suricata 7.0.3:

| Lệnh | Kiểm tra | Kết quả |
|---|---|---|
| `python3 -m unittest discover -s tests/feeds` | Độ tin cậy, hạn, SID | Đạt, 9 test |
| `python3 tests/sigma/run_tests.py` | Sigma với sự kiện mẫu | Đạt, 1.417 sự kiện |
| `python3 tests/suricata/run_tests.py` | Mỗi rule: ca phải bắt và ca phải im | Đạt, 1.532 ca |
| `python3 tests/eve/run_tests.py` | Truy vấn trên `eve.json` | Đạt, 18 ca |
| `python3 tests/waf/run_tests.py` | WAF, không cần mạng | Đạt |
| `python3 tools/validate.py` | Cú pháp toàn repo | 1 lỗi: không tải được dữ liệu MITRE ATT&CK (HTTP 403) do mạng của môi trường thử, không phải lỗi rule |
| `tests/kql`, `tests/nuclei`, Zeek, `lab/` | KQL, console, Zeek, SIEM | **Chưa chạy**: cần Kusto emulator, nuclei, Zeek, Docker |

## Thêm một IOC

1. Thêm một dòng vào `iocs/indicators.csv`. Bắt buộc có nguồn. IP cần `review_by` là ngày báo cáo cộng 180 ngày. Một IOC của nhiều framework thì ghi tên cách nhau bằng dấu cách.
2. `python3 tools/build_feeds.py`
3. `python3 tools/validate.py`
4. Commit cả CSV lẫn các file sinh ra.

User agent ngắn hơn 8 ký tự hoặc bắt đầu bằng `Mozilla/` phải so khớp trọn chuỗi, không so khớp một phần.

## Thêm một rule

1. Ghi dấu vết vào `source-code-signals.md`: file, dòng, commit, Fragility.
2. Viết rule. Suricata lấy SID tiếp theo trong dải của framework.
3. Viết **hai** ca thử: một phải bắt, một gần giống phải im lặng.
4. `python3 tools/convert.py`, rồi các script `build_*` liên quan.
5. Chạy `validate.py` và test tương ứng.

Quy trình đầy đủ cho framework mới: [`docs/adding-a-framework.md`](../adding-a-framework.md).

## Đồng bộ với repo gốc

Fork này tách từ `ThreatDefence/agentic-attack-detections`. Lấy rule mới:

```bash
git remote add upstream https://github.com/ThreatDefence/agentic-attack-detections
git fetch upstream && git merge upstream/main
cd agentwarden && python3 -m agentwarden pack build --from .. && python3 -m agentwarden selftest
```

`docs/vi/` và `agentwarden/` là thư mục mới nên không xung đột với repo gốc.

## Lỗi hay gặp

| Hiện tượng | Nguyên nhân |
|---|---|
| Suricata không báo gì trên HTTPS | Rule HTTP cần lưu lượng đã giải mã. DNS và SNI vẫn hoạt động |
| Suricata không báo gì trên pcap | Thiếu `-k none`, checksum trong pcap không hợp lệ |
| CI báo `generated/` bị cũ | Chạy lại `tools/convert.py` rồi commit |
| Rule IP im lặng sau vài tháng | IP quá `review_by` đã bị loại, đúng thiết kế |
| Báo nhầm từ một IP duy nhất | Thường là NAT văn phòng hoặc dịch vụ giám sát, thêm vào danh sách loại trừ |
