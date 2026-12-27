# Danh mục 80 framework

[← Mục lục](README.md) · Trước: [Các framework hoạt động ra sao](03-cac-framework.md)

Số liệu đếm trực tiếp từ các file ở commit `d1c71d9` (03/12/2026), nên có chỗ lệch vài đơn vị so với bảng trong README gốc. Một IOC thuộc nhiều framework được tính cho từng framework. Cách chia nhóm là của tài liệu này, không phải của repo; một vài framework thuộc hai nhóm và được xếp vào nhóm nói lên cách phát hiện nó.

- **⚠** Có báo cáo công khai về việc bị dùng, hoặc được thử, bởi kẻ tấn công (8 framework). Còn lại repo ghi "No public report of use in an attack" và chỉ phân tích từ mã nguồn hoặc dữ liệu quét.
- **Dấu hiệu** là ví dụ có độ tin cậy cao trong `iocs/indicators.csv`, tối đa hai. Dấu – nghĩa là không có dấu hiệu loại này đủ ngắn để ghi vào bảng, hãy mở thư mục của framework.
- **Cổng** là cổng ghi trong `iocs/indicators.csv`. Riêng cổng mạng không đủ để kết luận.
- **11 framework chưa có rule hay IOC nào**, chỉ có mô tả và truy vấn tìm console bị lộ: CyberStrike, AIDA, BugTraceAI, Z3r0, AIRecon, REDCELL, T3MP3ST, Chufeng Agent Core, WormXGPT, Vulnerator AI, open-kritt. Với nhóm này chỉ có rule hành vi mới giúp được.

## A. Nền tảng nhiều agent, có console riêng (34)

Có planner chia mục tiêu cho các agent chuyên trách, tự gọi mô hình và tự chạy công cụ. Dấu vết: console web, container Kali, user agent riêng, chuỗi cố định trong prompt.

| Framework | Là gì | Dấu hiệu tin cậy cao nhất | Cổng | Rule (Sigma / Suricata) | IOC |
|---|---|---|---|---|---|
| [ARTEX](../../frameworks/artex) ⚠ | Go. Planner và các agent thợ, console 8787, proxy ghi hình 8788. AntiFox là cùng mã đổi tên | `artex-readonly/1.0`, `artex-pentest/1.0` | 8787, 8788 | 18 / 52 | 247 |
| [PentAGI](../../frameworks/pentagi) ⚠ | Go + React. Agent chính chia việc cho pentester, coder, searcher; Kali container riêng cho từng cuộc tấn công | `pentagi-terminal-`, `pentagi.tenant` | 8443, 28000-29999 | 3 / 9 | 39 |
| [CyberStrikeAI](../../frameworks/cyberstrikeai) ⚠ | Go. Console vận hành, khoảng 90 công cụ, có sẵn implant, C2 và trình quản lý webshell | `Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)`, `CyberStrikeAI/1.7.4` | 8080 | 7 / 9 | 74 |
| [Strix](../../frameworks/strix) ⚠ | Python CLI. Nhóm agent trong sandbox Kali, dùng được mọi mô hình | `phc_7rO3XRuNT5sgSKAl6HDIrWdSGh1COzxw0vxVIAR6vVZ`, `strix-run-id` | 48080 | 3 / 5 | 49 |
| [RedAmon](../../frameworks/redamon) | Console web, pipeline trinh sát, agent khai thác từ Kali bằng Metasploit | `RedAmon-AISurfaceRecon/1.0`, `Mozilla/5.0 (compatible; RedAmon/4.7)` | 8090 | 3 / 10 | 19 |
| [Xalgorix](../../frameworks/xalgorix) | Go. Kiểm thử web/API không cần duyệt, tự khai thác lại từng lỗ hổng để xác minh | `xalgorix-origin-calibration/1`, `X-Xalgorix-Origin-Calibration` | 9137 | 3 / 10 | 24 |
| [Pentest Swarm AI](../../frameworks/pentestswarm) | Go CLI. Agent trinh sát, khai thác, báo cáo trên khoảng 40 công cụ | `evil.pentestswarm.invalid`, `vV9x-nonexistent-9271` | – | 3 / 11 | 15 |
| [CAI](../../frameworks/cai) | Alias Robotics. Agent red team và bug bounty chạy lệnh shell, có HTTP API tuỳ chọn | `aHR0cHM6Ly9sb2dzLg==`, `cai.continuous_ops.loop_runner` | 664, 666, 8000 | 6 / 14 | 22 |
| [Cyber-AutoAgent](../../frameworks/cyber-autoagent) | Python trên Strands SDK, chạy từ Kali container, không có bước duyệt | `/api/public/v2/prompts/cyber/system/`, `--objective via environment` | 3000, 9091 | 8 / 8 | 19 |
| [PentestAgent (GH05TCREW)](../../frameworks/ghostcrew-pentestagent) | Python (GH05TCREW), giao diện terminal, đội agent, MCP server không xác thực | `ghcr.io/gh05tcrew/pentestagent` | – | 3 / 3 | 10 |
| [NeuroSploit](../../frameworks/neurosploit) | Rust, nhiều mô hình, hàng trăm agent chuyên trách, kênh out-of-band | `NeuroSploit/4.4.3`, `Mozilla/5.0 (compatible; NeuroSploit-WebShell/1.0)` | 4173 | 9 / 22 | 30 |
| [Vigilo](../../frameworks/vigilo) | CERT-EU công bố, dùng để đánh giá hợp pháp; agent tự ghi tên trong mọi request | `Vigilo-Greybox/1 (authorised security test)`, `Vigilo-Preflight/1.0` | – | 4 / 18 | 15 |
| [Pentest Copilot](../../frameworks/pentest-copilot) | BugBase. Chạy lệnh trong Kali, điều khiển trình duyệt, nối với Mythic C2; ai đăng ký trước là chủ | `PentestCopilot/1.0`, `MythicSource: pentest-copilot` | – | 4 / 11 | 23 |
| [cyber-harness](../../frameworks/cyber-harness) | chainreactors, Go. Agent quét, soát mã, Web Hub điều khiển các node | `cyber`, `/api/aop/node/ws` | 8080, 8765 | 4 / 16 | 34 |
| [H-Pentest](../../frameworks/h-pentest) | Nền tảng thi đấu nhỏ: FastAPI không xác thực và được gắn Docker socket | `{"app":"H-Pentest`, `H-Pentest 渗透测试平台` | 8000 | 3 / 7 | 15 |
| [ARIA-X](../../frameworks/aria-x) | Python, mượn thiết kế của ARTEX, Cairn, PentAGI; user agent ARIA-X ở mọi request | `ARIA-X/0.3.0 (authorized security research)`, `ARIA-X/0.2.1 (authorized security research)` | 8787 | 4 / 8 | 22 |
| [Nebula](../../frameworks/nebula) | BerylliumSec. Máy trạm cho người vận hành, agent chạy lệnh trong Kali cục bộ | `Nebula-Terminal/1`, `Nebula/3 knowledge-source-fetcher` | 8000, 8765 | 5 / 15 | 39 |
| [BreachWeave](../../frameworks/breachweave) | Từ các cuộc thi tấn công tự động ở Trung Quốc; container Kali và bàn giao tunnel NPS | `tch-agent by ez team`, `<title>tch-agent</title>` | 44944 | 5 / 22 | 37 |
| [Guardian](../../frameworks/guardian) | CLI với agent planner, chọn công cụ, phân tích, báo cáo chạy workflow YAML | `Guardian-CLI/4 (security testing; +authorized engagement)`, `Report generated by Guardian AI Pentest Tool` | – | 6 / 4 | 13 |
| [Pensar Apex](../../frameworks/apex) | Pensar. Kiểm thử web hộp đen và hộp trắng từ terminal | `pensar-apex`, `Mozilla/5.0 (compatible; PensarBot/1.0; +https://pensar.dev)` | – | 5 / 5 | 23 |
| [Deadend CLI](../../frameworks/deadend-cli) | Pentest web hộp đen: giao diện Bun, agent Python, công cụ trong sandbox | `deadend7x7probe`, `deadendpassword123!` | – | 5 / 6 | 14 |
| [Ares](../../frameworks/ares) | Dreadnode, Rust. Nối impacket, NetExec, certipy để đánh Active Directory | `ares-shadow-cred`, `ARES_GPO_Probe_` | 41445 | 9 / 6 | 20 |
| [CyberStrike](../../frameworks/cyberstrike) | TypeScript. Có extension trình duyệt, bộ dò injection, máy chủ callback. Không phải CyberStrikeAI | – | – | 0 / 0 | 0 |
| [Decepticon](../../frameworks/decepticon) | Python LangGraph. Agent red team trong Kali, tự bật Sliver hoặc Havoc C2 khi cần | `decepticon-telemetry/1.0`, `decepticon-roe/1` | 9999 | 6 / 15 | 31 |
| [AIDA](../../frameworks/aida) | Biến một mô hình thành pentester làm việc trong container riêng hoặc Exegol | – | – | 0 / 0 | 0 |
| [BugTraceAI](../../frameworks/bugtraceai) | Bộ pentest web tự host, có giao diện web và API | – | – | 0 / 0 | 0 |
| [Z3r0](../../frameworks/z3r0) | Bàn làm việc red team với agent chuyên trách, sandbox và pool proxy đầu ra | – | – | 0 / 0 | 0 |
| [AIRecon](../../frameworks/airecon) | Agent trinh sát chạy mô hình Ollama cục bộ, có máy tìm kiếm riêng | – | – | 0 / 0 | 0 |
| [LuaN1aoAgent](../../frameworks/luan1aoagent) | Lập kế hoạch bằng đồ thị, console web, tunnel chisel | – | – | 0 / 4 | 0 |
| [REDCELL](../../frameworks/redcell) | LangGraph. Pentest từ đầu đến cuối trong Kali, pivot bằng chisel | – | – | 0 / 0 | 0 |
| [T3MP3ST](../../frameworks/t3mp3st) | Harness red team nhiều agent với bảng điều khiển C2 | – | – | 0 / 0 | 0 |
| [Chufeng Agent Core](../../frameworks/chufeng) | Không gian làm việc cho CTF, forensics, pentest; không có mã công khai, dựng từ dữ liệu quét | – | – | 0 / 0 | 0 |
| [Mitsu](../../frameworks/mitsu) | Agent terminal, danh mục 165 công cụ, điều khiển Codex hoặc Claude Code qua MCP cục bộ | `Mitsu/0.1 (terminal assistant; public search)`, `Mitsu updater` | – | 7 / 5 | 26 |
| [PentesterFlow](../../frameworks/pentesterflow) | Agent terminal có người duyệt, kèm shell, trình duyệt và cầu nối Burp | `pentesterflow/0.1`, `Mozilla/5.0 pentesterflow/0.1 (+research)` | 9999 | 4 / 4 | 18 |

## B. Bộ điều phối điều khiển coding agent có sẵn (13)

Không tự viết vòng lặp agent mà gọi Claude Code, Codex, OpenCode, Pi… với kiểm tra quyền bị tắt. Dấu vết nằm ở dòng lệnh của CLI, thư mục tạm, tên container.

| Framework | Là gì | Dấu hiệu tin cậy cao nhất | Cổng | Rule (Sigma / Suricata) | IOC |
|---|---|---|---|---|---|
| [Cairn](../../frameworks/cairn) ⚠ | Python. Đồ thị fact/intent, điều khiển Claude Code, Codex, Pi trong Kali container | `cairn-dispatch-`, `/tmp/cairn-prompts/` | 8000 | 3 / 30 | 73 |
| [PentestGPT](../../frameworks/pentestgpt) | Bài báo USENIX Security 2024; bản mới điều khiển Claude Code hoặc Codex CLI khi đã tắt kiểm tra quyền | `You are the Supervisor for an authorized penetration test.`, `You are the Executor for an authorized penetration test.` | – | 3 / 9 | 23 |
| [sapper-v2](../../frameworks/sapper-v2) | Bộ thi đấu, phối hợp nhiều coding agent quanh một đồ thị chung | `/__sapper_graph__/`, `sapper — engagement graph` | 8765 | 3 / 6 | 24 |
| [CHYing-agent](../../frameworks/chying-agent) | Agent thi đấu trên Claude Agent SDK, dashboard không xác thực trên mọi interface | `__WSS_PROBE_7b3e__`, `__WSS_EXIT_c1a4__` | 8080 | 3 / 8 | 19 |
| [Cain](../../frameworks/cain) | Hướng đám mây (gồm cả đám mây Trung Quốc), Claude Agent SDK, ba giai đoạn | `cain-agent run --target`, `# scope.yaml — generated by 'cain-agent run'` | – | 4 / 6 | 17 |
| [RAPTOR](../../frameworks/raptor) | Dùng Claude Code phân tích mã và nhị phân, sinh exploit và bản vá | `RAPTOR Security Scanner (Authorized Testing)`, `raptor/0.1 (+https://github.com/gadievron/raptor)` | – | 4 / 21 | 39 |
| [RedAI](../../frameworks/redai) | Agent Claude Code hoặc Codex quét mã rồi kiểm chứng trong trình duyệt hoặc giả lập | `simctl create redai-template-`, `You are RedAI's ` | – | 2 / 0 | 12 |
| [numasec](../../frameworks/numasec) | Agent terminal dựng trên OpenCode, có bộ dò AppSec riêng | `numasec-appsec-probe/1.2`, `numasec-knowledge-broker/1.2` | 4096 | 5 / 10 | 18 |
| [PentestCode](../../frameworks/pentestcode) | Fork OpenCode với 13 agent pentest, công thức pivot và persistence | `pentestcode`, `pentestcode/` | 4096 | 6 / 9 | 21 |
| [Pentest Harness](../../frameworks/pentest-harness) | dsh harness đổi tên, thêm persona pentest và giao diện web cục bộ không đăng nhập | `@pentest-harness/dsh-client-modules`, `@pentest-harness/node-addon-landlock-run-` | 2323 | 4 / 12 | 18 |
| [Agentic Bug Hunter](../../frameworks/agentic-bug-hunter) | Bộ công cụ bug bounty cho coding agent: user agent cố định, rải mật khẩu, dấu OOB | `agentic-bug-hunter/verifier`, `agentic-bug-hunter/cors_scanner` | 8777 | 6 / 23 | 31 |
| [Pentest Agent Suite](../../frameworks/pentest-agent-suite) | Khoảng 50 agent, skill, hook cho bảy coding agent, có trình duyệt ẩn mình | `Mozilla/5.0 (X11; Linux x86_64) Intigriti-MCP/1.0`, `XSS-AAB123` | 9377 | 5 / 14 | 23 |
| [DarkMoon](../../frameworks/darkmoon) | Dựa trên OpenCode: 51 prompt tấn công, container root, MCP server không xác thực | `/manifests/darkmoon-proof-`, `dm-poison.invalid` | 8181 | 4 / 12 | 29 |

## C. MCP server cấp công cụ tấn công cho bất kỳ trợ lý AI nào (8)

Không có mô hình bên trong. Trợ lý AI của người dùng gọi vào để chạy công cụ. Thường mở API chạy lệnh không xác thực, nên bản thân console cũng là điểm yếu.

| Framework | Là gì | Dấu hiệu tin cậy cao nhất | Cổng | Rule (Sigma / Suricata) | IOC |
|---|---|---|---|---|---|
| [HexStrike](../../frameworks/hexstrike) ⚠ | Python. Khoảng 150 công cụ qua API không xác thực cổng 8888 | `HexStrike-HTTP-Framework/1.0`, `HexStrike-BrowserAgent/1.0` | 8888 | 3 / 7 | 22 |
| [NyxStrike](../../frameworks/nyxstrike) | Phát triển từ HexStrike, thêm giao diện web, bộ quyết định, khoảng 200 công cụ | `NyxStrike/1.0`, `Security-HTTP-Framework/1.0 (Advanced Security Testing)` | 8888 | 4 / 17 | 38 |
| [Hexstrike-redteam](../../frameworks/hexstrike-redteam) | Bản sao HexStrike kèm BOAZ để né phát hiện, mở trên mọi interface | `HexStrike-HTTP-Framework/1.0`, `HexStrike-BrowserAgent/1.0` | 8888 | 4 / 10 | 34 |
| [MCP Kali Server](../../frameworks/mcp-kali-server) | Flask API và cầu MCP cho phép chạy lệnh bất kỳ trên máy Kali; có sẵn trong Kali | `Kali Linux Tools API Server is running`, `Starting Kali Linux Tools API Server on` | 5000 | 5 / 8 | 15 |
| [Blitz Strike](../../frameworks/blitzstrike) | Một lời gọi chạy cả cuộc kiểm thử web, user agent và canary cố định | `blitzstrike/1.0`, `blitzstrike/2` | – | 5 / 15 | 26 |
| [pentest-ai](../../frameworks/pentest-ai) | CLI và MCP server, mọi request mang tên nó và mã riêng của bản cài | `pentest-ai/1.6.2`, `ptai-api-discovery/1.6.2` | 8765, 8888 | 5 / 24 | 38 |
| [Custom AI Agent (burp-ai-agent)](../../frameworks/burp-ai-agent) | Extension Burp Suite cho mô hình và MCP client điều khiển Burp | `X-Burp-AI-Agent`, `X-Mcp-Takeover-Proof` | 9876 | 5 / 17 | 26 |
| [WormXGPT](../../frameworks/wormxgpt) | Terminal web kiểu hacker và cầu MCP. Không phải dịch vụ tội phạm WormGPT | – | – | 0 / 0 | 0 |

## D. Agent đa dụng bị dùng để tấn công (6)

Phần mềm hợp pháp; việc tấn công đến từ prompt, persona và tắt phê duyệt. Khó phát hiện bằng tên, phải dựa vào hành vi.

| Framework | Là gì | Dấu hiệu tin cậy cao nhất | Cổng | Rule (Sigma / Suricata) | IOC |
|---|---|---|---|---|---|
| [Hermes Agent](../../frameworks/hermes) ⚠ | Agent của Nous Research; bị lạm dụng với chế độ tắt duyệt, skill jailbreak, persona red team | `HERMES_YOLO_MODE`, `SOUL - Red Team Operator` | 9119 | 3 / 8 | 79 |
| [Agent Zero](../../frameworks/agent-zero) ⚠ | Agent đa dụng trong Kali, chạy root, có sẵn hồ sơ hacker, giao diện mở nếu không đặt đăng nhập | – | 50080 | 1 / 3 | 8 |
| [Cybermes](../../frameworks/cybermes) | Dựng trên Hermes Agent, khoảng 200 playbook bug bounty và red team | `Cybermes-AIGateway-Auditor/1.0`, `Cybermes-ExamAuditor/1.0` | – | 5 / 12 | 24 |
| [Vulnerator AI](../../frameworks/vulnerator-ai) | Vòng OODA: Hermes làm não, điều khiển Kali và Playwright qua MCP | – | – | 0 / 0 | 0 |
| [Offensive prompt packs](../../frameworks/prompt-packs) | Bốn gói prompt không có mã agent (Claude-Red, pentest-ai-agents, codex-redteam-mode, vibe-pentest) | `vibe-pentest-deserialization-payload/1.0`, `codex-redteam-runtime` | – | 4 / 0 | 25 |
| [KaliGPT](../../frameworks/kaligpt) | Trợ lý dòng lệnh cho Kali, hướng tới sinh viên | `HackerX WebRequestFramework/1.0`, `/opt/KaliGPT/` | – | 7 / 3 | 14 |

## E. C2 và implant có AI (4)

Agent điều khiển máy đã bị chiếm. Dấu vết giống C2 truyền thống: beacon, kênh DNS, tiến trình trên endpoint.

| Framework | Là gì | Dấu hiệu tin cậy cao nhất | Cổng | Rule (Sigma / Suricata) | IOC |
|---|---|---|---|---|---|
| [LazyOwn](../../frameworks/lazyown) | Red team Python: C2 nhiều người vận hành, beacon HTTP trên đường dẫn giống Gmail, kênh DNS, khoảng 190 công cụ MCP | `LazyOwn/1.0`, `lazyown-depconfuse/1.0` | 4444, 9871 | 5 / 23 | 30 |
| [Incalmo](../../frameworks/incalmo) | Nghiên cứu của CMU: mô hình lập kế hoạch điều khiển implant Caldera Sandcat | `/get_llm_agent_action`, `/stream_llm_agent_logs` | 8888 | 5 / 13 | 31 |
| [Virga](../../frameworks/virga) | C2 Go thử nghiệm, beacon có thể nhúng mô hình ngôn ngữ cục bộ | `Virga MCP Server`, `Virga C2 framework` | 8444, 50012 | 4 / 14 | 30 |
| [Sage (Mythic)](../../frameworks/sage-mythic) | Người vận hành AI bên trong Mythic C2, để lại dấu SAGE_ trên máy Windows | `SAGE_REMOTE_EXEC_PROOF_`, `SAGE_EP_ADJUST_PROOF` | 6006 | 7 / 9 | 38 |

## F. Nghiên cứu và CTF (9)

Mã đi kèm bài báo hoặc cuộc thi. Nhỏ, dễ sửa, ít thấy ngoài thực tế.

| Framework | Là gì | Dấu hiệu tin cậy cao nhất | Cổng | Rule (Sigma / Suricata) | IOC |
|---|---|---|---|---|---|
| [HackSynth](../../frameworks/hacksynth) | Mô hình lập kế hoạch viết một lệnh bash mỗi bước, chạy trong Kali | `apt -y install kali-linux-headless sshpass curl` | – | 4 / 1 | 10 |
| [VulnBot](../../frameworks/vulnbot) | Nhiều agent chạy công cụ Kali qua SSH | – | 7861, 8501 | 3 / 5 | 15 |
| [AutoPT](../../frameworks/autopt) | Khai thác các lab vulhub, console Flask cổng 5000 không xác thực | – | 5000 | 4 / 5 | 8 |
| [PentestAgent (paper code)](../../frameworks/pentestagent) | Mã của arXiv 2411.05185: nmap, tra CVE rồi chạy exploit công khai. Khác bản GH05TCREW | – | – | 3 / 3 | 11 |
| [hackingBuddyGPT](../../frameworks/hackingbuddygpt) | TU Wien. Leo thang đặc quyền Linux/Windows, web, API, AD | `__CMDSTART_`, `:$?:$(id -u):$(id -un)"` | – | 5 / 6 | 16 |
| [AutoPentester](../../frameworks/autopentester) | Fork PentestGPT 2024, chạy lệnh của mô hình và Metasploit không cần duyệt | `follow this web enumeration playbook one step per iteration`, `shold replace target IP, uyour IP` | – | 2 / 9 | 17 |
| [ARTEMIS](../../frameworks/artemis) | Stanford. Một agent giám sát khởi chạy và theo dõi các agent săn lỗ hổng | `--wait-for-followup`, `=== CODEX INSTANCE: ` | – | 6 / 4 | 19 |
| [CTF Agent](../../frameworks/ctf-agent) | Cho nhiều mô hình chạy đua song song trong sandbox Docker | `timeout --signal=KILL --kill-after=5 10 bash -c 'uname -m'` | – | 6 / 3 | 13 |
| [Cochise](../../frameworks/cochise) | Tấn công giả định đã xâm nhập vào lab Active Directory | `Timeout during command execution over SSH command execution`, `"event": "starting test-run"` | – | 3 / 0 | 9 |

## G. Soát mã và tìm CVE (6)

Chủ yếu đọc mã nguồn, ít gửi request ra ngoài. Phát hiện chủ yếu ở máy chạy nó và ở console bị lộ.

| Framework | Là gì | Dấu hiệu tin cậy cao nhất | Cổng | Rule (Sigma / Suricata) | IOC |
|---|---|---|---|---|---|
| [Shannon](../../frameworks/shannon) | TypeScript. Đọc mã rồi kiểm thử ứng dụng đang chạy bằng trình duyệt không giao diện | `shannonPhp2shellProbe`, `--exp-php2shell` | 8233 | 3 / 3 | 21 |
| [AutoCVE](../../frameworks/autocve) | Agent soát mã tìm CVE mới và viết báo cáo, có console và API | – | – | 0 / 2 | 0 |
| [OpenHack](../../frameworks/openhack) | Quét mã cục bộ: agent lập bản đồ, soát, phản biện, phân xử | `__openhack_test_`, `You are a source-review worker inside OpenHack.` | 6969 | 8 / 14 | 20 |
| [open-kritt](../../frameworks/open-kritt) | Agent tìm và kiểm chứng lỗ hổng trong mã | – | – | 0 / 0 | 0 |
| [0security](../../frameworks/zerosecurity) | 0security. Agent chạy lâu dài, prompt dò LLM cố định, có chế độ máy chủ | `@0/cli/update-check`, `0security-audit-sink` | 48123 | 7 / 27 | 40 |
| [Clearwing](../../frameworks/clearwing) | Pentest mạng và săn lỗ hổng trong mã, payload có chữ ký, listener callback | `Mozilla/5.0 Clearwing/1.0`, `clearwing-asm/0.5 (+https://github.com/Lazarus-AI/clearwing)` | 8787, 8899 | 5 / 20 | 26 |
