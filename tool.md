---
title: 課程資安工具與資訊來源索引
source: 上課ppt/*.pptx（6 份講義，網址由投影片文字與超連結擷取）
updated: 2026-11-20
usage: |
  給 agent 檢索用。每列欄位固定為：工具 | 網址 | 用途 | 出處 | 狀態。
  - 出處格式：L<講義編號>-p<頁碼>，講義編號見「講義對照」。
  - 狀態：OK = 未知問題；⚠ = 已知停止服務、改址或可能失效，使用前需另行查證。
  - 「專題相關」欄標 ★ 者與 Pico 2 W 專題（目的.md）直接相關，優先參考。
  - 所有攻擊類工具僅限課堂授權環境、自有設備使用（課程 ACM code of ethics 規範）。
coverage: |
  已涵蓋：投影片文字、表格、群組圖形、超連結、講者備註中的網址，以及文字中提到名稱的工具；
  投影片圖片 837 張（png/jpg/gif）已用 Windows OCR（en-US + zh-Hant-TW）辨識，其中 447 張含文字。
  出處標「(圖)」者表示資訊來自截圖 OCR，網址可能有辨識誤差，已人工校正明顯錯字。
  未涵蓋：emf/wmf/svg 向量圖 46 張（多為圖示與流程圖）；
  L1 的新聞、影片、圖片來源網址刻意省略（非工具）；
  截圖中作為示範目標的網域（學校、新聞站等）與 OCR 雜訊已排除。
---

# 課程資安工具與資訊來源索引

## 講義對照

| 代號 | 檔案 |
|---|---|
| L1 | 上課ppt/1. 物聯網概論.pptx |
| L2 | 上課ppt/2. 資訊安全概論.pptx |
| L3 | 上課ppt/3. 資訊安全弱點基本概念_V2026.pptx |
| L4 | 上課ppt/4. 弱點利用平台_v2023.pptx |
| L5 | 上課ppt/5. 資訊蒐集技巧_v2023.pptx |
| L6 | 上課ppt/6. 資訊安全滲透測簡介_V2024.pptx |

## 快速索引（依需求找分類）

| 需求 | 分類 |
|---|---|
| 查 CVE / 弱點資訊 | §1 弱點資料庫 |
| 為弱點評分、對應 CWE | §2 弱點標準與評分 |
| 安全設定基準 | §3 組態基準 |
| 找 exploit / 測試框架 | §4 弱點利用 |
| 網域、DNS、IP 資訊 | §5 DNS / Whois |
| 搜尋引擎、文件 metadata | §6 Google Hacking |
| OSINT、資產探勘 | §7 OSINT |
| 威脅情資、IOC、惡意程式 | §8 威脅情資 |
| 帳密外洩查詢 | §9 帳密外洩 |
| 滲透測試流程、報告格式 | §10 方法論 |

---

## 1. 弱點資料庫與廠商公告

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| NVD | https://nvd.nist.gov/vuln/ | 美國國家弱點資料庫，CVE 詳細資料 + CVSS 分數 | L3-p29,31; L5-p71 | OK | ★ |
| CVE (MITRE) | https://cve.mitre.org/ | CVE 編號總表（已逐步轉至 cve.org） | L3-p36; L5-p84 | ⚠ 已改用 https://www.cve.org/ | ★ |
| CVE Search (CIRCL) | https://cve.circl.lu/ | 簡易 CVE / CWE 查詢（例：/cve/CVE-2017-13753、/cwe/99） | L5-p71 | OK | ★ |
| CERT/CC Vulnerability Notes | http://www.kb.cert.org/vuls/ | CERT/CC 弱點公告 | L3-p29 | OK | |
| VulDB | https://vuldb.com/ | 弱點資料庫 | L3-p29 | OK | |
| Packet Storm | https://packetstormsecurity.com/ | 弱點公告與 exploit 彙整 | L3-p29; L4-p14 | OK | |
| WPScan Vulnerability DB | https://wpvulndb.com/ | WordPress 弱點 | L3-p29 | ⚠ 已併入 wpscan.com | |
| Bugtraq (SecurityFocus) | https://bugtraq.securityfocus.com/archive | 舊式弱點郵件列表 | L3-p29 | ⚠ 已停止服務 | |
| VANS 資通安全弱點通報系統 | https://www.nics.nat.gov.tw/core_business/cybersecurity_defense/VANS/Educational_Training_Materials/ | 政府機關弱點通報系統教材 | L3-p75(圖) | OK | |
| SecurityFocus BID / SecurityTracker | http://www.securityfocus.com/bid/ ; http://www.securitytracker.com/ | NVD 頁面中的舊式參考來源 | L3-p31,36(圖) | ⚠ 皆已停止服務 | |
| Qualys 弱點公告 | https://www.qualys.com/research/security-advisories/ | 廠商研究公告（範例 CVE-2017-1000253） | L3-p31(圖) | OK | |
| 國家資通安全研究院 弱點公告 | https://www.nics.nat.gov.tw/core_business/information_security_information_sharing/Vulnerability_Alert_Announcements/ | 台灣官方弱點警訊 | L3-p29 | OK | |
| CNNVD | http://www.cnnvd.org.cn/ | 中國國家弱點資料庫 | L3-p32 | OK | |
| FIRST VDB Catalog | https://www.first.org/global/sigs/vrdx/vdb-catalog | 全球弱點資料庫目錄 | L3-p33 | OK | |
| Zero Day Initiative | http://www.zerodayinitiative.com/advisories/published/ | 已公開 0-day 公告 | L3-p26 | OK | |
| HITCON ZeroDay | https://zeroday.hitcon.org/vulnerability | 台灣漏洞通報平台 | L5-p79 | OK | |
| Seebug | https://www.seebug.org | 漏洞資料庫（類似 exploit-db） | L5-p83 | OK | |
| Tenable Nessus Plugins | http://www.tenable.com/plugins/index.php?view=all | Nessus 弱點掃描外掛資料庫 | L3-p30 | ⚠ 現為 https://www.tenable.com/plugins | |
| Rapid7 DB | https://www.rapid7.com/db/ | 弱點與 Metasploit 模組資料庫 | L3-p30 | OK | |
| Snort | https://www.snort.org/ | 開源 IDS 與規則庫 | L3-p30 | OK | ★ IDS 規則參考 |
| Microsoft 安全公告 | https://technet.microsoft.com/zh-tw/library/security/ | 微軟安全公告（英文版 /en-us/） | L3-p28 | ⚠ 已移至 https://msrc.microsoft.com/ | |
| Red Hat | https://access.redhat.com/security/vulnerabilities | 廠商公告 | L3-p28 | OK | |
| Ubuntu USN | https://www.ubuntu.com/usn/ | 廠商公告 | L3-p28 | OK | |
| Debian | http://www.debian.org/security/ | 廠商公告 | L3-p28 | OK | |
| FreeBSD | http://www.freebsd.org/security | 廠商公告 | L3-p28 | OK | |
| HP | https://support.hp.com/us-en/security-bulletins | 廠商公告 | L3-p28 | OK | |
| IBM | http://www-03.ibm.com/security/secure-engineering/bulletins.html | 廠商公告 | L3-p28 | ⚠ 舊網址 | |

## 2. 弱點標準與評分

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| CVSS 4.0 計算器 | https://www.first.org/cvss/calculator/4.0 | 計算弱點分數（課堂練習） | L3-p42 | OK | ★ 報告評分 |
| CVSS 3.1 計算器 | https://www.first.org/cvss/calculator/3.1 | 舊版計算器 | L3-p42 | OK | |
| CVSS 3.1 規格 | https://www.first.org/cvss/v3-1/ | 評分規格 | L3-p37 | OK | |
| CVSS 規格文件 | https://www.first.org/cvss/specification-document | 評分規格 | L3-p38 | OK | |
| CWE/SANS Top 25 | https://www.sans.org/top25-software-errors/ | 最危險軟體弱點 Top 25 | L3-p45 | OK | ★ CWE 對應 |
| OWASP Top 10 (中文) | https://owasp.org/Top10/zh_TW/ | Web 十大風險（2021 / 2025） | L3-p49,50 | OK | ★ |
| OWASP Proactive Controls | https://owasp.org/www-pdf-archive/OWASP_Top_10_Proactive_Controls_V3.pdf | 主動防禦控制項 | L3-p53 | OK | ★ |
| SCAP (NIST) | https://scap.nist.gov/ | 安全內容自動化協定 | L3-p34 | OK | |
| OWASP/WASC WHID | （Google Fusion Tables 連結） | Web 攻擊事件資料庫 | L3-p52 | ⚠ Fusion Tables 已關閉 | |

### 2.1 CWE/SANS Top 25 對照（L3-p46~48，投影片表格內超連結）

CWE 定義頁網址格式：`https://cwe.mitre.org/data/definitions/<ID>.html`

| 類別 | 出處 | CWE ID |
|---|---|---|
| Insecure Interaction Between Components | L3-p46 | 78, 79, 89, 352, 434, 601 |
| Risky Resource Management | L3-p47 | 22, 120, 131, 134, 190, 494, 676, 829 |
| Porous Defenses | L3-p48 | 250, 306, 307, 311, 327, 732, 759, 798, 807, 862, 863 |

> 專題常用：120（緩衝區溢位）、306（缺少驗證）、307（未限制登入嘗試）、311 / 319（未加密）、327（弱加密）、494（未驗證下載程式碼，對應 OTA）、798（寫死帳密）。

## 3. 組態基準（GCB）

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| 政府組態基準 GCB | https://www.nccst.nat.gov.tw/GCB | 官方組態基準、GPO、說明文件 | L3-p61,63 | OK | 強化檢查清單參考 |
| 技服中心 | www.icst.org.tw | GCB 舊公告處 | L3-p61 | ⚠ 已改為 nccst | |
| 4mosan GCB | http://www.4mosan.com/tw-gcb/ | GCB 項目說明 | L3-p64 | OK | |
| GCB 報告範例 | http://www.4mosan.com/product/GCB-Report.pdf | GCB 知識庫 | L3-p72 | OK | |

## 4. 弱點利用平台與 Exploit 資料庫

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| Exploit-DB | https://www.exploit-db.com/ | 公開 exploit 資料庫 | L4-p13,14; L5-p81 | OK | |
| searchsploit | https://www.exploit-db.com/searchsploit | Exploit-DB 離線命令列搜尋 | L4-p33 | OK | |
| 0day.today | https://0day.today/ | exploit 資料庫 | L4-p14 | OK | |
| Metasploit Framework | https://github.com/rapid7/metasploit-framework/wiki | 弱點利用框架（msfconsole、Meterpreter） | L4 全章（p21,29~55） | OK | |
| Metasploit 官網 / 模組列表 | http://www.metasploit.com/ ; http://www.metasploit.com/modules/ | 官方網站與模組索引 | L4-p1,5 | ⚠ 現為 https://www.metasploit.com/ ，模組改查 Rapid7 DB | |
| Metasploit 文件 | https://docs.metasploit.com/ | 官方使用文件 | L4-p30(圖) | OK | |
| Metasploit Pro 試用 | http://r-7.co/trymsp | msfconsole 啟動畫面中的商用版試用連結 | L4-p35,50(圖) | ⚠ 短網址 | |
| Metasploit db_import 支援格式 | （L4-p44 截圖清單） | 可匯入 Metasploit 的掃描結果：Acunetix、Amap、AppScan、Burp、Foundstone、IP360、Masscan、MBSA、Nessus、NetSparker、Nexpose、Nikto、Nmap、OpenVAS、Outpost24、Qualys、Retina、Spiceworks | L4-p44(圖) | OK | ★ 掃描工具候選清單 |
| Metasploit Unleashed | https://www.offsec.com/metasploit-unleashed/ | 免費 Metasploit 教材（架構：/metasploit-architecture/） | L4-p1,22 | OK（舊網址 offensive-security.com 已轉址） | |
| Rapid7 Metasploit 社群 | https://community.rapid7.com/community/metasploit | 社群討論 | L4-p1 | ⚠ 舊網址 | |
| Armitage | （Kali 套件） | Metasploit 圖形介面 | L4-p30 | ⚠ 已停止維護 | |
| Shellter | （課程僅提及名稱） | 「Avoiding Detection」章節提到的 payload 處理工具 | L4-p49 | 課程介紹用 | |
| Veil Framework | https://www.veil-framework.com/ ; https://github.com/Veil-Framework/Veil | 同上章節，截圖為 Veil 3.0 | L4-p55(圖) | 課程介紹用 | |
| Social-Engineer Toolkit (SET) | https://github.com/trustedsec/social-engineer-toolkit | 社交工程測試工具，見於 fsociety 選單（同選單另有 Nmap、CMS scanner、XSStracer、Google Dorks） | L4-p69(圖) | OK | |
| PuTTY | https://www.putty.org/ | SSH 用戶端（Client-Side Attack 示範中連線測試機） | L4-p58~63(圖) | OK | |
| Censys / ZoomEye | https://search.censys.io/ ; https://www.zoomeye.org/ | 聯網裝置搜尋引擎（Shodan 同類） | L4-p70 | OK | ★ IoT 曝險 |
| Nessus / Acunetix | https://www.tenable.com/products/nessus ; https://www.acunetix.com/ | 主機 / Web 弱點掃描器 | L4-p43; L5-備註p3 | OK | ★ 掃描 v0/v1 |
| msfvenom | https://github.com/rapid7/metasploit-framework/wiki/How-to-use-msfvenom | payload 產生工具 | L4-p34 | OK | |
| Nmap | https://nmap.org | 網路 / 埠掃描（搭配 db_nmap） | L4-p41 | OK | ★ 掃描 v0/v1 節點開放服務 |
| RouterSploit | https://github.com/threat9/routersploit | 嵌入式裝置 / 路由器測試框架 | L4-p68 | OK | ★ 嵌入式裝置測試參考 |
| fsociety | https://github.com/Manisso/fsociety | 資訊收集與滲透工具組 | L4-p69 | OK | |
| AutoSploit | https://github.com/NullArray/AutoSploit | 自動化弱點利用（課程介紹用，勿對外使用） | L4-p70 | OK | |
| Rapid7 / Core Impact / Exploit Pack | https://www.rapid7.com/ ; https://www.coresecurity.com/core-impact ; http://exploitpack.com | 商用弱點利用平台 | L4-p17 | OK | |
| MS17-010 公告 | https://technet.microsoft.com/zh-tw/library/security/ms17-010.aspx | EternalBlue 案例 | L4-p46 | ⚠ 舊網址 | |

## 5. DNS / Whois / IP 資訊

| 工具 | 網址 | 用途 | 出處 | 狀態 |
|---|---|---|---|---|
| nslookup / dig | （系統指令） | DNS 查詢、Zone Transfer 測試（`dig axfr`） | L5-p15~17,20~22 | OK |
| dnsrecon | （Kali 內建） | DNS 列舉、Zone Transfer 檢查 | L5-p18,24 | OK |
| dmitry | （Kali 內建） | 整合式資訊收集（whois、子網域、埠） | L5-p23 | OK |
| dnsmap | （Kali 內建） | 子網域暴力列舉（作者 pagvac，gnucitizen.org） | L5-p25 | OK |
| testfire.net | http://demo.testfire.net/ | IBM 刻意設計有弱點的示範網站（Altoro Mutual），課程 nslookup 示範目標，可合法練習 | L5-p16,20,22(圖) | OK |
| dnswalk | （Kali 內建） | DNS 設定檢查 | L5-p26 | OK |
| DNS 記錄類型 | http://en.wikipedia.org/wiki/List_of_DNS_record_types | DNS record 參考 | L5-p12 | OK |
| Whois.com | https://www.whois.com/whois/ | 網域 Whois 查詢 | L5-p30; L6-p24 | OK |
| Whois365 | https://www.whois365.com/tw/ | 網域 Whois 查詢 | L5-p28 | OK |
| TWNIC Whois | http://www.whois.twnic.net.tw/ | .tw 網域查詢 | L5-p28 | OK |
| ASNIP | http://asnip.net/ip2asn.php | IP 對應 AS 編號 | L5-p31 | OK |
| DNS Tools / Network-Tools | http://dnstools.fastnext.com/ ; www.network-tools.com | 線上網路工具 | L5-p9 | ⚠ 可能失效 |
| Wayback Machine | https://web.archive.org | 網站歷史快照 | L5-p45,46 | OK |

## 6. Google Hacking 與文件 Metadata

| 工具 | 網址 | 用途 | 出處 | 狀態 |
|---|---|---|---|---|
| GHDB | https://www.exploit-db.com/google-hacking-database | Google Dork 資料庫 | L5-p42,61 | OK |
| Pentest-Tools Google Hacking | https://pentest-tools.com/information-gathering/google-hacking | 線上 Dork 產生器 | L5-p43 | OK |
| FOCA | https://www.elevenpaths.com/labstools/foca/ | 文件 metadata 分析 | L5-p43,48 | ⚠ 現於 GitHub ElevenPaths/FOCA |
| Metagoofil | http://www.edge-security.com/metagoofil.php | 公開文件 metadata 擷取 | L5-p43 | ⚠ 舊網址 |
| GGGoogleScan | https://www.morningstarsecurity.com/research/gggooglescan | Google 搜尋掃描 | L5-p43 | ⚠ 可能失效 |
| robots.txt | （目標網站 /robots.txt） | 主動探查隱藏路徑 | L5-p47 | OK |
| SecurityTrails Google Hacking | https://securitytrails.com/blog/google-hacking-techniques | 技巧文章 | L5-p54 | OK |

## 7. OSINT 開源情資工具

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| Shodan | https://www.shodan.io/ | 聯網裝置搜尋引擎（IoT 曝險） | L5-p62 | OK | ★ IoT 曝險案例 |
| Insecam | https://www.insecam.org/ | 未設密碼攝影機曝光案例 | L5-p77 | OK | ★ IoT 弱密碼案例（僅作案例引用） |
| OSINT Framework | https://osintframework.com/ | OSINT 工具分類樹 | L5-p54 | OK | |
| IntelTechniques | https://inteltechniques.com/links.html | OSINT 工具集 | L5-p55 | OK | |
| Search Engines (start.me) | https://start.me/p/b56G5Q/search-engines | 搜尋引擎彙整 | L5-p56 | OK | |
| Technisette OSINT (start.me) | https://start.me/p/m6XQ08/osint | OSINT 工具總表（截圖中可見 Hashatit、Social-searcher、Boardreader 等） | L5-p56(圖) | OK | |
| ExifTool | https://exiftool.org/ | 檔案 metadata 讀取（OSINT Framework 中與 FOCA、Metagoofil 並列） | L5-p54(圖) | OK | ★ 檢查韌體 / 文件中洩漏資訊 |
| Peerlyst OSINT 資訊圖 | （L5-p60 截圖） | 列出 Shodan、ThreatPinch Lookup、NetDB、Censys、HoneyDB、DataSploit、IntelTechniques | L5-p60(圖) | ⚠ Peerlyst 已關站，僅存截圖 | |
| AML Toolbox | https://start.me/p/rxeRqr/aml-toolbox | 金融犯罪調查工具 | L5-p57 | OK | |
| Binlist | https://binlist.net/ | 卡號 BIN 查詢 | L5-p58 | OK | |
| SWIFT BIC 查詢 | https://www2.swift.com/bsl/facelets/bicsearch.faces | 銀行代碼 | L5-p59 | OK | |
| FATF / KnowYourCountry | http://www.fatf-gafi.org/ ; https://www.knowyourcountry.com/copy-of-country-reports | 國家風險資訊 | L5-p59 | OK | |
| Maltego | （商用軟體，Kali 內建 CE） | 關聯分析視覺化 | L5-p64 | OK | |
| Check Usernames / KnowEm | https://checkusernames.com/ ; https://knowem.com/ | 帳號名稱跨平台查詢 | L5-p66 | OK | |
| TinEye | https://tineye.com/ | 以圖搜圖 | L5-p67 | OK | |
| Labnol Reverse Image | https://www.labnol.org/reverse/ | 以圖搜圖 | L5-p67 | OK | |
| SpiderFoot | https://www.spiderfoot.net/ | 自動化 OSINT（100+ 資料源） | L5-p73 | OK | |
| Recon-ng | https://github.com/lanmaster53/recon-ng | 模組化 OSINT 框架（截圖為 v4.9.5，作者 Tim Tomes / Black Hills InfoSec） | L5-p72,74 | OK | |
| OWASP ZAP | https://www.zaproxy.org/ | Web 弱點掃描 / 代理（出現在 Maryam 爬取 owasp.org 的結果中） | L5-p74(圖) | OK（已移出 OWASP，現為 zaproxy.org） | ★ 掃描儀表板 Web 介面 |
| OWASP Maryam | https://owasp.org/www-project-maryam/ | OSINT 框架 | L5-p74 | OK | |
| Creepy | https://www.geocreepy.com/ | 地理位置 OSINT | L5-p75 | ⚠ 已停止維護 | |
| Recorded Future | https://www.recordedfuture.com/ | 商用威脅情資 | L5-p76 | OK | |
| Spyse | https://spyse.com/ | 資安搜尋引擎 | L5-p68 | ⚠ 已停止服務 | |
| awesome-osint | https://github.com/jivoi/awesome-osint | OSINT 資源清單 | L5-p70 | OK | |
| OSINT Landscape | http://www.hisutton.com/OSINT_Landscape.html | OSINT 全景圖 | L5-p51 | OK | |

## 8. 威脅情資、IOC 與惡意程式

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| VirusTotal | https://www.virustotal.com/gui/home/upload | 檔案 / URL 多引擎掃描 | L5-p50 | OK | |
| AlienVault OTX | https://otx.alienvault.com/browse/pulses | 開源威脅情資 | L5-p50 | OK | |
| abuse.ch URLhaus | https://urlhaus.abuse.ch/ | 惡意 URL | L5-p50 | OK | |
| abuse.ch Feodo Tracker | https://feodotracker.abuse.ch/ | 殭屍網路 C2 | L5-p50 | OK | |
| SANS ISC | https://isc.sans.edu/ | 網路風暴中心 | L5-p50 | OK | |
| Emerging Threats Rules | https://rules.emergingthreats.net/ | Suricata / Snort 規則 | L5-p50 | OK | ★ IDS 規則參考 |
| Cisco Talos | https://talosintelligence.com/ | 威脅情資 / IP 信譽 | L5-p50 | OK | |
| Spamhaus | https://www.spamhaus.org/ | 垃圾郵件 / 黑名單 | L5-p50 | OK | |
| VirusShare | https://virusshare.com/ | 惡意樣本庫 | L5-p50 | OK | |
| CISA AIS | https://www.cisa.gov/automated-indicator-sharing-ais | 美國指標自動分享 | L5-p50 | OK | |
| InfraGard | https://www.infragard.org/ | FBI 關鍵基礎設施合作 | L5-p50 | OK | |
| MISP | https://www.misp-project.org/features.html | 開源威脅情資分享平台 | L5-p78 | OK | |
| IOC Bucket | https://www.iocbucket.com/ | IOC 分享 | L5-p70 | ⚠ 可能失效 | |
| IOC Explorer | https://github.com/lion-gu/ioc-explorer | IOC 關聯探索 | L5-p70 | OK | |
| ThreatCrowd | https://www.threatcrowd.org/ | 威脅搜尋引擎 | L5-p69 | ⚠ 已停止服務 | |
| Malwr | https://malwr.com/ | 線上沙箱 | L5-p50 | ⚠ 已停止服務 | |
| Honeypot Data | https://www.honeypots.tk/data | 蜜罐情資 | L5-p85 | ⚠ 可能失效 | |
| 惡意程式知識庫 OWL (NCHC) | https://owl.nchc.org.tw/ | 國網中心惡意程式知識庫 | L5-p86 | OK | |
| Zone-H | http://www.zone-h.org/archive | 網站被置換紀錄 | L5-p79,80 | OK | |
| 開源情資清單文章 | https://d3security.com/blog/10-of-the-best-open-source-threat-intelligence-feeds/ ; https://logz.io/blog/open-source-threat-intelligence-feeds/ | Threat feed 彙整 | L5-p50 | OK | |

## 9. 帳密外洩與個資

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| Have I Been Pwned | https://haveibeenpwned.com/ | Email 外洩查詢 | L5-p90~96 | OK | |
| HIBP Passwords | https://haveibeenpwned.com/Passwords | 外洩密碼比對 | L5-p90 | OK | ★ 弱密碼清單參考 |
| Google 個資移除 | https://support.google.com/websearch/answer/9673730 | 移除搜尋結果中的個資 | L5-p99 | OK | |
| Google 網站內容移除 | https://support.google.com/webmasters/answer/7479439?hl=zh-Hant | 網站管理員移除內容 | L5-p98 | OK | |

## 10. 滲透測試方法論與規範

| 工具 | 網址 | 用途 | 出處 | 狀態 | 專題相關 |
|---|---|---|---|---|---|
| OWASP FSTM | https://github.com/scriptingxss/owasp-fstm | **韌體安全測試方法論**（IoT 韌體） | L6-p38 | OK | ★★ 最直接相關 |
| PTES | http://www.pentest-standard.org/index.php/PTES_Technical_Guidelines | 滲透測試執行標準 | L6-p38 | OK | ★ 報告架構 |
| OWASP WSTG / 首頁 | https://www.owasp.org/index.php/Main_Page | Web 安全測試指南 | L6-p37,38 | ⚠ 已移至 https://owasp.org/ | ★ |
| OWASP MASTG | https://owasp.org/www-project-mobile-security-testing-guide/ | 行動 App 安全測試 | L6-p38 | OK | |
| NIST SP 800-115 | https://csrc.nist.gov/publications/detail/sp/800-115/final | 資安測試技術指南 | L6-p42 | OK | ★ |
| OSSTMM 3 | https://www.isecom.org/OSSTMM.3.pdf | 開源安全測試方法論 | L6-p39 | OK | |
| ISECOM | http://www.isecom.org/research/ | OSSTMM 發布組織 | L6-p37,39 | OK | |
| PCI 滲透測試指引 | https://www.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf | PCI DSS 滲透測試 | L6-p40 | ⚠ 可能已改版 | |
| PTF | http://www.vulnerabilityassessment.co.uk/Penetration%20Test.html | 滲透測試框架 | L6-p41 | ⚠ 可能失效 | |
| OISSG ISSAF | http://cuchillac.net/archivos/pre_seguridad_pymes/2_hakeo_etico/lects/metodologia_oissg.pdf | ISSAF 方法論 | L6-p37 | ⚠ 第三方鏡像 | |
| ACM Code of Ethics | http://ethics.acm.org/code-of-ethics | 課程倫理規範 | L3-p2; L4-p2; L5-p2; L6-p3 | OK | ★ 專題規範 |

---

## 附錄：L1 物聯網概論中的協定參考

L1 主要是概念與案例影片，資安工具較少。以下與專題相關：

| 主題 | 網址 / 說明 | 出處 |
|---|---|---|
| MQTT / MQTT over WSS | 投影片概念說明（無外部連結） | L1 MQTT 章節 |
| RFID / ISO 標準 | http://www.radio-electronics.com/info/wireless/radio-frequency-identification-rfid/iso-epcglobal-iec-standards.php | L1-p34 |
| NFC 安全元件 (SE) | https://software.intel.com/sites/landingpage/tw/nfc-application-development-on-android.php（⚠ 舊網址） | L1-p36,37 |
| 無線協定距離 / 速率比較 | http://mwrf.com/active-components/nfc-prepares-wide-adoption | L1-p73~75 |

> 投影片中的新聞、影片（YouTube）、產品頁連結不屬於工具，已省略；需要時請直接查看原始 pptx。
