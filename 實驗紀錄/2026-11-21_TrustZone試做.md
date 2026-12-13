# 2026-11-21｜第 1 週 第 2 天：TrustZone 試做（spike）

**結論：RP2350 + pico-sdk 2.3.1 可以做到 TrustZone 金鑰隔離。** 5 項測試第一次燒錄即全部通過，晶片層「真做」項目的可行性風險解除。

程式：`firmware/tz_spike/`｜韌體備份：`builds/tz_spike_2026-11-21_allpass.uf2`

## 架構

| 區域 | SAU 屬性 | 位址（本次編譯） | 內容 |
|---|---|---|---|
| NSC | Non-secure Callable | `10007080–100070bf` | 手寫閘道 `tz_gw_hmac_sign`（SG → 呼叫 → 清暫存器 → BXNS） |
| NS text | Non-secure | `10007100–1000719f` | `ns_main`、Non-secure 向量表 |
| NS ram | Non-secure | `20001cc0–2000255f` | 共用資料 `ns_shared`、Non-secure 堆疊 |
| 其餘 | Secure（SAU ALLNS=0） | — | Secure 程式、SDK、**裝置金鑰 `20001268`** |

- 只動 SDK 預留的 linker 掛勾（`section_extra_post_text/data.incl`），不修改 SDK。
- Secure 服務：以裝置金鑰計算 HMAC-SHA256（RP2350 硬體 SHA-256）。

## 測試結果（`tools/capture-boot.ps1` 擷取）

| # | 測試 | 預期 | 結果 |
|---|---|---|---|
| 1 | HMAC 自我測試（RFC 4231 測試案例 2） | 與標準值相同 | ✅ PASS |
| 2 | 設定 SAU 後切換到 Non-secure 執行，並返回 Secure | step=3 | ✅ PASS |
| 3 | Non-secure 經閘道取得 HMAC | status=0，與 Secure 自行計算一致 | ✅ PASS（閘道呼叫 2 次，皆來自 Non-secure） |
| 4 | Non-secure 傳入金鑰位址，企圖讓 Secure 代為讀取 | 被 `cmse_check_address_range` 拒絕 | ✅ PASS（status=-2，輸出緩衝區保持全 0） |
| 5 | Non-secure 直接讀取金鑰位址 | SecureFault | ✅ PASS |

**測試 5 的故障報告**

```
SFSR=0x48 ( AUVIOL SFARVALID )  SFAR=20001268  NS_PC=1000717e
```

- `AUVIOL`：Non-secure 存取了 SAU 標為 Secure 的位址
- `SFAR=20001268`：被存取的位址正是金鑰
- `NS_PC=1000717e`：反組譯對應 `ns_main` 的 `ldr r2, [r2, #0]`，即 `s->leaked = *(volatile uint32_t *)s->key_addr;`
- 金鑰沒有被讀出：處理器在存取前就攔下，`leaked` 未被寫入

## 問題與修正（燒錄前以靜態檢查抓出）

燒錄前用 `objdump` / `nm` / `readelf` 檢查區段、符號與 Non-secure 程式碼的所有跳轉目標，抓出以下問題，因此燒錄一次即成功。

| # | 現象 | 原因 | 修正 |
|---|---|---|---|
| 1 | linker 語法錯誤 | SDK 的 `.incl` 掛勾檔需自帶 `SECTIONS { }` | 補上 |
| 2 | Non-secure 的 `bl` 直接指向 `__acle_se_tz_hmac_sign`（Secure 函式本體），略過 SG | 單一映像連結時，ld 把 Non-secure 端呼叫解析到函式本體 | 改用手寫閘道 `tz_gateway.S` |
| 3 | `__tz_nsc_start == __tz_nsc_end`，NSC 區大小為 0 | ld 的 veneer 在區段內符號計算後才插入 | 閘道改放自訂區段 `.tz_nsc` |
| 4 | ld 內部 assertion fail（`elf32-arm.c:6149`） | 自訂輸入區段放進 `.gnu.sgstubs` | `.tz_nsc` 獨立輸出區段 |
| 5 | 程式表頭錯亂（`.text not in segment`）、重定位溢位 | `cmse_nonsecure_entry` 觸發的 `.gnu.sgstubs` 處理與 SDK linker 配置衝突 | 不使用 `cmse_nonsecure_entry`；閘道自行清除暫存器並 `BXNS` |

## 對 v1 的意義與限制

- **可行**：v1 的 HMAC 金鑰（防重送）與 OTA 驗簽可放在 Secure 世界，Non-secure 的 MQTT / 業務邏輯只能透過閘道使用。
- **試做的簡化，v1 需處理**：
  - 金鑰目前寫在原始碼（Secure RAM 初始值）；v1 應改由佈建流程寫入，不進版控。
  - Non-secure 端目前只有一個函式；v1 要把整個 MQTT 堆疊（lwIP、CYW43 驅動）移到 Non-secure，需要處理周邊權限（`ACCESSCTRL`）與中斷歸屬（`NVIC ITNS`），工作量明顯較大。替代方案：網路堆疊留在 Secure，只把「業務邏輯」放 Non-secure。
  - 閘道未清除浮點暫存器（Secure 服務不使用 FPU）；若服務改用 FPU 需補上。
  - `cmse_check_address_range` 未加 `CMSE_MPU_READWRITE`（試做未啟用 MPU）。
