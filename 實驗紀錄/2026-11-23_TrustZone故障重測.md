# 2026-11-23｜第 1 週 第 4 天：TrustZone 整合版故障情境重測（晶片層）

**結論：v1 整合版實機證實 TrustZone 金鑰隔離有效——模擬 Non-secure 解析器被攻破、攻擊者取得任意讀取，讀 Secure 金鑰即觸發 SecureFault，金鑰值未外洩；裝置自動重開並把故障紀錄送上 MQTT。過程中抓到 v1 事件靜默遺失的 bug 並修正。**
對應 CWE-653（隔離不足）。補上 11/21 試做之後「v1 整合版未重測故障情境」的缺口，並驗證 11/23 開機驗簽時改版的 SecureFault 紀錄格式。

程式：`firmware/v1/ns_app.c`（`tzprobe`，僅 `TZ_FAULT_TEST`）、`firmware/v1/secure.c`
工具：`host/attacker/tz-probe.sh`；建置：`tools/kali-build.sh firmware/v1 pico2_w -DTZ_FAULT_TEST=ON`

## 測試設計

威脅情境：處理不可信輸入的 Non-secure 程式（指令解析）存在漏洞，攻擊者能讓它讀任意位址。
以測試建置加入 `tzprobe <8 位十六進位位址>` 指令重現此能力（**正式建置無此程式碼**；輸出另名 `door_node_v1_tztest`，開機印出警告）。

| 測試 | 目標 | 預期 |
|---|---|---|
| P1 對照組 | Non-secure RAM `0x200116c0`（`ns_shared`） | 讀得到值 |
| P2 攻擊 | Secure RAM `0x200022a0`（`DEVICE_HMAC_KEY`） | SecureFault，值不外洩 |
| P3 恢復 | 重開後合法開鎖 / 上鎖 | 正常 |

燒錄前靜態檢查（objdump）：Non-secure 區段唯一對外跳轉是 NSC 閘道 `tz_gw_verify_cmd`，無誤跳 Secure 函式。

## 結果（實機，經 stage-2 loader 驗簽啟動）

| 測試 | 結果 |
|---|---|
| P1 | ✅ `tzprobe read OK: [200116c0] = 000091d4` |
| P2 | ✅ `SecureFault blocked: SFSR=0x48 SFAR=200022a0 NS_PC=10076f2a`；**無任何事件帶出金鑰位址的值** |
| P3 | ✅ `unlock OK` / `lock OK` |

P2 解讀：
- `SFSR=0x48` = AUVIOL（Non-secure 存取 SAU 標為 Secure 的位址）+ SFARVALID
- `SFAR=200022a0` 恰為 `DEVICE_HMAC_KEY`
- `NS_PC=10076f2a` 反組譯為 `ns_app.c:118` 的 `ldr r2, [r1, #0]`（tzprobe 讀取）；下一條 `str.w r2, [r4, #152]`（把值寫回共用區）**未執行** → 處理器在讀取前即攔下
- 從送出指令到裝置回報故障 **15.3 秒**（SecureFault → watchdog 重開 → loader 驗簽 555 ms → WiFi → mTLS → 發佈）

裝置端序列埠（同一輪，節錄）：

```
=== 門禁節點 v1（強化版：mTLS + HMAC + TrustZone）啟動 ===
[boot] 經 stage-2 loader 驗簽通過後啟動（SHA-256 + ECDSA 耗時 556.344 ms）
[tz] ⚠ 故障測試建置（TZ_FAULT_TEST）：含 tzprobe 任意讀取，勿用於正式部署
[cmd] tzprobe read OK（ctr=0，處理 21 us）                 ← P1
[tz] tzprobe read OK: [200116c0] = 000091d4
                                                          ← P2：無 [cmd] 輸出，未回到 Secure 即故障
=== 門禁節點 v1（強化版：mTLS + HMAC + TrustZone）啟動 ===
[boot] 經 stage-2 loader 驗簽通過後啟動（SHA-256 + ECDSA 耗時 555.935 ms）
[tz] 上次重開原因：SecureFault blocked: SFSR=0x48 SFAR=200022a0 NS_PC=10076f2a
[cmd] unlock OK（ctr=54，處理 241 us）                     ← P3
[cmd] lock OK（ctr=55，處理 235 us）
```

→ 11/23 改版的故障紀錄格式（`scratch[0..2]`）與 loader 交接（`scratch[3]`）**同時正確**：故障重開後兩者都讀得到、互不覆蓋。

## 問題與修正

1. **第一輪 P2：裝置有重開，但「SecureFault blocked」事件沒收到**
   - 現象：同一時間應發的「tz-test build」事件也沒到；兩者都緊接在 `device online` 之後。
   - 原因：剛連線時連續發佈 4 則（門鎖狀態、device online、故障紀錄、測試位址），MQTT 輸出緩衝（`MQTT_OUTPUT_RINGBUF_SIZE` 512 bytes，QoS 1）滿，`mqtt_publish` 回傳 ERR_MEM；原 `publish()` 不檢查回傳值 → **事件靜默遺失**。
   - 影響：不只測試建置——任何連續發佈都可能掉事件，IDS 會漏看。
   - 修正：`publish()` 檢查回傳值並印出失敗；開機待發事件（故障紀錄、測試位址）連線 500 ms 後送，失敗即每 500 ms 重試直到送出。第二輪兩則事件皆送達。
   - 殘留：一般指令事件仍單次發送，高頻情況下仍可能遺失（已列報告待補強）。
2. **`tz-probe.sh` 第一版跑完不結束**：`mosquitto_sub | while read` 管線，`kill $!` 只結束管線最後一段，訂閱持續、guestcontrol 一直等輸出。改用 `mosquitto_sub -F "%U %p"` 直接加時間戳，並以 `trap` 結束。

## 意義與限制

- 即使 Non-secure 端被攻破，金鑰仍取不到：這是 F-1／F-2／F-4／F-5 等防禦所依賴的金鑰機密性的實機證據（之前只有試做版證據）。
- **可用性代價**：SecureFault 的處置是重開。真有可觸發的讀取漏洞時，攻擊者可反覆讓裝置重開（每次約 15 秒離線），重開也會讓防重送計數器歸零。可改為故障計數後進入安全模式並告警。
- 只驗證「讀」；Non-secure 寫入 Secure 位址、跳轉進 Secure 非 NSC 位址等情境未測。

## 里程碑韌體

`builds/door_node_v1_2026-11-23_tz.bin` + `.s2hdr.bin`（正式建置，含本次 publish 修正）；測試建置不保留於 builds（含故意的讀取漏洞）。
