# 2026-12-07｜第 3 週 第 4 天：TrustZone 授權完整性（開鎖決策移回 Secure）

**結論：修補架構 review 發現的信任邊界缺陷——原本門鎖依 Non-secure 寫在共用記憶體的 `door_unlocked` 動作，Non-secure 一旦被攻破，不需金鑰即可開門。改為 Secure 只依自己驗證通過的指令驅動門鎖後，實機模擬 Non-secure 竄改決策（`tzforge`）：門維持上鎖、裝置回報 anomaly、IDS 發出 high 告警；合法開鎖 / 上鎖不受影響。**
對應 CWE-653（隔離不足）：TrustZone 的保護範圍由「金鑰機密性」擴大為「金鑰機密性 + 授權決策完整性」。

程式：`firmware/v1/secure.c`（`process_inbox`、`tz_verify_cmd_impl`）、`firmware/v1/ns_app.c`（`tzforge`，僅 `TZ_FAULT_TEST`）、`host/ids/ids.py`（`ns-tamper` 規則）
工具：`host/attacker/tz-forge.sh`；建置：`tools/kali-build.sh firmware/v1 pico2_w -DTZ_FAULT_TEST=ON`

## 發現（修補前）

- 流程：`ns_app.c` 解析指令 → 呼叫 NSC 閘道驗 HMAC → **Non-secure 自己寫 `ns_shared.door_unlocked = 1`** → Secure 讀這個值驅動 LED / 發佈 `door/state`。
- `ns_shared` 位於 Non-secure RAM，Non-secure 可任意寫入。11/23 故障重測證明攻破 Non-secure 讀不到金鑰，但**不需要金鑰**：直接寫 `door_unlocked = 1` 就能開門。
- 原 `ns_app.c` 註解「即使這裡的解析有漏洞…（TrustZone 隔離）」只對金鑰成立，對開鎖不成立。

## 修補

- `tz_verify_cmd_impl` 在 HMAC 與計數器都通過時，把指令記在 Secure 記憶體（`s_verified` / `s_verified_cmd`）。
- `process_inbox` 每次呼叫 Non-secure 前清除 `s_verified`；返回後**只依 `s_verified_cmd` 更新門鎖**（`s_door_unlocked`，Secure 記憶體）。`ns_shared.result` / `door_unlocked` 僅作回報。
- 一致性檢查，不符即發佈 `anomaly:` 事件並累計遙測 `anomaly`：
  - Non-secure 宣稱成功，但 Secure 沒驗證過該指令
  - Secure 驗證通過，Non-secure 卻回報失敗
  - `door_unlocked` 與 Secure 實際狀態不同
- `door/state` 與遙測的門鎖狀態改用 Secure 端狀態。
- IDS 新增 `ns-tamper`（high），排在 `replay` / `bad format` 之前（anomaly 文字內含 NS 回報字串，避免誤分類）。
- 測試建置新增 `tzforge`：Non-secure 不經驗證，直接寫 `door_unlocked = 1`、回報 `unlock OK`。

## 測試設計

| 測試 | 動作 | 預期 |
|---|---|---|
| F0 | 合法上鎖 | 起始狀態 locked |
| F1 | 送 `tzforge`（無 HMAC） | 門維持 locked、事件為 anomaly、無 `unlock OK` |
| F2 | 合法開鎖 → 上鎖 | `unlock OK` / `lock OK` |
| IDS | 執行 `ids.py`（`PROTECT=0`）時送 `tzforge` | `ids/alert` 出現 `ns-tamper` high |
| 正式建置 | 燒回正式版後送 `tzforge` + 合法開鎖 / 上鎖 | `rejected: bad format`；合法指令正常 |

## 結果（實機，經 stage-2 loader 驗簽啟動，隔離熱點 `<lab-ssid>`）

| 測試 | 結果 |
|---|---|
| F0 | ✅ `lock OK`（ctr=361） |
| F1 | ✅ `anomaly: NS 'unlock OK' door=1; S verified nothing -> locked (NS ignored)`；**沒有發佈 unlocked 狀態、沒有 unlock OK 事件** |
| F2 | ✅ `unlock OK`（ctr=362）→ `lock OK`（ctr=363），`door/state` 依序 unlocked → locked |
| IDS | ✅ `[high] ns-tamper: Non-secure 回報與 Secure 驗證不一致（業務邏輯疑遭竄改），門鎖未採信` |
| 正式建置 | ✅ `tzforge` → `rejected: bad format`；`unlock OK`（ctr=364）、`lock OK`（ctr=365） |

裝置端序列埠（測試建置，節錄）：

```
[dns] kali.local → 192.0.2.99（mDNS）
[mqtt] mTLS 連線成功（含 TLS 握手 616 ms）
[mem] heap 峰值 28832 bytes，目前使用 22352 bytes
[cmd] lock OK（ctr=361，處理 245 us）                                   ← F0
[cmd] unlock OK（ctr=0，處理 14 us）                                    ← F1：Non-secure 的說法
[tz] ⚠ anomaly: NS 'unlock OK' door=1; S verified nothing -> locked (NS ignored)
[cmd] unlock OK（ctr=362，處理 246 us）                                 ← F2
[cmd] lock OK（ctr=363，處理 249 us）
```

F1 的 `[cmd] unlock OK` 是 Non-secure 的回報；Secure 判定沒有驗證過任何指令，LED 未亮、門鎖未動。heap 峰值 28832 bytes 與 11/23 量測（+28.8 KB）一致，修補未增加記憶體開銷。

## 問題與修正

1. **Pico 連不上 broker**
   - 現象：Pico 在熱點 `<lab-ssid>` 上 mDNS 查詢失敗，改用備援 IP 192.0.2.99 也連不上。
   - 原因：筆電連的是學校網路，Kali VM 橋接筆電 Wi-Fi，因此也在學校網段。
   - 修正：筆電切到 `<lab-ssid>`；VM 不會自動重新取得位址，以 `VBoxManage controlvm … setlinkstate1 off/on` 強制 DHCP，之後 mDNS 正常。
2. **anomaly 事件可能被截斷成不完整的 JSON**：`publish_event` 緩衝 160 bytes，加上 JSON 外框後可能超過。緩衝加大到 224，並縮短事件文字。

## 意義與限制

- 驗證了：Non-secure 被攻破後，**沒有合法 HMAC 就開不了門**（不只是讀不到金鑰）。
- 被攻破的 Non-secure 仍可：
  - 自行呼叫 NSC 閘道，跳過失敗次數鎖定（鎖定是 Non-secure 的政策）。但每次呼叫仍需合法 HMAC，暴力破解 256-bit 金鑰不可行。
  - 竄改遙測中由 Non-secure 統計的計數（`n_bad_mac` 等），使 IDS 計數規則失準。Secure 端的 `anomaly` 計數不受影響。
- 網路堆疊（lwIP / mbedTLS / MQTT）仍在 Secure 世界，這部分的漏洞不在本修補的保護範圍（見架構 review 第 3 點）。
- 本次未重跑完整 `verify-v1.sh` T1–T7，正式建置只驗證了合法開鎖 / 上鎖與 `tzforge` 被拒。

## 里程碑韌體

`builds/door_node_v1_2026-12-07_authz.bin` + `.s2hdr.bin`（正式建置，含本修補；板子目前燒的就是這版）。測試建置不保留（含故意的讀取 / 竄改漏洞）。
