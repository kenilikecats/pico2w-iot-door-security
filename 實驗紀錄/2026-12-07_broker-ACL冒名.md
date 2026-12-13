# 2026-12-07｜第 3 週 第 4 天：broker ACL 冒名 / 偽造（架構 review 第 1 點實測）

**結論：證實架構 review 第 1 點成立。broker 全域 `allow_anonymous true`、無 password_file、無 per_listener_settings，導致 1883（明文）/ 9001（WebSocket）的用戶端自稱 `-u operator`（不給密碼）即被 acl-v1 當成 operator，取得 `readwrite #`。實測：冒名 operator 可對 `door/cmd`、`ota/offer` 發佈並到達裝置；匿名可對 `events/door-01`、`ids/alert`、`lab/results/#` 發佈，可偽造裝置事件、IDS 告警與儀表板結果。mTLS / HMAC / OTA 簽章仍擋得住真正開鎖與植入韌體，但授權面（誰能發指令）與儀表板/IDS 的可信度被破壞。**
對應 CWE-287（身分驗證不足）、CWE-290（可被冒名繞過驗證）、CWE-306（關鍵功能缺少驗證）。

程式 / 設定：`host/broker/acl-v1`、`host/broker/v0-lab.conf`（1883 `allow_anonymous`）、`host/broker/dashboard-ws.conf`（9001）、`host/broker/v1-acl.conf`
工具：`host/attacker/acl-impersonate.sh`

## 根因

mosquitto 2.1.2，conf.d 生效設定（節錄）：

```
listener 9001 ... protocol websockets
listener 1883 ... allow_anonymous true          # ← 全域（無 per_listener_settings）
acl_file /etc/mosquitto/certs/acl-v1
listener 8883 ... require_certificate true use_identity_as_username true
```

- `allow_anonymous true` 是全域設定，三個 listener 共用。
- 沒有 `password_file`：帶 username 的連線不會被要求密碼、也不會被拒。
- 沒有 `per_listener_settings true`：無法只對 8883 開啟身分驗證。
- `use_identity_as_username true` 只在 8883 靠憑證 CN 生效；1883/9001 的 username 由用戶端自報、完全不驗證。
- `acl-v1` 以 username 分配權限（`user operator` → `readwrite #`）→ 自稱 operator 即套用。

## 測試與結果（實機，隔離環境、自有 broker）

| # | 身分 | 埠 | 主題 | 轉送？ | 意義 |
|---|---|---|---|---|---|
| I1 | 匿名 | 1883 | `door/cmd` | ✓ 被擋 | 基準成立（= verify-v1 T4） |
| I2 | `-u operator`（無密碼） | 1883 | `door/cmd` | ❌ 轉送、到達裝置 | 冒名繞過 ACL；裝置回 `rejected: bad format` |
| I3 | `-u operator` | 1883 | `ota/offer` | ❌ 轉送 | 可冒名投遞 OTA offer |
| I5 | 匿名 | 1883 | `events/door-01` | ❌ 轉送 | 偽造裝置事件 |
| I6 | 匿名 | 1883 / 9001 | `ids/alert` | ❌ 兩埠皆轉送 | 偽造 IDS 告警 |
| I7 | 匿名 | 1883 | `lab/results/door` | ❌ 轉送 | 竄改儀表板結果 |

I2 裝置回應證據：`events/door-01 {"...","event":"rejected: bad format","ctr":0}`（冒名指令確實到達裝置並被輸入驗證擋下——擋它的是 Non-secure 解析，不是 broker ACL）。

## 影響評估

- **仍被擋（金鑰 / 簽章防線未破）**：真正開鎖需合法 HMAC（I2 被裝置判 bad format）；植入韌體需 OTA 簽章私鑰（I3 只是投遞 offer）。
- **被破壞**：
  - 授權面：任何連得上隔離網段的人都能對 `door/cmd` 發佈 → 每 30 秒灌 5 則錯誤指令即可觸發鎖定，造成開鎖 DoS（架構 review 第 4 點）。
  - 可觀測性：`events/#`、`ids/alert`、`lab/results/#` 可被匿名偽造 → 儀表板與 IDS 時間線、對照結果的可信度存疑。IDS 又以 `events/door-01` 為偵測來源，可被餵假事件（含 12/7 新增的 `ns-tamper`）。

## 修補（已實作，同日）

以 `per_listener_settings true` 讓三個 listener 各自管匿名與 ACL：

| 檔案 | 作用 |
|---|---|
| `host/broker/00-global.conf` | `per_listener_settings true`（檔名 00- 確保最先載入） |
| `host/broker/v1-mtls.conf`（8883） | `allow_anonymous false` + `acl_file acl-8883` |
| `host/broker/v0-lab.conf`（1883） | `allow_anonymous true` + `acl_file acl-1883` |
| `host/broker/dashboard-ws.conf`（9001） | `allow_anonymous true` + `acl_file acl-9001` |
| `host/broker/acl-8883` | 憑證身分（operator / door-01 / broker），有 user 區段 |
| `host/broker/acl-1883` | **只有匿名 topic 規則、無 user 區段** → 自稱 operator 無效；移除 `lab/results`、`ids/alert` 寫入 |
| `host/broker/acl-9001` | 只有 `topic read`，儀表板唯讀 |

- 刪除：`host/broker/v1-acl.conf`（全域 acl_file）、`host/broker/acl-v1`（單一全域 ACL）。
- `host/dashboard/publish-results.sh` 改走 8883 operator 憑證（`lab/results` 不再允許匿名寫）。
- 部署腳本 `host/broker/deploy.sh`。

關鍵：公開 listener（1883/9001）的 ACL 檔**沒有任何 `user` 區段**，故自稱 `-u operator` 只會套用匿名規則，拿不到 `readwrite #`。`lab/results`、`ids/alert` 收斂為只能由 8883 憑證身分發佈。

## 回歸（實機，修補後）

冒名 / 偽造重測（`acl-impersonate.sh`）：

| # | 修補前 | 修補後 |
|---|---|---|
| I2 `-u operator` 1883 `door/cmd` | ❌ 轉送 | ✅ 被擋 |
| I3 `-u operator` 1883 `ota/offer` | ❌ 轉送 | ✅ 被擋 |
| I6 匿名 `ids/alert`（1883/9001） | ❌ 轉送 | ✅ 被擋 |
| I7 匿名 `lab/results` | ❌ 轉送 | ✅ 被擋 |
| I5 匿名 1883 `events/door-01` | ❌ 轉送 | ❌ 仍轉送（v0 明文平面固有限制，見下） |

合法路徑：
- `publish-results.sh`（8883 operator）發佈 22 筆，儀表板經 9001 全數收到。
- operator 經 8883 寫 `ids/alert` 成功；9001 嘗試寫入被擋（唯讀確認）。
- `verify-v1.sh` T1–T7 全過（ctr 371–375），8883 封包 0 明文、1883 可見明文（對照不變）。

## 殘留限制

- **I5：匿名仍可在 1883 寫 `events/door-01`**。v0 裝置以明文匿名在 1883 發佈自身事件，無法同時「允許 v0 發事件」又「禁止匿名偽造事件」。對策：v1 demo 時停用 1883 listener（裝置改走 8883 憑證）。
- 未測「冒名 operator 投遞完整 OTA 映像」是否被簽章擋下（OTA 驗簽 11/22 已另行驗證，信任根為離線簽章私鑰，與傳輸身分分離）。
- 1883 匿名 `door/cmd` 維持不可寫，與修補前一致；v0 的 rogue-client 基準取自未套 ACL 時期。
