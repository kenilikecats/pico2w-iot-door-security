# 2026-11-21｜第 1 週 第 2 天：v1 broker mTLS

## 完成項目

- [x] 測試 PKI：`host/broker/gen-certs.sh`（ECDSA P-256；CA、broker、door-01、operator）
- [x] broker 新增 `8883` mTLS listener：`host/broker/v1-mtls.conf`
- [x] mTLS 正反向驗證（見下）
- [x] 裝置憑證與私鑰拷至 `keys/pki/`（gitignore；CA 私鑰只留在 Kali `~/pki/`）

## 目前環境

| 角色 | 位址 / 版本 |
|---|---|
| 隔離熱點 | 網段改為 `192.0.2.0/24`（熱點重開後換網段） |
| Kali VM | `192.0.2.99`；OpenSSL 3.6.3 |
| broker 埠 | `1883` 明文（v0 對照組，暫留）、`8883` mTLS（v1）、`9001` WebSocket（儀表板） |

> ⚠ v0 韌體的 `MQTT_BROKER_IP` 仍為舊網段 `192.0.2.99`，目前連不上 broker；要跑 v0 需更新 IP 並重新編譯。

## 設計決定

- **broker 憑證綁名稱 `broker.lab`、不綁 IP**：熱點每次可能換網段，綁 IP 就要重簽。Pico 以 IP 連線，但以 CA 驗證憑證鏈並比對主機名 `broker.lab`。
- **ECDSA P-256**：Pico 上 mbedTLS 的握手運算量遠小於 RSA-2048。
- **`use_identity_as_username`**：憑證 CN 即 MQTT 身分，後續 ACL 以此限制每個身分可用的主題。

## 驗證證據（Kali 本機，`localhost:8883`）

| 測試 | 預期 | 結果 |
|---|---|---|
| operator 有效憑證收發 `lab/mtls-test` | 成功 | ✅ 收到 `mtls-ok` |
| 不出示用戶端憑證 | 拒絕 | ✅ `Unable to connect (The connection was lost)` |
| 不受信任 CA 自簽、CN 冒用 `door-01` | 拒絕 | ✅ `Unable to connect (The connection was lost)` |
| `openssl s_client` 協商 | TLS ≥ 1.2、憑證驗證 OK | ✅ TLSv1.3、`TLS_AES_256_GCM_SHA384`、`Verification: OK` |

## 其他

- 開機後 Windows 自行關閉 Smart App Control（事件紀錄 5007，21:23:42，開機後約 1 分鐘；前一日安裝 KB5121794、KB5127694，系統版本 26200 → 26300）。非本專案操作造成。韌體仍在 Kali 編譯，流程不變。

## 下一步

1. v1 韌體：Pico 以 mbedTLS 連 `8883`，嵌入 CA 與 door-01 憑證（從 `keys/pki/` 產生標頭，不進版控）
2. broker ACL：door-01 只能訂閱 `door/cmd`、發佈自己的主題
3. 決定 v0 對照組是否保留 1883，以及熱點 IP 變動的處理方式
