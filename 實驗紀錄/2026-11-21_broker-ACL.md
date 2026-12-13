# 2026-11-21｜第 1 週 第 2 天：broker ACL（最小權限授權）

**結論：broker 加上以身分為基礎的 ACL，門鎖指令 `door/cmd` 只有 operator 能發佈。**
補上 F-3（CWE-287）的授權面：先前 8883 只做「驗證身分」（require_certificate），ACL 再加「限制每個身分能做什麼」。

檔案：`host/broker/acl-v1`、`host/broker/v1-acl.conf`（acl_file 指令）

## 政策（`acl-v1`）

| 身分 | 可發佈 | 可訂閱 |
|---|---|---|
| 匿名（1883 明文 / 9001 儀表板） | sensor/telemetry、door/state、events/#、lab/results/#、ids/alert | 全部 |
| door-01（憑證 CN） | 自己的 telemetry/state、events/door-01、ota/# | door/cmd |
| operator（憑證 CN） | 全部 | 全部 |

**關鍵不變量**：`door/cmd` 不在匿名與 door-01 的可發佈清單 → 只有 operator 能下門鎖指令。
8883 以 `use_identity_as_username` 將憑證 CN 當成帳號，ACL 據此授權。

## 驗證（broker 層級，與板上韌體無關）

訂閱 `door/cmd` 當監看，三種身分各發一則：

| 來源 | 結果 |
|---|---|
| operator（8883 憑證） | ✅ 送達 `door/cmd` |
| door-01（8883 裝置憑證） | ✅ 被 ACL 擋下，未送達 |
| 匿名（1883 明文） | ✅ 被 ACL 擋下，未送達 |

最小權限其他檢查：
- door-01 可發自己的 `sensor/telemetry`（允許）
- door-01 發 `events/other`（他人事件）→ 被擋（僅能發 `events/door-01`）

端到端（板子仍為 v0）：
- v0 遙測仍正常流動（匿名 write telemetry 允許）。
- **匿名送 `unlock 0000` → 裝置沒有開鎖**，broker 在指令到達裝置前即擋下（對照 v0 基準 B4：加 ACL 前匿名可開鎖）。

## 意義與殘留

- 這是 **mTLS（驗證）之上的授權層**：即使某個裝置憑證外洩，持有者也無法用它下達門鎖指令。
- **殘留**：匿名仍可發佈 `sensor/telemetry`、`door/state`（偽造裝置狀態）。本專題為讓 v0 匿名裝置與儀表板共用同一 broker 而保留；嚴格 v1-only 部署應收緊為「只有 door-01 身分可發遙測」。
- 重現 v0「無 ACL」基準：移除 `/etc/mosquitto/conf.d/v1-acl.conf` 後重啟 mosquitto。
