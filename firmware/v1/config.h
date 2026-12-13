/*
 * config.h — v1 強化版設定（非機密）
 * 機密：WiFi 帳密 → wifi_secrets.h；憑證 / 私鑰 / HMAC 金鑰 → secrets_gen.h（皆不進版控）
 */
#ifndef CONFIG_H
#define CONFIG_H

/* WiFi 帳密、TLS 私鑰、HMAC 金鑰皆加密存放，開機時由 secrets.c 解密（見 secrets.h）。*/

/* --- broker ---
 * 以 mDNS 名稱尋找 broker（熱點換網段不受影響），失敗才用備援 IP。
 * TLS 驗證的主機名固定為 broker.lab（與 broker 憑證 SAN 相符，不綁 IP）。 */
#define MQTT_BROKER_MDNS      "kali.local"
#define MQTT_BROKER_FALLBACK  "192.0.2.99"
#define MQTT_BROKER_PORT      8883               /* mTLS（CWE-319 / CWE-287 修補）*/
#define MQTT_TLS_HOSTNAME     "broker.lab"

#define DEVICE_ID             "door-01"
#define FW_VERSION            "v1"

/* --- MQTT 主題（對應 設計.md §1.1）--- */
#define TOPIC_CMD             "door/cmd"
#define TOPIC_STATE           "door/state"
#define TOPIC_TELEMETRY       "sensor/telemetry"
#define TOPIC_EVENTS          "events/door-01"
#define TOPIC_OTA_OFFER       "ota/offer"
#define TOPIC_OTA_DATA        "ota/data"
#define TOPIC_OTA_RESULT      "ota/result"

/* OTA 目前版本（防降級基準）：更新須 version > 此值 */
#define OTA_VERSION           1

#define TELEMETRY_PERIOD_MS   5000
#define RECONNECT_PERIOD_MS   5000

/* --- 開鎖失敗次數限制（CWE-307 修補，由 Non-secure 業務邏輯執行）--- */
#define AUTH_MAX_FAILS        5          /* 連續失敗幾次後鎖定 */
#define AUTH_LOCKOUT_MS       30000      /* 鎖定時間 */

#endif /* CONFIG_H */
