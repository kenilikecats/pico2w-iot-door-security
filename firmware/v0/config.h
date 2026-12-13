/*
 * config.h — v0 標靶裝置設定
 *
 * ⚠ 僅限課堂隔離網路、自有設備使用（ACM code of ethics）。
 *
 * 本檔中的機密值（WiFi 密碼、門鎖密碼）在 v0 是「刻意寫死在韌體裡」，
 * 這正是要展示的弱點之一（CWE-798 Hard-coded Credentials）。
 * v1 會改為每台裝置獨立金鑰、不寫死於原始碼。
 */
#ifndef CONFIG_H
#define CONFIG_H

/* --- WiFi（隔離熱點）---
 * 實際帳密放在 wifi_secrets.h（不進版控）。
 * 第一次使用：複製 wifi_secrets.example.h 為 wifi_secrets.h 再填入。
 */
#include "wifi_secrets.h"

/* --- MQTT broker（Kali 上的 mosquitto）---
 * 注意：手機熱點重開後 IP 可能改變，變動時需同步更新此處並重新編譯。
 */
#define MQTT_BROKER_IP   "192.0.2.133"
#define MQTT_BROKER_PORT 1883              /* v0：明文 MQTT（CWE-319），v1 改 8883 mTLS */

/* --- 裝置身分 --- */
#define DEVICE_ID        "door-01"

/*
 * 門鎖密碼：v0 寫死且刻意設弱（CWE-798 + CWE-521 Weak Password Requirements）。
 * 收到 "unlock <DOOR_SECRET>" 即開鎖。無次數限制（CWE-307）、無新鮮度（CWE-294）。
 */
#define DOOR_SECRET      "0000"

/* --- MQTT 主題（對應 設計.md §1.1）--- */
#define TOPIC_CMD        "door/cmd"
#define TOPIC_STATE      "door/state"
#define TOPIC_TELEMETRY  "sensor/telemetry"
#define TOPIC_EVENTS     "events/door-01"
#define TOPIC_OTA_OFFER  "ota/offer"
#define TOPIC_OTA_DATA   "ota/data"
#define TOPIC_OTA_RESULT "ota/result"

/* OTA 目前版本；v0 不驗簽、不防降級（CWE-494）*/
#define OTA_VERSION      1

/* 遙測發佈週期（毫秒）*/
#define TELEMETRY_PERIOD_MS 5000

/* broker 斷線後的重連間隔（毫秒）*/
#define RECONNECT_PERIOD_MS 5000

#endif /* CONFIG_H */
