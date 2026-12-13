/*
 * door_node_v0.c — 智慧門禁節點「脆弱版 v0」標靶韌體
 * 平台：Raspberry Pi Pico 2 W (RP2350 + CYW43439)
 *
 * ⚠ 僅限課堂隔離網路、自有單一設備使用（ACM code of ethics）。
 *   本韌體是防禦教學的「對照組標靶」，之後 v1 會逐層補上防禦。
 *
 * ── 行為 ──────────────────────────────────────────────
 *   · 連上隔離 WiFi 熱點，連到 broker（明文 MQTT:1883）
 *   · 訂閱 door/cmd，收到 "unlock <密碼>" → 開鎖（LED 亮），"lock" → 上鎖
 *   · 門鎖狀態發到 door/state，遙測發到 sensor/telemetry，事件發到 events/door-01
 *   · 板載 LED 代表門鎖：亮=開、暗=關
 *
 * ── 本版「刻意保留」的弱點（對照 docs/威脅模型.md 與攻防矩陣）──
 *   CWE-319  明文傳輸：MQTT 無 TLS，內容可被擷取
 *   CWE-798  寫死憑證：WiFi 與門鎖密碼編譯進韌體（見 config.h）
 *   CWE-521  弱密碼：門鎖密碼 "0000"
 *   CWE-294  無新鮮度：指令不含計數器/時間戳，相同訊息永遠被接受
 *   CWE-306/307 無驗證強化：開鎖密碼錯誤不限次數、不告警
 *   CWE-20   輸入驗證不足：payload 僅做最低限度處理
 *   這些弱點在 v1 會分別以 mTLS、OTP 金鑰、HMAC+計數器、速率限制、嚴格驗證修補。
 */

#include <string.h>
#include <stdio.h>
#include <malloc.h>
#include "pico/stdlib.h"
#include "pico/cyw43_arch.h"
#include "lwip/apps/mqtt.h"
#include "lwip/ip_addr.h"
#include "config.h"
#include "ota.h"

/* 門鎖以板載 LED 表示（Pico W 系列 LED 在 CYW43 上）*/
#define led_set(on) cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, (on))

static mqtt_client_t *s_client;

/* OTA 結果緩衝（回呼只設旗標，主迴圈發佈）*/
static volatile bool s_ota_result_ready;
static char     s_ota_result[OTA_RESULT_MAX];
static uint32_t s_ota_result_ver;
static void ota_report(const char *result, uint32_t version) {
    strncpy(s_ota_result, result, sizeof s_ota_result - 1);
    s_ota_result[sizeof s_ota_result - 1] = '\0';
    s_ota_result_ver = version;
    s_ota_result_ready = true;
}

/* 接收緩衝（由 MQTT 回呼填入，主迴圈消化）*/
static char     s_in_topic[64];
static uint8_t  s_in_payload[256];
static uint16_t s_in_len;

/* 與主迴圈溝通的狀態旗標 */
static volatile bool s_door_unlocked   = false;
static volatile bool s_state_dirty     = false;  /* 門鎖狀態有變，需發佈 */
static volatile bool s_event_pending    = false;
static char          s_event_text[96];
static volatile bool s_connected       = false;

/* ─── 發佈小工具（只在主迴圈呼叫，避免與回呼爭用 lwIP 鎖）─── */
static void publish(const char *topic, const char *msg, uint8_t retain) {
    if (!s_client || !mqtt_client_is_connected(s_client)) return;
    cyw43_arch_lwip_begin();
    mqtt_publish(s_client, topic, msg, strlen(msg), 0 /*qos*/, retain, NULL, NULL);
    cyw43_arch_lwip_end();
}

static void queue_event(const char *text) {
    strncpy(s_event_text, text, sizeof(s_event_text) - 1);
    s_event_text[sizeof(s_event_text) - 1] = '\0';
    s_event_pending = true;
}

/* ─── 指令處理（在 MQTT 回呼內執行，只改旗標、不直接發佈）─── */
static void handle_command(const char *topic, const char *payload) {
    if (strcmp(topic, TOPIC_CMD) != 0) return;
    printf("[cmd] 收到: %s\n", payload);

    if (strncmp(payload, "unlock ", 7) == 0) {
        const char *pw = payload + 7;
        /* CWE-294：純比對密碼，不檢查計數器/時間戳 → 可重放
         * CWE-307：密碼錯誤不計次、不鎖定 */
        if (strcmp(pw, DOOR_SECRET) == 0) {
            if (!s_door_unlocked) { s_door_unlocked = true; s_state_dirty = true; }
            queue_event("unlock OK");
            printf("[door] 開鎖\n");
        } else {
            queue_event("unlock FAIL (wrong secret)");
            printf("[door] 密碼錯誤\n");
        }
    } else if (strcmp(payload, "lock") == 0) {
        if (s_door_unlocked) { s_door_unlocked = false; s_state_dirty = true; }
        queue_event("lock");
        printf("[door] 上鎖\n");
    } else {
        queue_event("unknown command");
    }
}

/* ─── MQTT 回呼 ─── */
static void cb_incoming_publish(void *arg, const char *topic, u32_t tot_len) {
    (void)arg; (void)tot_len;
    strncpy(s_in_topic, topic, sizeof(s_in_topic) - 1);
    s_in_topic[sizeof(s_in_topic) - 1] = '\0';
    s_in_len = 0;
}

static void cb_incoming_data(void *arg, const u8_t *data, u16_t len, u8_t flags) {
    (void)arg;
    bool last = (flags & MQTT_DATA_FLAG_LAST) != 0;
    if (strcmp(s_in_topic, TOPIC_OTA_OFFER) == 0) { ota_on_offer(data, len, last); return; }
    if (strcmp(s_in_topic, TOPIC_OTA_DATA) == 0)  { ota_on_data(data, len, last);  return; }
    if (s_in_len + len < sizeof(s_in_payload)) {
        memcpy(s_in_payload + s_in_len, data, len);
        s_in_len += len;
    }
    if (last) {
        s_in_payload[s_in_len] = '\0';
        handle_command(s_in_topic, (const char *)s_in_payload);
    }
}

static void cb_subscribe(void *arg, err_t result) {
    (void)arg;
    printf("[mqtt] 訂閱 %s 結果=%d\n", TOPIC_CMD, result);
}

static void cb_connection(mqtt_client_t *client, void *arg, mqtt_connection_status_t status) {
    (void)arg;
    if (status == MQTT_CONNECT_ACCEPTED) {
        printf("[mqtt] 已連線 broker\n");
        struct mallinfo mi = mallinfo();   /* arena 只增不減 = heap 峰值（與 v1 對照）*/
        printf("[mem] heap 峰值 %u bytes，目前使用 %u bytes\n", (unsigned)mi.arena, (unsigned)mi.uordblks);
        s_connected = true;
        mqtt_set_inpub_callback(client, cb_incoming_publish, cb_incoming_data, NULL);
        mqtt_subscribe(client, TOPIC_CMD, 0, cb_subscribe, NULL);
        mqtt_subscribe(client, TOPIC_OTA_OFFER, 0, cb_subscribe, NULL);
        mqtt_subscribe(client, TOPIC_OTA_DATA, 0, cb_subscribe, NULL);
        s_state_dirty = true;            /* 上線先報一次狀態 */
        queue_event("device online");
    } else {
        printf("[mqtt] 連線失敗 status=%d，稍後重試\n", status);
        s_connected = false;
    }
}

/* 建立連線（首次與斷線重連共用）。broker 重啟、熱點短斷時由主迴圈每 5 秒重試。*/
static void mqtt_connect_now(void) {
    static struct mqtt_connect_client_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.client_id   = DEVICE_ID;
    ci.keep_alive  = 30;
    /* v0：無使用者/密碼、無 TLS（CWE-319）*/

    ip_addr_t broker;
    if (!ipaddr_aton(MQTT_BROKER_IP, &broker)) {
        printf("[mqtt] broker IP 格式錯誤: %s\n", MQTT_BROKER_IP);
        return;
    }
    if (!s_client) s_client = mqtt_client_new();
    if (!s_client) { printf("[mqtt] client 配置失敗\n"); return; }

    cyw43_arch_lwip_begin();
    err_t e = mqtt_client_connect(s_client, &broker, MQTT_BROKER_PORT,
                                  cb_connection, NULL, &ci);
    cyw43_arch_lwip_end();
    printf("[mqtt] 連線中 %s:%d (err=%d)\n", MQTT_BROKER_IP, MQTT_BROKER_PORT, e);
}

/* ─── 主程式 ─── */
int main(void) {
    stdio_init_all();
    sleep_ms(2000);                      /* 等 USB 序列埠就緒，方便看 log */
    printf("\n=== 門禁節點 v0（脆弱版）啟動 ===\n");

    if (cyw43_arch_init()) {
        printf("[wifi] cyw43 初始化失敗\n");
        return 1;
    }
    cyw43_arch_enable_sta_mode();
    led_set(false);                      /* 開機預設上鎖 */

    printf("[wifi] 連線到 SSID=%s ...\n", WIFI_SSID);
    if (cyw43_arch_wifi_connect_timeout_ms(WIFI_SSID, WIFI_PASSWORD,
                                           CYW43_AUTH_WPA2_AES_PSK, 30000)) {
        printf("[wifi] 連線失敗\n");
        return 1;
    }
    printf("[wifi] 已連線，IP=%s\n",
           ip4addr_ntoa(netif_ip4_addr(netif_default)));

    /* v0：OTA 不驗簽（pubkey=NULL）→ 任何映像都接受（CWE-494 標靶）*/
    ota_init(OTA_VERSION, NULL, 0, ota_report);

    mqtt_connect_now();

    absolute_time_t next_telemetry = make_timeout_time_ms(TELEMETRY_PERIOD_MS);
    absolute_time_t next_reconnect = make_timeout_time_ms(RECONNECT_PERIOD_MS);
    bool mqtt_was_down = false;
    uint32_t seq = 0;
    char buf[160];

    while (true) {
        cyw43_arch_poll();               /* threadsafe_background 下仍建議定期呼叫 */

        /* 斷線重連：每 RECONNECT_PERIOD_MS 重試一次 */
        cyw43_arch_lwip_begin();
        bool up = s_client && mqtt_client_is_connected(s_client);
        cyw43_arch_lwip_end();
        if (!up) {
            if (!mqtt_was_down) { printf("[mqtt] 連線中斷，將自動重連\n"); mqtt_was_down = true; }
            if (absolute_time_diff_us(get_absolute_time(), next_reconnect) <= 0) {
                next_reconnect = make_timeout_time_ms(RECONNECT_PERIOD_MS);
                mqtt_connect_now();
            }
        } else {
            if (mqtt_was_down) printf("[mqtt] 已恢復連線\n");
            mqtt_was_down = false;
        }

        /* OTA：v0 不驗簽，直接接受（CWE-494）*/
        if (ota_pending()) ota_process();
        if (s_ota_result_ready) {
            s_ota_result_ready = false;
            printf("[ota] %s（version=%lu）\n", s_ota_result, (unsigned long)s_ota_result_ver);
            snprintf(buf, sizeof(buf),
                     "{\"device\":\"%s\",\"ver\":\"v0\",\"ota\":\"%s\",\"version\":%lu,\"current\":%lu}",
                     DEVICE_ID, s_ota_result, (unsigned long)s_ota_result_ver,
                     (unsigned long)ota_current_version());
            publish(TOPIC_OTA_RESULT, buf, 0);
        }

        /* 門鎖狀態有變 → 更新 LED 並發佈 */
        if (s_state_dirty) {
            s_state_dirty = false;
            led_set(s_door_unlocked);
            snprintf(buf, sizeof(buf), "{\"device\":\"%s\",\"lock\":\"%s\"}",
                     DEVICE_ID, s_door_unlocked ? "unlocked" : "locked");
            publish(TOPIC_STATE, buf, 1 /*retain*/);
        }

        /* 事件 → events 主題（儀表板/IDS 訂閱）*/
        if (s_event_pending) {
            s_event_pending = false;
            snprintf(buf, sizeof(buf),
                     "{\"device\":\"%s\",\"ver\":\"v0\",\"event\":\"%s\"}",
                     DEVICE_ID, s_event_text);
            publish(TOPIC_EVENTS, buf, 0);
        }

        /* 週期遙測 */
        if (absolute_time_diff_us(get_absolute_time(), next_telemetry) <= 0) {
            next_telemetry = make_timeout_time_ms(TELEMETRY_PERIOD_MS);
            snprintf(buf, sizeof(buf),
                     "{\"device\":\"%s\",\"seq\":%lu,\"temp\":25.0,\"lock\":\"%s\"}",
                     DEVICE_ID, (unsigned long)seq++,
                     s_door_unlocked ? "unlocked" : "locked");
            publish(TOPIC_TELEMETRY, buf, 0);
        }

        sleep_ms(10);
    }
    return 0;
}
