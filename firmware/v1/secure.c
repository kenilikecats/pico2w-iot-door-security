/*
 * secure.c — v1 強化版門禁節點：Secure 世界
 * 平台：Raspberry Pi Pico 2 W（RP2350 Arm Secure + CYW43439）
 *
 * Secure 世界負責：
 *   · WiFi / lwIP / MQTT over TLS（mTLS，裝置私鑰只在這裡）  ← CWE-319、CWE-287
 *   · 指令 HMAC 驗證與防重送計數器（HMAC 金鑰只在這裡）     ← CWE-798/521、CWE-294
 *   · 依 Non-secure 的決策控制門鎖 LED、發佈狀態與事件
 * Non-secure 世界（ns_app.c）負責解析不可信的指令內容     ← CWE-20、CWE-307
 *
 * 機密來源：secrets_gen.h（tools/gen-v1-secrets.sh 產生，不進版控）
 */
#include <stdio.h>
#include <string.h>
#include <malloc.h>
#include <arm_cmse.h>
#include "pico/stdlib.h"
#include "pico/cyw43_arch.h"
#include "pico/sha256.h"
#include "lwip/apps/mqtt.h"
#include "lwip/apps/mqtt_priv.h"
#include "lwip/altcp_tls.h"
#include "lwip/dns.h"
#include "mbedtls/ssl.h"
#include "hardware/structs/sau.h"
#include "hardware/structs/watchdog.h"
#include "hardware/watchdog.h"
#include "hardware/exception.h"
#include "hardware/sync.h"
#include "config.h"
#include "tz_api.h"
#include "secrets_gen.h"      /* 公開：CA / 裝置憑證 / OTA 公鑰 */
#include "secrets.h"          /* 加密後解密：WiFi 帳密 / TLS 私鑰 / HMAC 金鑰 */
#include "ota.h"
#include "s2_layout.h"        /* stage-2 loader 交接格式（等效 Secure Boot）*/

/* ═════════════════════════ TrustZone（沿用 tz_spike，實測通過）═════════════════════════ */
extern char __tz_nsc_start[], __tz_nsc_end[];
extern char __tz_ns_text_start[], __tz_ns_text_end[];
extern char __tz_ns_ram_start[], __tz_ns_ram_end[];
extern char __tz_ns_stack_limit[], __tz_ns_stack_top[];
extern void ns_handle_cmd(void);
extern void (* const ns_vector_table[16])(void);
extern tz_shared_t ns_shared;

#define REG(a)                (*(volatile uint32_t *)(uintptr_t)(a))
#define SCB_SHCSR             0xE000ED24u
#define SHCSR_SECUREFAULTENA  (1u << 19)
#define SAU_SFSR              0xE000EDE4u
#define SAU_SFAR              0xE000EDE8u
#define SCB_NS_VTOR           0xE002ED08u
/* SecureFault 紀錄：watchdog scratch[0] = FAULT_TAG | SFSR(8 bits)、[1] = SFAR、[2] = NS_PC
 * scratch[3] 留給 stage-2 loader 交接驗簽結果（s2_layout.h），SDK 使用 [4..7] */
#define FAULT_TAG             0x7A5EC000u
#define FAULT_TAG_MASK        0xFFFFFF00u

static void securefault_isr(void) {
    uint32_t sfsr = REG(SAU_SFSR), sfar = REG(SAU_SFAR), msp_ns;
    __asm volatile ("mrs %0, msp_ns" : "=r"(msp_ns));
    watchdog_hw->scratch[0] = FAULT_TAG | (sfsr & 0xFFu);
    watchdog_hw->scratch[1] = sfar;
    watchdog_hw->scratch[2] = ((volatile uint32_t *)msp_ns)[6];
    REG(SAU_SFSR) = sfsr;
    watchdog_reboot(0, 0, 10);                 /* 例外中無法經 USB 印出，存好後重開 */
    for (;;) tight_loop_contents();
}

static void sau_region(uint32_t n, const void *start, const void *end, bool nsc) {
    sau_hw->rnr  = n;
    sau_hw->rbar = (uint32_t)(uintptr_t)start & ~0x1fu;
    sau_hw->rlar = (((uint32_t)(uintptr_t)end - 1u) & ~0x1fu) | (nsc ? 0x2u : 0u) | 0x1u;
}

static void tz_init(void) {
    memset(__tz_ns_ram_start, 0, (size_t)(__tz_ns_ram_end - __tz_ns_ram_start));
    sau_region(0, __tz_nsc_start,     __tz_nsc_end,     true);   /* NSC：閘道 */
    sau_region(1, __tz_ns_text_start, __tz_ns_text_end, false);  /* NS 程式碼 */
    sau_region(2, __tz_ns_ram_start,  __tz_ns_ram_end,  false);  /* NS 資料 / 堆疊 */
    sau_hw->ctrl = 0x1u;                                          /* 其餘全部 Secure */
    __dsb(); __isb();
    REG(SCB_NS_VTOR) = (uint32_t)(uintptr_t)ns_vector_table;
    __asm volatile ("msr msplim_ns, %0" :: "r"(__tz_ns_stack_limit));
    __asm volatile ("msr msp_ns, %0"    :: "r"(__tz_ns_stack_top));
    exception_set_exclusive_handler(SECUREFAULT_EXCEPTION, securefault_isr);
    REG(SCB_SHCSR) |= SHCSR_SECUREFAULTENA;
    __dsb(); __isb();
}

typedef void __attribute__((cmse_nonsecure_call)) ns_entry_t(void);

/* ═════════════════════════ HMAC-SHA256（硬體 SHA-256）═════════════════════════ */
static void wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }

static void sha256_two(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]) {
    pico_sha256_state_t st;
    sha256_result_t r;
    pico_sha256_start_blocking(&st, SHA256_BIG_ENDIAN, false);
    pico_sha256_update_blocking(&st, a, alen);
    if (blen) pico_sha256_update_blocking(&st, b, blen);
    pico_sha256_finish(&st, &r);
    memcpy(out, r.bytes, 32);
}

static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k0[64] = {0}, pad[64], inner[32];
    memcpy(k0, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36;
    sha256_two(pad, 64, msg, mlen, inner);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5c;
    sha256_two(pad, 64, inner, 32, out);
    wipe(k0, sizeof k0); wipe(pad, sizeof pad); wipe(inner, sizeof inner);
}

static bool hmac_selftest(void) {                 /* RFC 4231 測試案例 2 */
    static const uint8_t expect[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
    };
    uint8_t mac[32];
    hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, mac);
    return memcmp(mac, expect, 32) == 0;
}

/* ═════════════════════════ Secure 服務：指令驗證（經 tz_gateway.S 進入）═════════════════════════ */
static uint32_t s_last_ctr;                       /* 防重送：最後一個通過驗證的計數器 */
static uint32_t s_gw_calls, s_gw_from_ns;

/* 授權決策由 Secure 持有：門鎖只依「本次 Non-secure 呼叫期間、Secure 親自驗證通過的指令」動作。
 * Non-secure 寫在 ns_shared 的 result / door_unlocked 只當作回報，不作為開鎖依據——
 * 即使 Non-secure 解析器被攻破，沒有合法 HMAC 也開不了門（授權完整性，不只金鑰機密性）。*/
static volatile bool     s_verified;              /* 本次呼叫期間是否有指令通過驗證 */
static volatile uint32_t s_verified_cmd, s_verified_ctr;
static bool              s_door_unlocked;         /* 門鎖實際狀態（Secure 記憶體，Non-secure 無法寫入）*/
static uint32_t          s_anomalies;             /* Non-secure 回報與 Secure 驗證結果不一致的次數 */

int tz_verify_cmd_impl(uint32_t cmd, uint32_t ctr, const uint8_t *tag, uint32_t from_ns);
int tz_verify_cmd_impl(uint32_t cmd, uint32_t ctr, const uint8_t *tag, uint32_t from_ns) {
    s_gw_calls++;
    if (from_ns) s_gw_from_ns++;

    if (!cmse_check_address_range((void *)tag, 32, CMSE_NONSECURE)) return TZ_V_PTR;
    if (cmd != TZ_CMD_UNLOCK && cmd != TZ_CMD_LOCK) return TZ_V_ARG;

    uint8_t given[32], mac[32];
    memcpy(given, tag, 32);                       /* 先複製，避免 Non-secure 在比對中途改內容 */

    char msg[48];
    int n = snprintf(msg, sizeof msg, "%s|%s|%lu", DEVICE_ID,
                     cmd == TZ_CMD_UNLOCK ? "unlock" : "lock", (unsigned long)ctr);
    hmac_sha256(DEVICE_HMAC_KEY, sizeof DEVICE_HMAC_KEY, (const uint8_t *)msg, (size_t)n, mac);

    uint8_t diff = 0;                             /* 固定時間比對，避免時序側通道 */
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(mac[i] ^ given[i]);
    wipe(mac, sizeof mac); wipe(given, sizeof given);

    if (diff) return TZ_V_BADMAC;
    /* 先驗 HMAC 再驗計數器：沒有金鑰的人無法藉回應探測目前計數器 */
    if (ctr <= s_last_ctr) return TZ_V_REPLAY;
    s_last_ctr = ctr;
    s_verified_cmd = cmd;                         /* 記下 Secure 親自驗證過的指令，供 process_inbox 驅動門鎖 */
    s_verified_ctr = ctr;
    s_verified = true;
    return TZ_V_OK;
}

/* ═════════════════════════ 網路：WiFi / mDNS / MQTT over mTLS ═════════════════════════ */
#define led_set(on) cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, (on))

static mqtt_client_t *s_client;
static struct altcp_tls_config *s_tls;
static ip_addr_t s_broker;
static volatile int s_dns_state;                  /* 0=查詢中 1=成功 -1=失敗 */
static absolute_time_t s_conn_start;
static uint32_t s_handshake_ms;
static volatile bool s_just_connected;

/* 指令收件匣：MQTT 回呼（中斷內容）寫入，主迴圈取出後交給 Non-secure */
static char s_in_topic[32];
static char s_in_buf[TZ_IN_MAX + 1];
static volatile uint32_t s_in_len;
static volatile bool s_in_ready, s_in_drop;
static uint32_t s_dropped;

static void cb_dns(const char *name, const ip_addr_t *ip, void *arg) {
    (void)name; (void)arg;
    if (ip) { s_broker = *ip; s_dns_state = 1; } else { s_dns_state = -1; }
}

static void resolve_broker(void) {
    s_dns_state = 0;
    cyw43_arch_lwip_begin();
    err_t e = dns_gethostbyname(MQTT_BROKER_MDNS, &s_broker, cb_dns, NULL);
    cyw43_arch_lwip_end();
    if (e == ERR_OK) s_dns_state = 1;
    absolute_time_t until = make_timeout_time_ms(3000);
    while (s_dns_state == 0 && absolute_time_diff_us(get_absolute_time(), until) > 0) sleep_ms(20);

    if (s_dns_state == 1) {
        printf("[dns] %s → %s（mDNS）\n", MQTT_BROKER_MDNS, ipaddr_ntoa(&s_broker));
    } else {
        ipaddr_aton(MQTT_BROKER_FALLBACK, &s_broker);
        printf("[dns] mDNS 查詢失敗，改用備援 IP %s\n", MQTT_BROKER_FALLBACK);
    }
}

enum in_kind { IN_NONE, IN_CMD, IN_OTA_OFFER, IN_OTA_DATA };
static enum in_kind s_in_kind;

static void cb_incoming_publish(void *arg, const char *topic, u32_t tot_len) {
    (void)arg; (void)tot_len;
    if (strcmp(topic, TOPIC_CMD) == 0)             s_in_kind = IN_CMD;
    else if (strcmp(topic, TOPIC_OTA_OFFER) == 0)  s_in_kind = IN_OTA_OFFER;
    else if (strcmp(topic, TOPIC_OTA_DATA) == 0)   s_in_kind = IN_OTA_DATA;
    else                                           s_in_kind = IN_NONE;
    if (s_in_kind == IN_CMD) {
        if (s_in_ready) { s_in_drop = true; s_dropped++; }   /* 前一則尚未處理 */
        else            { s_in_drop = false; s_in_len = 0; }
    }
}

static void cb_incoming_data(void *arg, const u8_t *data, u16_t len, u8_t flags) {
    (void)arg;
    bool last = (flags & MQTT_DATA_FLAG_LAST) != 0;
    switch (s_in_kind) {
    case IN_CMD:
        if (s_in_drop) return;
        for (u16_t i = 0; i < len; i++) {
            if (s_in_len < TZ_IN_MAX) s_in_buf[s_in_len] = (char)data[i];
            if (s_in_len <= TZ_IN_MAX) s_in_len++;
        }
        if (last) s_in_ready = true;
        break;
    case IN_OTA_OFFER: ota_on_offer(data, len, last); break;
    case IN_OTA_DATA:  ota_on_data(data, len, last);  break;
    default: break;
    }
}

static void cb_subscribe(void *arg, err_t result) {
    (void)arg;
    (void)result;
}

static void cb_connection(mqtt_client_t *client, void *arg, mqtt_connection_status_t status) {
    (void)arg;
    if (status == MQTT_CONNECT_ACCEPTED) {
        s_handshake_ms = (uint32_t)(absolute_time_diff_us(s_conn_start, get_absolute_time()) / 1000);
        printf("[mqtt] mTLS 連線成功（含 TLS 握手 %lu ms）\n", (unsigned long)s_handshake_ms);
        mqtt_set_inpub_callback(client, cb_incoming_publish, cb_incoming_data, NULL);
        mqtt_subscribe(client, TOPIC_CMD, 1, cb_subscribe, NULL);
        mqtt_subscribe(client, TOPIC_OTA_OFFER, 1, cb_subscribe, NULL);
        mqtt_subscribe(client, TOPIC_OTA_DATA, 1, cb_subscribe, NULL);
        s_just_connected = true;
    } else {
        printf("[mqtt] 連線失敗 / 中斷 status=%d\n", status);
    }
}

static void mqtt_connect_now(void) {
    static struct mqtt_connect_client_info_t ci;
    memset(&ci, 0, sizeof ci);
    ci.client_id  = DEVICE_ID;
    ci.keep_alive = 30;
    ci.tls_config = s_tls;                         /* mTLS：出示 door-01 憑證並驗證 broker */

    if (!s_client) s_client = mqtt_client_new();
    if (!s_client) { printf("[mqtt] client 配置失敗\n"); return; }

    cyw43_arch_lwip_begin();
    s_conn_start = get_absolute_time();
    err_t e = mqtt_client_connect(s_client, &s_broker, MQTT_BROKER_PORT, cb_connection, NULL, &ci);
    if (e == ERR_OK) {
        /* 驗證 broker 憑證的主機名（SAN: broker.lab），也作為 SNI */
        mbedtls_ssl_set_hostname(altcp_tls_context(s_client->conn), MQTT_TLS_HOSTNAME);
    }
    cyw43_arch_lwip_end();
    printf("[mqtt] 連線 %s:%d（TLS 主機名 %s）err=%d\n",
           ipaddr_ntoa(&s_broker), MQTT_BROKER_PORT, MQTT_TLS_HOSTNAME, e);
}

static bool mqtt_up(void) {
    cyw43_arch_lwip_begin();
    bool up = s_client && mqtt_client_is_connected(s_client);
    cyw43_arch_lwip_end();
    return up;
}

/* 回傳是否已排入送出佇列。輸出緩衝（MQTT_OUTPUT_RINGBUF_SIZE）滿時 mqtt_publish 回傳 ERR_MEM——
 * 11/23 實測：剛連線時連續發佈 4 則，後兩則因此遺失。需要必達的事件由呼叫端重試。*/
static bool publish(const char *topic, const char *msg, uint8_t retain) {
    if (!mqtt_up()) return false;
    cyw43_arch_lwip_begin();
    err_t e = mqtt_publish(s_client, topic, msg, (u16_t)strlen(msg), 1, retain, NULL, NULL);
    cyw43_arch_lwip_end();
    if (e != ERR_OK) printf("[mqtt] 發佈失敗 err=%d（%s），訊息未送出\n", (int)e, topic);
    return e == ERR_OK;
}

/* ═════════════════════════ 指令處理：交給 Non-secure 決策 ═════════════════════════ */
static const char *result_name(uint32_t r) {
    switch (r) {
    case TZ_R_UNLOCK_OK:  return "unlock OK";
    case TZ_R_LOCK_OK:    return "lock OK";
    case TZ_R_BAD_FORMAT: return "rejected: bad format";
    case TZ_R_BAD_MAC:    return "rejected: bad HMAC";
    case TZ_R_REPLAY:     return "rejected: replay";
    case TZ_R_LOCKED_OUT: return "rejected: locked out";
    case TZ_R_PROBE_OK:   return "tzprobe read OK";
    default:              return "none";
    }
}

static void publish_state(void) {
    char buf[96];
    snprintf(buf, sizeof buf, "{\"device\":\"%s\",\"lock\":\"%s\"}",
             DEVICE_ID, s_door_unlocked ? "unlocked" : "locked");
    publish(TOPIC_STATE, buf, 1);
}

static bool publish_event(const char *text, uint32_t ctr) {
    char buf[224];
    snprintf(buf, sizeof buf, "{\"device\":\"%s\",\"ver\":\"%s\",\"event\":\"%s\",\"ctr\":%lu}",
             DEVICE_ID, FW_VERSION, text, (unsigned long)ctr);
    return publish(TOPIC_EVENTS, buf, 0);
}

/* OTA 驗證結果：回呼只緩衝，主迴圈發佈（避免在 ota_process 內碰 MQTT 重入）*/
static volatile bool s_ota_result_ready;
static char     s_ota_result[OTA_RESULT_MAX];
static uint32_t s_ota_result_ver;
static void ota_report(const char *result, uint32_t version) {
    strncpy(s_ota_result, result, sizeof s_ota_result - 1);
    s_ota_result[sizeof s_ota_result - 1] = '\0';
    s_ota_result_ver = version;
    s_ota_result_ready = true;
}

static void process_inbox(void) {
    uint32_t len = s_in_len;
    uint32_t copy = len < TZ_IN_MAX ? len : TZ_IN_MAX;
    ns_shared.now_ms = to_ms_since_boot(get_absolute_time());
    ns_shared.in_len = len;
    memcpy(ns_shared.in_buf, s_in_buf, copy);
    ns_shared.in_buf[copy] = '\0';
    ns_shared.door_unlocked = s_door_unlocked;     /* 讓 Non-secure 看到實際狀態（僅供參考）*/
    s_in_ready = false;

    bool before = s_door_unlocked;
    s_verified = false;
    absolute_time_t t0 = get_absolute_time();
    ns_entry_t *entry = cmse_nsfptr_create((ns_entry_t *)ns_handle_cmd);
    entry();                                       /* BLXNS → Non-secure 業務邏輯 */
    uint32_t us = (uint32_t)absolute_time_diff_us(t0, get_absolute_time());

    /* 門鎖只依 Secure 驗證過的指令動作；Non-secure 的 door_unlocked 不採信 */
    uint32_t r = ns_shared.result;
    uint32_t expect = TZ_R_NONE;
    if (s_verified) {
        s_door_unlocked = (s_verified_cmd == TZ_CMD_UNLOCK);
        expect = s_door_unlocked ? TZ_R_UNLOCK_OK : TZ_R_LOCK_OK;
    }
    bool ns_claims_ok = (r == TZ_R_UNLOCK_OK || r == TZ_R_LOCK_OK);
    bool anomaly = (ns_claims_ok && r != expect) ||          /* 宣稱成功，但 Secure 沒驗證過這個指令 */
                   (s_verified && !ns_claims_ok) ||          /* Secure 驗證通過，回報卻是失敗 */
                   (ns_shared.door_unlocked != (uint32_t)s_door_unlocked);  /* 決策欄位被竄改 */

    printf("[cmd] %s（ctr=%lu，處理 %lu us）\n", result_name(r),
           (unsigned long)ns_shared.ctr, (unsigned long)us);
    if (s_door_unlocked != before) {
        led_set(s_door_unlocked);
        publish_state();
    }
    if (anomaly) {
        s_anomalies++;
        char ev[128];
        snprintf(ev, sizeof ev, "anomaly: NS '%s' door=%lu; S verified %s -> %s (NS ignored)",
                 result_name(r), (unsigned long)ns_shared.door_unlocked,
                 s_verified ? (s_verified_cmd == TZ_CMD_UNLOCK ? "unlock" : "lock") : "nothing",
                 s_door_unlocked ? "unlocked" : "locked");
        printf("[tz] ⚠ %s\n", ev);
        publish_event(ev, s_verified ? s_verified_ctr : 0);
        return;
    }
    if (r == TZ_R_PROBE_OK) {
        char ev[80];
        snprintf(ev, sizeof ev, "tzprobe read OK: [%08lx] = %08lx",
                 (unsigned long)ns_shared.probe_addr, (unsigned long)ns_shared.probe_val);
        printf("[tz] %s\n", ev);
        publish_event(ev, 0);
        return;
    }
    publish_event(result_name(ns_shared.result), ns_shared.ctr);
}

#define BOOT_EV_RETRY_MS 500

/* ═════════════════════════ main ═════════════════════════ */
int main(void) {
    stdio_init_all();
    sleep_ms(1500);
    printf("\n=== 門禁節點 v1（強化版：mTLS + HMAC + TrustZone）啟動 ===\n");

    /* 等效 Secure Boot：是否經 stage-2 loader 驗簽後啟動（loader 交接於 scratch[3]）*/
    uint32_t s2 = watchdog_hw->scratch[S2_SCRATCH];
    watchdog_hw->scratch[S2_SCRATCH] = 0;
    if ((s2 >> 24) == S2_PASS_TAG)
        printf("[boot] 經 stage-2 loader 驗簽通過後啟動（SHA-256 + ECDSA 耗時 %lu.%03lu ms）\n",
               (unsigned long)((s2 & 0xFFFFFFu) / 1000), (unsigned long)((s2 & 0xFFFFFFu) % 1000));
    else
        printf("[boot] ⚠ 未經 stage-2 loader 驗簽（直接燒錄啟動）\n");

    /* 上次是否因 SecureFault 重開：先保存，連上 broker 後再發佈事件（IDS / 儀表板可見）*/
    char fault_ev[96] = "";
    if ((watchdog_hw->scratch[0] & FAULT_TAG_MASK) == FAULT_TAG) {
        snprintf(fault_ev, sizeof fault_ev, "SecureFault blocked: SFSR=0x%02lx SFAR=%08lx NS_PC=%08lx",
                 (unsigned long)(watchdog_hw->scratch[0] & 0xFFu), (unsigned long)watchdog_hw->scratch[1],
                 (unsigned long)watchdog_hw->scratch[2]);
        printf("[tz] 上次重開原因：%s\n", fault_ev);
        watchdog_hw->scratch[0] = 0;
    }
#ifdef TZ_FAULT_TEST
    printf("[tz] ⚠ 故障測試建置（TZ_FAULT_TEST）：含 tzprobe 任意讀取，勿用於正式部署\n");
#endif

    /* 解密 at-rest 金鑰（WiFi / TLS 私鑰 / HMAC）。未佈建或非此板 → 印唯一碼並停機 */
    char uid[24];
    if (!secrets_unlock(uid, sizeof uid)) {
        printf("[prov] 金鑰未佈建或非此板。本板晶片唯一碼：%s\n", uid);
        printf("[prov] 於主機執行：tools/encrypt-secrets.sh %s　再重新編譯燒錄\n", uid);
        for (;;) { sleep_ms(1000); }
    }
    printf("[sec] 金鑰已於 Secure 世界解密（晶片唯一碼 %s）\n", uid);

    uint8_t fp[32];
    sha256_two(DEVICE_HMAC_KEY, sizeof DEVICE_HMAC_KEY, NULL, 0, fp);
    printf("[sec] HMAC 自我測試: %s；裝置金鑰指紋 %02x%02x%02x%02x\n",
           hmac_selftest() ? "PASS" : "FAIL", fp[0], fp[1], fp[2], fp[3]);

    tz_init();
    printf("[tz] NSC %08lx-%08lx  NS text %08lx-%08lx  NS ram %08lx-%08lx\n",
           (unsigned long)(uintptr_t)__tz_nsc_start, (unsigned long)(uintptr_t)__tz_nsc_end,
           (unsigned long)(uintptr_t)__tz_ns_text_start, (unsigned long)(uintptr_t)__tz_ns_text_end,
           (unsigned long)(uintptr_t)__tz_ns_ram_start, (unsigned long)(uintptr_t)__tz_ns_ram_end);

    if (cyw43_arch_init()) { printf("[wifi] cyw43 初始化失敗\n"); return 1; }
    cyw43_arch_enable_sta_mode();
    led_set(false);

    printf("[wifi] 連線到 SSID=%s ...\n", g_wifi_ssid);
    while (cyw43_arch_wifi_connect_timeout_ms(g_wifi_ssid, g_wifi_pass, CYW43_AUTH_WPA2_AES_PSK, 30000)) {
        printf("[wifi] 連線失敗，5 秒後重試\n");
        sleep_ms(5000);
    }
    printf("[wifi] 已連線，IP=%s\n", ip4addr_ntoa(netif_ip4_addr(netif_default)));

    s_tls = altcp_tls_create_config_client_2wayauth(
        (const u8_t *)CA_CERT_PEM, sizeof CA_CERT_PEM,
        (const u8_t *)DEVICE_KEY_PEM, strlen(DEVICE_KEY_PEM) + 1, NULL, 0,  /* 解密後的 RAM 私鑰 */
        (const u8_t *)DEVICE_CERT_PEM, sizeof DEVICE_CERT_PEM);
    if (!s_tls) { printf("[tls] 建立 TLS 設定失敗（憑證或私鑰解析錯誤）\n"); return 1; }
    printf("[tls] mTLS 設定就緒（CA + door-01 憑證）\n");

    ota_init(OTA_VERSION, OTA_PUBKEY_PEM, sizeof OTA_PUBKEY_PEM, ota_report);
    printf("[ota] 驗簽 OTA 就緒（目前版本 %lu）\n", (unsigned long)ota_current_version());

    resolve_broker();
    mqtt_connect_now();

    absolute_time_t next_telemetry = make_timeout_time_ms(TELEMETRY_PERIOD_MS);
    absolute_time_t next_reconnect = make_timeout_time_ms(RECONNECT_PERIOD_MS * 3);  /* 首次握手較久 */
    bool was_down = false;
    uint32_t seq = 0;
    char buf[200];
    absolute_time_t next_boot_ev = get_absolute_time();
#ifdef TZ_FAULT_TEST
    bool tz_addr_pending = true;
#else
    const bool tz_addr_pending = false;
#endif

    for (;;) {
        cyw43_arch_poll();

        if (s_just_connected) {
            s_just_connected = false;
            publish_state();
            snprintf(buf, sizeof buf, "device online (TLS %lu ms)", (unsigned long)s_handshake_ms);
            publish_event(buf, 0);
            next_boot_ev = make_timeout_time_ms(BOOT_EV_RETRY_MS);   /* 待發事件稍後送，避開輸出緩衝 */
            struct mallinfo mi = mallinfo();   /* arena 只增不減 = heap 峰值（含 TLS 握手）*/
            printf("[mem] heap 峰值 %u bytes，目前使用 %u bytes\n", (unsigned)mi.arena, (unsigned)mi.uordblks);
        }

        /* 開機時待發的事件（SecureFault 紀錄、測試建置位址）：必達，送不出就每 500 ms 重試 */
        if ((fault_ev[0] || tz_addr_pending) && mqtt_up() &&
            absolute_time_diff_us(get_absolute_time(), next_boot_ev) <= 0) {
            next_boot_ev = make_timeout_time_ms(BOOT_EV_RETRY_MS);
            if (fault_ev[0]) {
                if (publish_event(fault_ev, 0)) fault_ev[0] = '\0';
            }
#ifdef TZ_FAULT_TEST
            else {
                /* 測試建置：公布測試目標位址（攻擊者可由逆向韌體得知，非機密）*/
                snprintf(buf, sizeof buf, "tz-test build: key@%08lx ns@%08lx",
                         (unsigned long)(uintptr_t)DEVICE_HMAC_KEY, (unsigned long)(uintptr_t)&ns_shared.n_ok);
                if (publish_event(buf, 0)) tz_addr_pending = false;
            }
#endif
        }

        if (!mqtt_up()) {
            if (!was_down) { printf("[mqtt] 未連線，將自動重連\n"); was_down = true; }
            if (absolute_time_diff_us(get_absolute_time(), next_reconnect) <= 0) {
                next_reconnect = make_timeout_time_ms(RECONNECT_PERIOD_MS * 3);
                mqtt_connect_now();
            }
        } else {
            if (was_down) printf("[mqtt] 已恢復連線\n");
            was_down = false;
        }

        if (s_in_ready) process_inbox();

        if (ota_pending()) ota_process();        /* 在主迴圈驗證 OTA（SHA-256 + 版本 + ECDSA）*/
        if (s_ota_result_ready) {
            s_ota_result_ready = false;
            printf("[ota] %s（version=%lu，目前 %lu）\n", s_ota_result,
                   (unsigned long)s_ota_result_ver, (unsigned long)ota_current_version());
            snprintf(buf, sizeof buf,
                     "{\"device\":\"%s\",\"ver\":\"%s\",\"ota\":\"%s\",\"version\":%lu,\"current\":%lu}",
                     DEVICE_ID, FW_VERSION, s_ota_result, (unsigned long)s_ota_result_ver,
                     (unsigned long)ota_current_version());
            publish(TOPIC_OTA_RESULT, buf, 0);
        }

        if (absolute_time_diff_us(get_absolute_time(), next_telemetry) <= 0) {
            next_telemetry = make_timeout_time_ms(TELEMETRY_PERIOD_MS);
            snprintf(buf, sizeof buf,
                     "{\"device\":\"%s\",\"ver\":\"%s\",\"seq\":%lu,\"temp\":25.0,\"lock\":\"%s\","
                     "\"ok\":%lu,\"bad_format\":%lu,\"bad_mac\":%lu,\"replay\":%lu,\"locked_out\":%lu,"
                     "\"anomaly\":%lu}",
                     DEVICE_ID, FW_VERSION, (unsigned long)seq++,
                     s_door_unlocked ? "unlocked" : "locked",
                     (unsigned long)ns_shared.n_ok, (unsigned long)ns_shared.n_bad_format,
                     (unsigned long)ns_shared.n_bad_mac, (unsigned long)ns_shared.n_replay,
                     (unsigned long)ns_shared.n_locked_out, (unsigned long)s_anomalies);
            publish(TOPIC_TELEMETRY, buf, 0);
        }
        sleep_ms(10);
    }
}
