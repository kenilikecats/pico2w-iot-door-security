/*
 * tz_api.h — v1 的 Secure / Non-secure 介面
 *
 * Secure 世界：WiFi / lwIP / MQTT / mTLS、HMAC 金鑰、防重送計數器
 * Non-secure 世界：指令解析（不可信輸入）、輸入驗證、失敗次數限制、開鎖決策
 *
 * 指令格式（door/cmd）："<unlock|lock> <計數器> <HMAC 64 位小寫十六進位>"
 * HMAC 內容：HMAC-SHA256(裝置金鑰, "door-01|<unlock|lock>|<計數器>")
 */
#ifndef TZ_API_H
#define TZ_API_H

#include <stdint.h>

#define TZ_IN_MAX 96                 /* 指令最大長度（超過即格式錯誤）*/

/* 指令種類 */
#define TZ_CMD_UNLOCK 1
#define TZ_CMD_LOCK   2

/* tz_gw_verify_cmd 回傳值（Secure 判定）*/
#define TZ_V_OK       0
#define TZ_V_BADMAC  -1              /* HMAC 不符：未授權（CWE-798/521 修補後的結果）*/
#define TZ_V_REPLAY  -2              /* 計數器未遞增：重送（CWE-294）*/
#define TZ_V_ARG     -3              /* 指令種類不合法 */
#define TZ_V_PTR     -4              /* 指標不在 Non-secure 記憶體 */

/* Non-secure 處理結果（寫入 result，Secure 據此更新門鎖與發佈事件）*/
#define TZ_R_NONE       0
#define TZ_R_UNLOCK_OK  1
#define TZ_R_LOCK_OK    2
#define TZ_R_BAD_FORMAT 3            /* 輸入驗證失敗（CWE-20）*/
#define TZ_R_BAD_MAC    4
#define TZ_R_REPLAY     5
#define TZ_R_LOCKED_OUT 6            /* 失敗次數過多，鎖定中（CWE-307）*/
#define TZ_R_PROBE_OK   7            /* 僅 TZ_FAULT_TEST 建置：tzprobe 讀取成功（目標為 Non-secure 位址）*/

/* 放在 Non-secure RAM，兩個世界都可存取 */
typedef struct {
    /* Secure → Non-secure：每次指令前填入 */
    uint32_t now_ms;
    uint32_t in_len;
    char     in_buf[TZ_IN_MAX + 1];

    /* Non-secure → Secure：處理結果（僅供回報；Secure 不據此開鎖，只依自己驗證過的指令）*/
    uint32_t result;                 /* TZ_R_* */
    uint32_t door_unlocked;          /* 呼叫前由 Secure 填入實際狀態；NS 改寫只會被視為異常 */
    uint32_t ctr;                    /* 解析出的計數器（事件紀錄用）*/

    /* Non-secure 業務邏輯的狀態（跨指令保留）*/
    uint32_t fail_count;
    uint32_t lockout_until_ms;       /* 0 = 未鎖定 */

    /* 統計 */
    uint32_t n_ok, n_bad_format, n_bad_mac, n_replay, n_locked_out;

    /* 僅 TZ_FAULT_TEST 建置使用：tzprobe 的目標位址與讀到的值 */
    uint32_t probe_addr, probe_val;
} tz_shared_t;

/*
 * NSC 閘道（tz_gateway.S）：驗證指令的 HMAC 與計數器。
 * tag 必須位於 Non-secure 記憶體（32 bytes）。
 * 驗證通過才會更新 Secure 端記錄的最後計數器。
 */
int tz_gw_verify_cmd(uint32_t cmd, uint32_t ctr, const uint8_t *tag);

#endif /* TZ_API_H */
