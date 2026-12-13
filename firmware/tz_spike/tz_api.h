/*
 * tz_api.h — Secure / Non-secure 兩個世界之間的介面（TrustZone 試做）
 *
 * Secure 世界：持有裝置金鑰，提供 HMAC 簽章服務（經 NSC 閘道呼叫）
 * Non-secure 世界：一般應用程式（之後的 MQTT / 業務邏輯），拿不到金鑰
 */
#ifndef TZ_API_H
#define TZ_API_H

#include <stdint.h>

/* tz_hmac_sign 回傳值 */
#define TZ_OK        0
#define TZ_ERR_ARG  -1   /* 長度不合法 */
#define TZ_ERR_PTR  -2   /* 指標不在 Non-secure 記憶體（拒絕代為讀寫 Secure 記憶體）*/

/* Non-secure 程式的執行模式 */
#define TZ_MODE_LEGIT     1   /* 只做合法呼叫 + 指標檢查測試 */
#define TZ_MODE_READ_KEY  2   /* 額外直接讀取金鑰位址（預期觸發 SecureFault）*/

#define TZ_MSG_MAX 64

/* 放在 Non-secure RAM，兩個世界都可存取 */
typedef struct {
    uint32_t mode;                 /* Secure 設定：TZ_MODE_* */
    uint32_t key_addr;             /* Secure 告知金鑰位址（模擬攻擊者已逆向得知）*/
    uint32_t msg_len;
    uint8_t  msg[TZ_MSG_MAX];      /* 要簽章的訊息（Secure 預先放好）*/

    uint32_t step;                 /* Non-secure 執行到第幾步 */
    int32_t  status_legit;         /* 合法呼叫的回傳值 */
    int32_t  status_badptr;        /* 傳入 Secure 指標的回傳值 */
    uint8_t  tag[32];              /* 合法呼叫取得的 HMAC */
    uint8_t  tag_bad[32];          /* 指標檢查測試的輸出（應保持全 0）*/
    uint32_t leaked;               /* 若直接讀金鑰成功，讀到的值會在這裡 */
} tz_shared_t;

/*
 * Secure 服務：以裝置金鑰計算 HMAC-SHA256(msg)，結果寫入 tag_out。
 * msg 與 tag_out 都必須完全位於 Non-secure 記憶體，否則回傳 TZ_ERR_PTR。
 *
 * Non-secure 一律呼叫 NSC 閘道 tz_gw_hmac_sign（tz_gateway.S），
 * 閘道再轉呼叫 Secure 端實作 tz_hmac_sign_impl（secure.c）。
 */
int tz_gw_hmac_sign(const uint8_t *msg, uint32_t len, uint8_t *tag_out);

#endif /* TZ_API_H */
