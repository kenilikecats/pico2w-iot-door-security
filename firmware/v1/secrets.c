/*
 * secrets.c — at-rest 金鑰解密（見 secrets.h）
 */
#include <string.h>
#include <stdio.h>
#include "pico/unique_id.h"
#include "mbedtls/aes.h"
#include "mbedtls/sha256.h"
#include "secrets.h"
#include "secrets_enc.h"      /* 由 tools/encrypt-secrets.sh 產生；不進版控 */

char    g_wifi_ssid[48];
char    g_wifi_pass[64];
char    DEVICE_KEY_PEM[800];
uint8_t DEVICE_HMAC_KEY[32];

static void wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }

static void uid_to_hex(const uint8_t *id, int n, char *out, int cap) {
    static const char *h = "0123456789abcdef";
    int o = 0;
    for (int i = 0; i < n && o + 2 < cap; i++) { out[o++] = h[id[i] >> 4]; out[o++] = h[id[i] & 15]; }
    out[o] = '\0';
}

bool secrets_unlock(char *uid_hex_out, int uid_hex_cap) {
    pico_unique_board_id_t bid;
    pico_get_unique_board_id(&bid);                      /* 8 bytes，每板不同 */
    if (uid_hex_out) uid_to_hex(bid.id, PICO_UNIQUE_BOARD_ID_SIZE_BYTES, uid_hex_out, uid_hex_cap);

#if !SECRETS_PROVISIONED
    return false;                                        /* 尚未佈建：回報唯一碼供加密 */
#else
    /* 派生金鑰：AES key = SHA-256(SALT || 晶片唯一碼) */
    uint8_t kin[16 + PICO_UNIQUE_BOARD_ID_SIZE_BYTES];
    memcpy(kin, SECRETS_SALT, 16);
    memcpy(kin + 16, bid.id, PICO_UNIQUE_BOARD_ID_SIZE_BYTES);
    uint8_t aeskey[32];
    mbedtls_sha256(kin, sizeof kin, aeskey, 0);

    /* AES-256-CTR 解密到 RAM */
    static uint8_t pt[SECRETS_CT_LEN];
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, aeskey, 256);           /* CTR 解密也用 enc key */
    uint8_t nonce[16], sblk[16];
    size_t nc_off = 0;
    memcpy(nonce, SECRETS_IV, 16);
    mbedtls_aes_crypt_ctr(&aes, SECRETS_CT_LEN, &nc_off, nonce, sblk, SECRETS_CT, pt);
    mbedtls_aes_free(&aes);
    wipe(aeskey, sizeof aeskey); wipe(kin, sizeof kin); wipe(sblk, sizeof sblk);

    /* 驗證：明文雜湊需相符（確認金鑰正確、此板、未遭竄改）*/
    uint8_t h[32];
    mbedtls_sha256(pt, SECRETS_CT_LEN, h, 0);
    if (memcmp(h, SECRETS_PTHASH, 32) != 0) { wipe(pt, sizeof pt); return false; }

    /* 解析：ssid '\0' pass '\0' tlskey '\0' + 32 bytes HMAC */
    const char *p = (const char *)pt;
    size_t cap = SECRETS_CT_LEN;
    size_t n;

    n = strnlen(p, cap); if (n + 1 >= cap || n >= sizeof g_wifi_ssid) { wipe(pt, sizeof pt); return false; }
    memcpy(g_wifi_ssid, p, n); g_wifi_ssid[n] = 0; p += n + 1; cap -= n + 1;

    n = strnlen(p, cap); if (n + 1 >= cap || n >= sizeof g_wifi_pass) { wipe(pt, sizeof pt); return false; }
    memcpy(g_wifi_pass, p, n); g_wifi_pass[n] = 0; p += n + 1; cap -= n + 1;

    n = strnlen(p, cap); if (n + 1 > cap || n >= sizeof DEVICE_KEY_PEM) { wipe(pt, sizeof pt); return false; }
    memcpy(DEVICE_KEY_PEM, p, n); DEVICE_KEY_PEM[n] = 0;

    memcpy(DEVICE_HMAC_KEY, pt + SECRETS_CT_LEN - 32, 32);   /* 末 32 bytes */
    wipe(pt, sizeof pt);
    return true;
#endif
}
