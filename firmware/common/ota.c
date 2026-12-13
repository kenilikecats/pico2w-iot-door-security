/*
 * ota.c — OTA 接收與驗證（見 ota.h）
 */
#include <string.h>
#include <stdio.h>
#include "pico/stdlib.h"
#include "pico/sha256.h"
#include "ota.h"

#ifdef OTA_VERIFY
#include "mbedtls/pk.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/error.h"
#endif

static uint32_t s_cur_version;
static const char *s_pubkey;
static uint32_t s_pubkey_len;
static ota_report_fn s_report;

/* pending offer */
static bool     s_have_offer;
static uint32_t s_off_version, s_off_size;
static uint8_t  s_off_sha[32];
static uint8_t  s_off_sig[80];
static uint32_t s_off_siglen;

/* image 累積 */
static uint8_t  s_img[OTA_MAX_IMAGE];
static uint32_t s_img_len;
static volatile bool s_complete;    /* 映像收齊、待主迴圈驗證 */

/* offer 文字累積 */
static char     s_offer_txt[512];
static uint32_t s_offer_txt_len;

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* 解析 hex 字串到 out，回傳 bytes 數；失敗回傳 -1 */
static int unhex(const char *s, uint32_t slen, uint8_t *out, uint32_t outmax) {
    if (slen % 2) return -1;
    uint32_t n = slen / 2;
    if (n > outmax) return -1;
    for (uint32_t i = 0; i < n; i++) {
        int hi = hexval(s[2*i]), lo = hexval(s[2*i+1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)n;
}

static void sha256(const uint8_t *data, uint32_t len, uint8_t out[32]) {
    pico_sha256_state_t st;
    sha256_result_t r;
    pico_sha256_start_blocking(&st, SHA256_BIG_ENDIAN, false);
    pico_sha256_update_blocking(&st, data, len);
    pico_sha256_finish(&st, &r);
    memcpy(out, r.bytes, 32);
}

static void to_hex(const uint8_t *in, uint32_t n, char *out) {
    static const char *h = "0123456789abcdef";
    for (uint32_t i = 0; i < n; i++) { out[2*i] = h[in[i] >> 4]; out[2*i+1] = h[in[i] & 15]; }
    out[2*n] = 0;
}

void ota_init(uint32_t current_version, const char *pubkey_pem, uint32_t pubkey_len, ota_report_fn report) {
    s_cur_version = current_version;
    s_pubkey = pubkey_pem;
    s_pubkey_len = pubkey_len;
    s_report = report;
}

uint32_t ota_current_version(void) { return s_cur_version; }

static void reset_transfer(void) {
    s_have_offer = false; s_img_len = 0; s_offer_txt_len = 0; s_complete = false;
}

void ota_on_offer(const uint8_t *data, uint16_t len, bool last) {
    if (s_offer_txt_len + len < sizeof(s_offer_txt)) {
        memcpy(s_offer_txt + s_offer_txt_len, data, len);
        s_offer_txt_len += len;
    }
    if (!last) return;
    s_offer_txt[s_offer_txt_len < sizeof(s_offer_txt) ? s_offer_txt_len : sizeof(s_offer_txt)-1] = 0;

    char shahex[80] = {0}, sighex[200] = {0};
    unsigned long ver = 0, size = 0;
    s_have_offer = false; s_img_len = 0;
    if (sscanf(s_offer_txt, "version=%lu size=%lu sha256=%79s sig=%199s", &ver, &size, shahex, sighex) < 3) {
        if (s_report) s_report("rejected: bad offer", 0);
        s_offer_txt_len = 0;
        return;
    }
    s_offer_txt_len = 0;
    if (size == 0 || size > OTA_MAX_IMAGE) { if (s_report) s_report("rejected: size", (uint32_t)ver); return; }
    if (unhex(shahex, strlen(shahex), s_off_sha, sizeof s_off_sha) != 32) {
        if (s_report) s_report("rejected: sha format", (uint32_t)ver); return;
    }
    int sl = sighex[0] ? unhex(sighex, strlen(sighex), s_off_sig, sizeof s_off_sig) : 0;
    if (sl < 0) { if (s_report) s_report("rejected: sig format", (uint32_t)ver); return; }
    s_off_siglen = (uint32_t)sl;
    s_off_version = (uint32_t)ver;
    s_off_size = (uint32_t)size;
    s_have_offer = true;
}

#ifdef OTA_VERIFY
/* 以 OTA 公鑰驗證 ECDSA 簽章，簽章內容為 sha256("ota|<version>|<sha256hex>") */
static bool verify_sig(uint32_t version, const char *img_sha_hex) {
    char msg[96];
    int n = snprintf(msg, sizeof msg, "ota|%lu|%s", (unsigned long)version, img_sha_hex);
    uint8_t h[32];
    sha256((const uint8_t *)msg, (uint32_t)n, h);

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    bool ok = false;
    if (mbedtls_pk_parse_public_key(&pk, (const unsigned char *)s_pubkey, s_pubkey_len) == 0) {
        ok = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, h, 32, s_off_sig, s_off_siglen) == 0;
    }
    mbedtls_pk_free(&pk);
    return ok;
}
#endif

static void finalize(void) {
    uint8_t img_sha[32];
    char img_sha_hex[65];
    sha256(s_img, s_img_len, img_sha);
    to_hex(img_sha, 32, img_sha_hex);

    /* 1. 完整性：映像雜湊需與 offer 相符 */
    if (memcmp(img_sha, s_off_sha, 32) != 0) {
        if (s_report) s_report("rejected: hash mismatch", s_off_version);
        reset_transfer(); return;
    }

#ifdef OTA_VERIFY
    /* 2. 防降級：版本需大於目前 */
    if (s_off_version <= s_cur_version) {
        if (s_report) s_report("rejected: downgrade", s_off_version);
        reset_transfer(); return;
    }
    /* 3. 驗簽：ECDSA 簽章需由 OTA 私鑰簽發 */
    if (!verify_sig(s_off_version, img_sha_hex)) {
        if (s_report) s_report("rejected: bad signature", s_off_version);
        reset_transfer(); return;
    }
    s_cur_version = s_off_version;              /* 通過，更新版本基準 */
    if (s_report) s_report("applied (verified)", s_off_version);
#else
    /* v0：不驗簽、不防降級，直接接受（CWE-494） */
    s_cur_version = s_off_version;
    if (s_report) s_report("applied (UNVERIFIED)", s_off_version);
#endif
    reset_transfer();
}

void ota_on_data(const uint8_t *data, uint16_t len, bool last) {
    if (!s_have_offer || s_complete) return;    /* 未先收到 offer，或已收齊：忽略 */
    for (uint16_t i = 0; i < len; i++) {
        if (s_img_len < OTA_MAX_IMAGE) s_img[s_img_len] = data[i];
        s_img_len++;
    }
    if (s_img_len > s_off_size || (last && s_img_len != s_off_size)) {
        if (s_report) s_report("rejected: size mismatch", s_off_version);
        reset_transfer(); return;
    }
    if (s_img_len == s_off_size) s_complete = true;   /* 交給主迴圈 ota_process 驗證 */
}

bool ota_pending(void) { return s_complete; }

void ota_process(void) {
    if (!s_complete) return;
    finalize();                                  /* finalize 內會 reset_transfer */
}
