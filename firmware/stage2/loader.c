/*
 * stage-2 loader — 等效 Secure Boot（CWE-1326）
 *
 * 開機時先驗證主韌體，通過才交棒；任何一步失敗即安全停機（不執行主韌體），並經 USB 序列埠回報原因。
 *   1. 標頭存在且格式正確
 *   2. SHA-256(主韌體) 與標頭一致        → 偵測竄改
 *   3. ECDSA-P256 簽章有效（公鑰內嵌於 loader）→ 偵測「重算雜湊但沒有私鑰」的攻擊者
 *
 * 交棒：rom_chain_image() 以 QMI 位址轉換把 flash 0x20000 映射到 0x10000000，主韌體免重新連結。
 * 成功時不初始化 USB（避免主韌體重新初始化 USB 時衝突），改以 watchdog scratch 交接驗簽結果與耗時。
 *
 * 限制（等效 vs. 真正 Secure Boot）：loader 本身也在可寫的 flash 中，
 * 攻擊者經 BOOTSEL 可直接覆寫 loader。真正的信任根需 bootrom + OTP 公鑰雜湊（本專題不燒 OTP）。
 */
#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "pico/bootrom.h"
#include "hardware/watchdog.h"
#include "hardware/regs/addressmap.h"
#include "mbedtls/sha256.h"
#include "mbedtls/pk.h"
#include "s2_layout.h"
#include "boot_pubkey.h"     /* tools/gen-s2-pubkey.sh 由 keys/pki/boot.pub 產生 */

static __attribute__((aligned(4))) uint8_t workarea[4 * 1024];

static void halt(const char *why) {
    stdio_init_all();
    for (;;) {
        printf("[s2] ✗ 拒絕啟動主韌體：%s（安全停機）\n", why);
        sleep_ms(2000);
    }
}

int main(void) {
    const s2_hdr_t *h = (const s2_hdr_t *)(XIP_BASE + S2_HDR_OFFSET);
    const uint8_t *app = (const uint8_t *)(XIP_BASE + S2_APP_OFFSET);
    uint32_t t0 = time_us_32();
    watchdog_hw->scratch[S2_SCRATCH] = 0;

    if (h->magic != S2_HDR_MAGIC || h->hdr_ver != S2_HDR_VER)
        halt("找不到簽章標頭（未簽章韌體）");
    if (h->app_size == 0 || h->app_size > S2_APP_WINDOW || h->sig_len == 0 || h->sig_len > S2_SIG_MAX)
        halt("簽章標頭欄位不合法");

    uint8_t digest[32];
    if (mbedtls_sha256(app, h->app_size, digest, 0) != 0) halt("SHA-256 計算失敗");
    if (memcmp(digest, h->sha256, 32) != 0) halt("主韌體雜湊不符（遭竄改）");

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    bool ok = mbedtls_pk_parse_public_key(&pk, (const unsigned char *)BOOT_PUBKEY_PEM, sizeof BOOT_PUBKEY_PEM) == 0
           && mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, digest, 32, h->sig, h->sig_len) == 0;
    mbedtls_pk_free(&pk);
    if (!ok) halt("簽章無效（非原廠私鑰簽發）");

    watchdog_hw->scratch[S2_SCRATCH] = S2_PASS_WORD(time_us_32() - t0);

    int rc = rom_chain_image(workarea, sizeof workarea, XIP_BASE + S2_APP_OFFSET, S2_APP_WINDOW);
    watchdog_hw->scratch[S2_SCRATCH] = 0;
    char msg[64];
    snprintf(msg, sizeof msg, "驗簽通過但 rom_chain_image 失敗 rc=%d", rc);
    halt(msg);
}
