/*
 * ns_app_test.c — v1 Non-secure 業務邏輯的主機端單元測試（x86 / Linux）
 *
 * 與韌體使用同一份 ns_app.c；Secure 閘道以替身取代：
 *   tag 全部為 0xab 視為 HMAC 正確；計數器需遞增，否則回傳 REPLAY。
 *
 * 編譯執行（在 Kali，於 firmware/v1 目錄）：
 *   gcc -std=c11 -Wall -Wextra -I. test/ns_app_test.c ns_app.c -o /tmp/ns_app_test && /tmp/ns_app_test
 */
#include <stdio.h>
#include <string.h>
#include "tz_api.h"
#include "config.h"

extern tz_shared_t ns_shared;
void ns_handle_cmd(void);

/* ── Secure 閘道替身 ── */
static uint32_t stub_last_ctr;
int tz_gw_verify_cmd(uint32_t cmd, uint32_t ctr, const uint8_t *tag) {
    if (cmd != TZ_CMD_UNLOCK && cmd != TZ_CMD_LOCK) return TZ_V_ARG;
    for (int i = 0; i < 32; i++) if (tag[i] != 0xab) return TZ_V_BADMAC;
    if (ctr <= stub_last_ctr) return TZ_V_REPLAY;
    stub_last_ctr = ctr;
    return TZ_V_OK;
}

#define GOOD "abababababababababababababababababababababababababababababababab"   /* 64 字元 */
#define BAD  "cdababababababababababababababababababababababababababababababab"     /* 64 字元，格式正確但 HMAC 錯 */

static int pass_n, fail_n;

static uint32_t run(const char *in, uint32_t now) {
    ns_shared.now_ms = now;
    ns_shared.in_len = (uint32_t)strlen(in);
    memset(ns_shared.in_buf, 0, sizeof ns_shared.in_buf);
    memcpy(ns_shared.in_buf, in, ns_shared.in_len < TZ_IN_MAX ? ns_shared.in_len : TZ_IN_MAX);
    ns_handle_cmd();
    return ns_shared.result;
}

static void reset_auth(void) { ns_shared.fail_count = 0; ns_shared.lockout_until_ms = 0; }

static void expect(const char *name, uint32_t got, uint32_t want) {
    if (got == want) { pass_n++; printf("  PASS  %s\n", name); }
    else             { fail_n++; printf("  FAIL  %s（結果 %u，預期 %u）\n", name, got, want); }
}

int main(void) {
    char buf[256];
    memset(&ns_shared, 0, sizeof ns_shared);

    printf("[正常流程]\n");
    expect("unlock 計數器 1 → 開鎖", run("unlock 1 " GOOD, 1000), TZ_R_UNLOCK_OK);
    expect("  門鎖狀態 = 開", ns_shared.door_unlocked, 1);
    expect("lock 計數器 2 → 上鎖", run("lock 2 " GOOD, 1000), TZ_R_LOCK_OK);
    expect("  門鎖狀態 = 關", ns_shared.door_unlocked, 0);
    expect("計數器上限 4294967295", run("unlock 4294967295 " GOOD, 1000), TZ_R_UNLOCK_OK);
    run("lock 4294967295 " GOOD, 1000);                 /* 已用過，之後重設替身計數器 */
    stub_last_ctr = 100; ns_shared.door_unlocked = 0; reset_auth();

    printf("[重送與 HMAC 錯誤]\n");
    expect("計數器 101 正常", run("unlock 101 " GOOD, 1000), TZ_R_UNLOCK_OK);
    expect("重送同一計數器 101", run("unlock 101 " GOOD, 1000), TZ_R_REPLAY);
    expect("較舊計數器 50", run("unlock 50 " GOOD, 1000), TZ_R_REPLAY);
    expect("HMAC 錯誤", run("unlock 200 " BAD, 1000), TZ_R_BAD_MAC);
    expect("  失敗不改變門鎖狀態", ns_shared.door_unlocked, 1);
    reset_auth();

    printf("[輸入驗證：以下全部應為格式錯誤]\n");
    const char *bad_inputs[] = {
        "", "unlock", "unlock ", "unlock 1", "unlock 1 ",
        "Unlock 300 " GOOD,                  /* 大寫指令 */
        "unlock 0 " GOOD,                    /* 計數器 0 */
        "unlock 0300 " GOOD,                 /* 前導 0 */
        "unlock 4294967296 " GOOD,           /* 超過 32 位元 */
        "unlock 99999999999 " GOOD,          /* 11 位數 */
        "unlock -5 " GOOD,                   /* 負號 */
        "unlock  300 " GOOD,                 /* 兩個空白 */
        "unlock 300  " GOOD,
        "unlock 300 " "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB", /* 大寫十六進位 */
        "unlock 300 " "ababababababababababababababababababababababababababababababab",    /* 62 字元 */
        "unlock 300 " GOOD "ab",             /* 66 字元 */
        "unlock 300 " GOOD " ",              /* 結尾多空白 */
        "unlock 300 " GOOD "\n",             /* 結尾換行 */
        "open 300 " GOOD,                    /* 未知指令 */
    };
    for (size_t i = 0; i < sizeof bad_inputs / sizeof *bad_inputs; i++) {
        reset_auth();
        snprintf(buf, sizeof buf, "格式錯誤 #%zu \"%.24s…\"", i + 1, bad_inputs[i]);
        expect(buf, run(bad_inputs[i], 1000), TZ_R_BAD_FORMAT);
    }
    /* 超長輸入（長度欄位 > TZ_IN_MAX，模擬 Secure 只存前 96 字元但回報實際長度）*/
    reset_auth();
    ns_shared.now_ms = 1000; ns_shared.in_len = 500;
    memset(ns_shared.in_buf, 'A', TZ_IN_MAX); ns_shared.in_buf[TZ_IN_MAX] = 0;
    ns_handle_cmd();
    expect("超長輸入（500 bytes）", ns_shared.result, TZ_R_BAD_FORMAT);
    expect("  格式錯誤不改變門鎖狀態", ns_shared.door_unlocked, 1);

    printf("[失敗次數限制：連續 %d 次失敗後鎖定 %d ms]\n", AUTH_MAX_FAILS, AUTH_LOCKOUT_MS);
    reset_auth();
    for (int i = 0; i < AUTH_MAX_FAILS; i++) run("unlock 300 " BAD, 5000);
    expect("鎖定中：壞 HMAC 回報 locked out", run("unlock 301 " BAD, 6000), TZ_R_LOCKED_OUT);
    expect("鎖定中：格式錯誤回報 locked out", run("open 1 " GOOD, 6000), TZ_R_LOCKED_OUT);
    expect("鎖定中：重送（舊計數器）回報 locked out", run("unlock 50 " GOOD, 6000), TZ_R_LOCKED_OUT);

    printf("[第 4 點 DoS 修補：鎖定不得阻擋持有金鑰的合法指令]\n");
    expect("鎖定中：合法新指令仍成功", run("unlock 300 " GOOD, 6000), TZ_R_UNLOCK_OK);
    expect("  合法操作已解除鎖定", ns_shared.lockout_until_ms, 0u);
    expect("  失敗次數已歸零", ns_shared.fail_count, 0u);

    reset_auth();
    for (int i = 0; i < AUTH_MAX_FAILS - 1; i++) run("unlock 400 " BAD, 9000);
    expect("未達上限時成功一次會重置失敗次數", run("unlock 400 " GOOD, 9000), TZ_R_UNLOCK_OK);
    expect("  失敗次數已歸零", ns_shared.fail_count, 0);

    printf("\n結果：%d 通過，%d 失敗\n", pass_n, fail_n);
    return fail_n ? 1 : 0;
}
