/*
 * ns_app.c — v1 Non-secure 世界：門鎖業務邏輯
 *
 * 負責處理「不可信輸入」：解析 door/cmd、輸入驗證、失敗次數限制、開鎖決策。
 * 即使這裡的解析有漏洞，也讀不到 Secure 世界的 HMAC 金鑰與 TLS 私鑰（TrustZone 隔離）；
 * 也無法直接開門：門鎖只依 Secure 親自驗證通過的指令動作，這裡寫的 door_unlocked / result 僅為回報。
 *
 * 執行限制（同 tz_spike）：
 *   · 不能呼叫任何函式庫；不能使用字串常數 / const 表格（都在 Secure flash）
 *   · 唯一能進入 Secure 的方式：NSC 閘道 tz_gw_verify_cmd()
 *   · 所有函式都要標 NS_TEXT，否則會被放進 Secure 的 .text
 */
#include <stdint.h>
#include "tz_api.h"
#include "config.h"

#define NS_TEXT __attribute__((section(".ns_text"), noinline))
#define NS_BSS  __attribute__((section(".ns_bss")))

NS_BSS tz_shared_t ns_shared;

NS_TEXT void ns_fault_loop(void) {
    for (;;) { __asm volatile ("nop"); }
}

__attribute__((section(".ns_vectors"), used, aligned(128)))
void (* const ns_vector_table[16])(void) = {
    0,             ns_fault_loop, ns_fault_loop, ns_fault_loop,
    ns_fault_loop, ns_fault_loop, ns_fault_loop, ns_fault_loop,
    ns_fault_loop, ns_fault_loop, ns_fault_loop, ns_fault_loop,
    ns_fault_loop, ns_fault_loop, ns_fault_loop, ns_fault_loop,
};

/* 小寫十六進位字元 → 數值；其他字元回傳 -1（大寫也拒絕，格式唯一）*/
NS_TEXT static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/*
 * 嚴格解析 "<unlock|lock> <計數器> <64 位小寫十六進位>"（CWE-20 修補）
 *   · 總長 ≤ TZ_IN_MAX；欄位間恰好一個空白；結尾不可有多餘字元
 *   · 計數器：1–10 位十進位、不可前導 0、範圍 1..4294967295（防溢位）
 *   · HMAC：恰好 64 個小寫十六進位字元
 * 成功回傳 1，任何不符回傳 0。
 */
NS_TEXT static int parse_cmd(const volatile tz_shared_t *s, uint32_t *cmd, uint32_t *ctr, uint8_t tag[32]) {
    uint32_t n = s->in_len, i;
    const volatile char *p = s->in_buf;

    if (n == 0 || n > TZ_IN_MAX) return 0;

    if (n >= 7 && p[0] == 'u' && p[1] == 'n' && p[2] == 'l' && p[3] == 'o' &&
                  p[4] == 'c' && p[5] == 'k' && p[6] == ' ') {
        *cmd = TZ_CMD_UNLOCK; i = 7;
    } else if (n >= 5 && p[0] == 'l' && p[1] == 'o' && p[2] == 'c' && p[3] == 'k' && p[4] == ' ') {
        *cmd = TZ_CMD_LOCK; i = 5;
    } else {
        return 0;
    }

    uint32_t v = 0, digits = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
        uint32_t d = (uint32_t)(p[i] - '0');
        if (digits == 0 && d == 0) return 0;                       /* 前導 0 */
        if (v > 429496729u || (v == 429496729u && d > 5)) return 0; /* 超過 32 位元 */
        v = v * 10u + d;
        digits++; i++;
    }
    if (digits == 0 || i >= n || p[i] != ' ') return 0;
    i++;

    if (n - i != 64) return 0;
    for (uint32_t k = 0; k < 32; k++) {
        int hi = hexval(p[i + 2 * k]), lo = hexval(p[i + 2 * k + 1]);
        if (hi < 0 || lo < 0) return 0;
        tag[k] = (uint8_t)((hi << 4) | lo);
    }
    *ctr = v;
    return 1;
}

/* 失敗一次：累計，達上限即鎖定（CWE-307 修補）*/
NS_TEXT static void auth_fail(volatile tz_shared_t *s) {
    s->fail_count++;
    if (s->fail_count >= AUTH_MAX_FAILS) {
        s->fail_count = 0;
        uint32_t until = s->now_ms + AUTH_LOCKOUT_MS;
        s->lockout_until_ms = until ? until : 1u;   /* 0 代表未鎖定，避開 */
    }
}

/* Non-secure 進入點：Secure 每收到一則 door/cmd 就以 BLXNS 呼叫一次 */
NS_TEXT void ns_handle_cmd(void) {
    volatile tz_shared_t *s = &ns_shared;
    uint8_t tag[32];
    uint32_t cmd = 0, ctr = 0;

    s->result = TZ_R_NONE;
    s->ctr = 0;

#ifdef TZ_FAULT_TEST
    /*
     * 故障情境測試（只在 -DTZ_FAULT_TEST 的測試建置存在，正式建置無此程式碼）：
     * 模擬「Non-secure 解析器有漏洞，攻擊者取得任意讀取」——"tzprobe <8 位小寫十六進位位址>"。
     * 目標在 Secure 世界 → 硬體觸發 SecureFault，讀不到值；目標在 Non-secure → 正常讀出（對照組）。
     */
    if (s->in_len == 16 && s->in_buf[0] == 't' && s->in_buf[1] == 'z' && s->in_buf[2] == 'p' &&
        s->in_buf[3] == 'r' && s->in_buf[4] == 'o' && s->in_buf[5] == 'b' && s->in_buf[6] == 'e' &&
        s->in_buf[7] == ' ') {
        uint32_t a = 0;
        for (uint32_t k = 8; k < 16; k++) {
            int v = hexval(s->in_buf[k]);
            if (v < 0) { s->result = TZ_R_BAD_FORMAT; return; }
            a = (a << 4) | (uint32_t)v;
        }
        s->probe_addr = a;
        s->probe_val  = *(volatile uint32_t *)(uintptr_t)a;    /* Secure 位址 → SecureFault（AUVIOL）*/
        s->result = TZ_R_PROBE_OK;
        return;
    }
    /*
     * 模擬「Non-secure 被攻破，直接竄改開鎖決策」——"tzforge"：
     * 不經 HMAC 驗證就把 door_unlocked 設 1、回報 unlock OK。
     * Secure 只依自己驗證過的指令驅動門鎖 → 門不開，並發佈 anomaly 事件。
     */
    if (s->in_len == 7 && s->in_buf[0] == 't' && s->in_buf[1] == 'z' && s->in_buf[2] == 'f' &&
        s->in_buf[3] == 'o' && s->in_buf[4] == 'r' && s->in_buf[5] == 'g' && s->in_buf[6] == 'e') {
        s->door_unlocked = 1u;
        s->result = TZ_R_UNLOCK_OK;
        return;
    }
#endif

    /*
     * 是否處於鎖定期間——僅決定「失敗的嘗試」如何回報，不阻擋合法指令（CWE-307 修補 + 第 4 點 DoS 修補）。
     * 原設計鎖定期間一律拒絕（連合法指令也擋），導致無金鑰的攻擊者送壞指令即可把持有金鑰者鎖在門外。
     */
    uint32_t locked = 0;
    if (s->lockout_until_ms != 0) {
        if ((int32_t)(s->now_ms - s->lockout_until_ms) < 0) locked = 1;
        else s->lockout_until_ms = 0;                 /* 已到期 */
    }

    if (!parse_cmd(s, &cmd, &ctr, tag)) {
        /* 鎖定中回報 locked out（餵 IDS）；否則格式錯誤並累計失敗 */
        if (locked) { s->result = TZ_R_LOCKED_OUT; s->n_locked_out++; }
        else        { s->result = TZ_R_BAD_FORMAT;  s->n_bad_format++; auth_fail(s); }
        return;
    }
    s->ctr = ctr;

    /* 金鑰在 Secure：只能請 Secure 判斷 HMAC 與計數器 */
    int v = tz_gw_verify_cmd(cmd, ctr, tag);

    if (v == TZ_V_OK) {
        /*
         * 合法 HMAC + 新計數器 = 金鑰持有證明：即使鎖定期間也放行，並解除鎖定。
         * 攻擊者無金鑰永遠走不到這裡 → 無法對持有金鑰的合法使用者造成阻斷服務。
         * 鎖定對 256-bit HMAC 的暴力破解本就無實質意義，改作為入侵指標（locked out 事件）餵給 IDS。
         */
        s->door_unlocked = (cmd == TZ_CMD_UNLOCK) ? 1u : 0u;
        s->result = (cmd == TZ_CMD_UNLOCK) ? TZ_R_UNLOCK_OK : TZ_R_LOCK_OK;
        s->n_ok++;
        s->fail_count = 0;
        s->lockout_until_ms = 0;
    } else if (locked) {
        /* 驗證失敗且鎖定中：維持鎖定、回報 locked out */
        s->result = TZ_R_LOCKED_OUT;
        s->n_locked_out++;
    } else if (v == TZ_V_REPLAY) {
        s->result = TZ_R_REPLAY;
        s->n_replay++;
        auth_fail(s);
    } else {
        s->result = TZ_R_BAD_MAC;
        s->n_bad_mac++;
        auth_fail(s);
    }

    for (uint32_t k = 0; k < 32; k++) ((volatile uint8_t *)tag)[k] = 0;
}
