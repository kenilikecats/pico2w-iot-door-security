/*
 * secure.c — Secure 世界（TrustZone 試做）
 * 平台：RP2350（Cortex-M33）。開機即在 Secure 狀態執行。
 *
 * 驗證項目（一次燒錄自動完成）：
 *   1. HMAC-SHA256 自我測試（RFC 4231 測試向量，硬體 SHA-256）
 *   2. 設定 SAU，切換到 Non-secure 世界執行
 *   3. Non-secure 經 NSC 閘道取得 HMAC，但拿不到金鑰
 *   4. Non-secure 傳入 Secure 指標 → 閘道以 cmse_check_address_range 拒絕
 *   5. Non-secure 直接讀金鑰 → SecureFault（記錄後經 watchdog 重開，下次開機印報告）
 *
 * 對應攻防矩陣：晶片層 CWE-653（金鑰與應用程式同權限）
 */
#include <stdio.h>
#include <string.h>
#include <arm_cmse.h>
#include "pico/stdlib.h"
#include "pico/sha256.h"
#include "hardware/structs/sau.h"
#include "hardware/structs/watchdog.h"
#include "hardware/watchdog.h"
#include "hardware/exception.h"
#include "hardware/sync.h"
#include "tz_api.h"

/* ── linker 符號（見 ld 目錄）與 Non-secure 物件 ── */
extern char __tz_nsc_start[], __tz_nsc_end[];
extern char __tz_ns_text_start[], __tz_ns_text_end[];
extern char __tz_ns_ram_start[], __tz_ns_ram_end[];
extern char __tz_ns_stack_limit[], __tz_ns_stack_top[];
extern void ns_main(void);
extern void (* const ns_vector_table[16])(void);
extern tz_shared_t ns_shared;

/* ── 系統暫存器（SAU 結構未含 SFSR/SFAR，直接用位址）── */
#define REG(a)                (*(volatile uint32_t *)(uintptr_t)(a))
#define SCB_SHCSR             0xE000ED24u
#define SHCSR_SECUREFAULTENA  (1u << 19)
#define SAU_SFSR              0xE000EDE4u
#define SAU_SFAR              0xE000EDE8u
#define SCB_NS_VTOR           0xE002ED08u   /* Non-secure 別名的 VTOR */

/* watchdog scratch[0..3] 跨重開保存故障資訊（SDK 使用 [4..7]）*/
#define FAULT_MAGIC 0x7A5EC0DEu

/* ── 裝置金鑰：只存在 Secure RAM ──
 * 試做用固定值；v1 會改由 OTP / 佈建流程寫入，不寫在原始碼。 */
static uint8_t s_device_key[32] = {
    0x3c, 0x91, 0x5e, 0x0a, 0xd2, 0x77, 0x18, 0xb4, 0x6f, 0xe3, 0x29, 0x8d, 0x41, 0xc6, 0x0b, 0x95,
    0xa8, 0x13, 0x7e, 0xf0, 0x56, 0x2d, 0xbb, 0x04, 0x9a, 0x6c, 0xe1, 0x38, 0xd5, 0x42, 0x87, 0x1f,
};

static struct { uint32_t calls, from_ns, rejected; } s_stats;

/* ───────────────────────── HMAC-SHA256（硬體 SHA-256）───────────────────────── */
static void sha256_two(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]) {
    pico_sha256_state_t st;
    sha256_result_t r;
    pico_sha256_start_blocking(&st, SHA256_BIG_ENDIAN, false);
    pico_sha256_update_blocking(&st, a, alen);
    pico_sha256_update_blocking(&st, b, blen);
    pico_sha256_finish(&st, &r);
    memcpy(out, r.bytes, 32);
}

static void wipe(void *p, size_t n) {           /* 不會被最佳化掉的清除 */
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k0[64] = {0}, pad[64], inner[32];
    memcpy(k0, key, klen);                       /* 本試做 klen ≤ 64 */
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36;
    sha256_two(pad, 64, msg, mlen, inner);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5c;
    sha256_two(pad, 64, inner, 32, out);
    wipe(k0, sizeof k0); wipe(pad, sizeof pad); wipe(inner, sizeof inner);
}

/* ───────────────────────── Secure 服務（只能經 tz_gateway.S 的閘道進入）───────────────────────── */
int tz_hmac_sign_impl(const uint8_t *msg, uint32_t len, uint8_t *tag_out, uint32_t from_ns);
int tz_hmac_sign_impl(const uint8_t *msg, uint32_t len, uint8_t *tag_out, uint32_t from_ns) {
    s_stats.calls++;
    s_stats.from_ns += from_ns ? 1u : 0u;

    if (len == 0 || len > TZ_MSG_MAX) return TZ_ERR_ARG;
    /* 呼叫端給的指標必須完全落在 Non-secure 記憶體，
     * 否則 Secure 等於替攻擊者讀寫自己的記憶體（confused deputy）。 */
    if (!cmse_check_address_range((void *)msg, len, CMSE_NONSECURE) ||
        !cmse_check_address_range(tag_out, 32, CMSE_NONSECURE)) {
        s_stats.rejected++;
        return TZ_ERR_PTR;
    }
    uint8_t mac[32];
    hmac_sha256(s_device_key, sizeof s_device_key, msg, len, mac);
    memcpy(tag_out, mac, 32);
    wipe(mac, sizeof mac);
    return TZ_OK;
}

/* ───────────────────────── SecureFault 處理 ───────────────────────── */
static void securefault_isr(void) {
    uint32_t sfsr = REG(SAU_SFSR), sfar = REG(SAU_SFAR), msp_ns;
    __asm volatile ("mrs %0, msp_ns" : "=r"(msp_ns));
    uint32_t ns_pc = ((volatile uint32_t *)msp_ns)[6];   /* 例外堆疊框的 PC */

    /* 例外中無法經 USB 印出（USB 中斷優先權較低），改存 scratch 後重開 */
    watchdog_hw->scratch[0] = FAULT_MAGIC;
    watchdog_hw->scratch[1] = sfsr;
    watchdog_hw->scratch[2] = sfar;
    watchdog_hw->scratch[3] = ns_pc;
    REG(SAU_SFSR) = sfsr;                                 /* 寫 1 清除 */
    watchdog_reboot(0, 0, 10);
    for (;;) tight_loop_contents();
}

/* ───────────────────────── TrustZone 設定 ───────────────────────── */
static void sau_region(uint32_t n, const void *start, const void *end, bool nsc) {
    sau_hw->rnr  = n;
    sau_hw->rbar = (uint32_t)(uintptr_t)start & ~0x1fu;
    sau_hw->rlar = (((uint32_t)(uintptr_t)end - 1u) & ~0x1fu) | (nsc ? 0x2u : 0u) | 0x1u;
}

static void tz_init(void) {
    memset(__tz_ns_ram_start, 0, (size_t)(__tz_ns_ram_end - __tz_ns_ram_start));

    /* 只開放三塊給 Non-secure，其餘（含金鑰所在的 Secure RAM）一律 Secure */
    sau_region(0, __tz_nsc_start,     __tz_nsc_end,     true);   /* NSC：閘道 */
    sau_region(1, __tz_ns_text_start, __tz_ns_text_end, false);  /* NS 程式碼 */
    sau_region(2, __tz_ns_ram_start,  __tz_ns_ram_end,  false);  /* NS 資料 / 堆疊 */
    sau_hw->ctrl = 0x1u;                                          /* ENABLE=1, ALLNS=0 */
    __dsb(); __isb();

    REG(SCB_NS_VTOR) = (uint32_t)(uintptr_t)ns_vector_table;
    __asm volatile ("msr msplim_ns, %0" :: "r"(__tz_ns_stack_limit));
    __asm volatile ("msr msp_ns, %0"    :: "r"(__tz_ns_stack_top));

    exception_set_exclusive_handler(SECUREFAULT_EXCEPTION, securefault_isr);
    REG(SCB_SHCSR) |= SHCSR_SECUREFAULTENA;
    __dsb(); __isb();
}

typedef void __attribute__((cmse_nonsecure_call)) ns_entry_t(void);

static void run_ns(uint32_t mode) {
    static const char msg[] = "door-01|unlock|ctr=42";
    memset(&ns_shared, 0, sizeof ns_shared);
    ns_shared.mode     = mode;
    ns_shared.key_addr = (uint32_t)(uintptr_t)s_device_key;
    ns_shared.msg_len  = sizeof msg - 1;
    memcpy(ns_shared.msg, msg, ns_shared.msg_len);

    ns_entry_t *entry = cmse_nsfptr_create((ns_entry_t *)ns_main);
    entry();                                  /* BLXNS → Non-secure，結束後返回此處 */
}

/* ───────────────────────── 輸出 ───────────────────────── */
static void print_hex(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static bool all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i]) return false;
    return true;
}

static const char *pass(bool ok) { return ok ? "PASS" : "FAIL"; }

static bool g_selftest_ok, g_had_fault;
static uint32_t g_sfsr, g_sfar, g_fault_pc;

static void print_layout(void) {
    printf("[layout] NSC     %08lx-%08lx\n", (unsigned long)(uintptr_t)__tz_nsc_start, (unsigned long)(uintptr_t)__tz_nsc_end);
    printf("[layout] NS text %08lx-%08lx\n", (unsigned long)(uintptr_t)__tz_ns_text_start, (unsigned long)(uintptr_t)__tz_ns_text_end);
    printf("[layout] NS ram  %08lx-%08lx\n", (unsigned long)(uintptr_t)__tz_ns_ram_start, (unsigned long)(uintptr_t)__tz_ns_ram_end);
    printf("[layout] key     %08lx (Secure RAM)\n", (unsigned long)(uintptr_t)s_device_key);
    printf("[layout] SAU regions=%lu ctrl=%lu\n", (unsigned long)(sau_hw->type & 0xff), (unsigned long)sau_hw->ctrl);
}

static void print_fault_report(void) {
    static const char *names[8] = {"INVEP", "INVIS", "INVER", "AUVIOL", "INVTRAN", "LSPERR", "SFARVALID", "LSERR"};
    printf("[test5] 上一輪 SecureFault 報告: SFSR=0x%02lx (", (unsigned long)g_sfsr);
    for (int b = 0; b < 8; b++) if (g_sfsr & (1u << b)) printf(" %s", names[b]);
    printf(" ) SFAR=%08lx NS_PC=%08lx\n", (unsigned long)g_sfar, (unsigned long)g_fault_pc);
    bool addr_is_key = (g_sfsr & (1u << 6)) && g_sfar == (uint32_t)(uintptr_t)s_device_key;
    bool pc_in_ns = g_fault_pc >= (uint32_t)(uintptr_t)__tz_ns_text_start &&
                    g_fault_pc <  (uint32_t)(uintptr_t)__tz_ns_text_end;
    printf("[test5] 存取位址為金鑰: %s；發生於 Non-secure 程式碼: %s → %s\n",
           addr_is_key ? "是" : "否", pc_in_ns ? "是" : "否",
           pass((g_sfsr & (1u << 3)) && addr_is_key && pc_in_ns));
}

static void print_summary(void) {
    printf("\n===== TrustZone 試做結果 =====\n");
    print_layout();
    printf("[test1] HMAC 自我測試 (RFC 4231 #2): %s\n", pass(g_selftest_ok));

    uint8_t expect[32];
    hmac_sha256(s_device_key, sizeof s_device_key, ns_shared.msg, ns_shared.msg_len, expect);
    bool tag_ok = ns_shared.status_legit == TZ_OK && memcmp(expect, ns_shared.tag, 32) == 0;
    printf("[test2] Non-secure 執行並回到 Secure: step=%lu → %s\n",
           (unsigned long)ns_shared.step, pass(ns_shared.step == 3));
    printf("[test3] 經閘道取得 HMAC: status=%ld tag=", (long)ns_shared.status_legit);
    print_hex(ns_shared.tag, 8); printf("… 與 Secure 計算一致: %s\n", pass(tag_ok));
    printf("        閘道呼叫 %lu 次，其中來自 Non-secure %lu 次\n",
           (unsigned long)s_stats.calls, (unsigned long)s_stats.from_ns);
    bool bad_ok = ns_shared.status_badptr == TZ_ERR_PTR && all_zero(ns_shared.tag_bad, 32);
    printf("[test4] 傳入 Secure 指標被拒: status=%ld rejected=%lu → %s\n",
           (long)ns_shared.status_badptr, (unsigned long)s_stats.rejected, pass(bad_ok));
    if (g_had_fault) print_fault_report();
    else             printf("[test5] 尚未執行（下一步觸發）\n");
}

/* ───────────────────────── main ───────────────────────── */
int main(void) {
    stdio_init_all();
    sleep_ms(1500);

    g_had_fault = watchdog_hw->scratch[0] == FAULT_MAGIC;
    if (g_had_fault) {
        g_sfsr = watchdog_hw->scratch[1];
        g_sfar = watchdog_hw->scratch[2];
        g_fault_pc = watchdog_hw->scratch[3];
        watchdog_hw->scratch[0] = 0;              /* 只回報一次，下次冷開機重新測 */
    }
    printf("\n=== TrustZone 試做啟動（%s）===\n", g_had_fault ? "SecureFault 後重開" : "冷開機");

    /* test1：HMAC 實作正確性 */
    static const uint8_t rfc_key[] = "Jefe";
    static const uint8_t rfc_msg[] = "what do ya want for nothing?";
    static const uint8_t rfc_mac[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
    };
    uint8_t mac[32];
    hmac_sha256(rfc_key, 4, rfc_msg, 28, mac);
    g_selftest_ok = memcmp(mac, rfc_mac, 32) == 0;

    tz_init();
    run_ns(TZ_MODE_LEGIT);                        /* test2–4 */
    print_summary();

    if (!g_had_fault) {
        printf("\n[test5] 3 秒後由 Non-secure 直接讀取金鑰（預期 SecureFault → 自動重開）\n");
        sleep_ms(3000);
        run_ns(TZ_MODE_READ_KEY);
        /* 執行到這裡代表沒有觸發 SecureFault */
        printf("[test5] FAIL：Non-secure 讀到金鑰 0x%08lx（隔離失敗）\n", (unsigned long)ns_shared.leaked);
    }

    for (;;) {                                     /* 每 5 秒重印，方便隨時擷取 */
        sleep_ms(5000);
        print_summary();
    }
}
