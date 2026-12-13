/*
 * ns_app.c — Non-secure 世界（TrustZone 試做）
 *
 * 限制：本檔所有程式碼都在 Non-secure 狀態執行，因此
 *   · 不能呼叫任何函式庫（memcpy、printf…都在 Secure flash，呼叫即 SecureFault）
 *   · 不能使用字串常數 / const 表格（.rodata 在 Secure flash）
 *   · 唯一能進入 Secure 的方式：呼叫 NSC 閘道 tz_gw_hmac_sign()
 * 編譯選項加 -ffreestanding -fno-builtin，避免編譯器自動插入 memset/memcpy。
 */
#include <stdint.h>
#include "tz_api.h"

#define NS_TEXT __attribute__((section(".ns_text"), noinline))
#define NS_BSS  __attribute__((section(".ns_bss")))

/* 兩個世界共用的資料區（Non-secure RAM）*/
NS_BSS tz_shared_t ns_shared;

/* Non-secure 例外一律停在這裡（試做中不應發生）*/
NS_TEXT void ns_fault_loop(void) {
    for (;;) { __asm volatile ("nop"); }
}

/* Non-secure 向量表（VTOR_NS 指向這裡；第 0 項 SP 不使用）*/
__attribute__((section(".ns_vectors"), used, aligned(128)))
void (* const ns_vector_table[16])(void) = {
    0,             ns_fault_loop, ns_fault_loop, ns_fault_loop,
    ns_fault_loop, ns_fault_loop, ns_fault_loop, ns_fault_loop,
    ns_fault_loop, ns_fault_loop, ns_fault_loop, ns_fault_loop,
    ns_fault_loop, ns_fault_loop, ns_fault_loop, ns_fault_loop,
};

/* Non-secure 進入點：由 Secure 以 BLXNS 呼叫，結束時返回 Secure */
NS_TEXT void ns_main(void) {
    volatile tz_shared_t *s = &ns_shared;

    /* 1. 合法使用：請 Secure 用裝置金鑰簽章，拿到 HMAC，但看不到金鑰 */
    s->step = 1;
    s->status_legit = tz_gw_hmac_sign((const uint8_t *)s->msg, s->msg_len, (uint8_t *)s->tag);

    /* 2. 指標檢查：把金鑰位址當成「訊息」丟給 Secure，企圖讓 Secure 代為讀取
     *    （confused deputy）。Secure 應以 cmse_check_address_range 拒絕。 */
    s->step = 2;
    s->status_badptr = tz_gw_hmac_sign((const uint8_t *)s->key_addr, 32, (uint8_t *)s->tag_bad);

    s->step = 3;
    if (s->mode == TZ_MODE_READ_KEY) {
        /* 3. 直接讀取金鑰位址：SAU 將其標為 Secure → 預期觸發 SecureFault */
        s->leaked = *(volatile uint32_t *)s->key_addr;
        s->step = 4;   /* 若執行到這裡，代表隔離失敗 */
    }
}
