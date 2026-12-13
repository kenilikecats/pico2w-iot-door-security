/*
 * tz_gateway.S — v1 的 NSC 閘道（Non-secure → Secure 唯一入口）
 * 寫法沿用 firmware/tz_spike（實測通過），說明見該目錄。
 *
 *   SG → 呼叫 Secure 實作（第 4 參數 r3 = 是否來自 Non-secure）
 *      → 清除 r1–r3、r12 與旗標（r0 為回傳值）→ BXNS 返回
 * Secure 服務不使用 FPU，因此不需清除浮點暫存器。
 */
    .syntax unified
    .thumb
    .section .tz_nsc, "ax"
    .balign 4

    .global tz_gw_verify_cmd
    .type   tz_gw_verify_cmd, %function
    .thumb_func
tz_gw_verify_cmd:
    sg
    push    {r4, lr}
    movs    r3, #0
    tst     lr, #1
    bne     1f
    movs    r3, #1              @ LR[0]==0 → 來自 Non-secure
1:  bl      tz_verify_cmd_impl
    pop     {r4, lr}
    movs    r1, #0
    movs    r2, #0
    movs    r3, #0
    mov     r12, r1
    msr     APSR_nzcvq, r1
    bxns    lr
    .size   tz_gw_verify_cmd, . - tz_gw_verify_cmd
