/*
 * tz_gateway.S — NSC 閘道（Non-secure → Secure 的唯一入口）
 *
 * 流程：
 *   1. SG（Secure Gateway）：只在 SAU 標為 NSC 的區域有效，執行後切換到 Secure。
 *      若呼叫者來自 Non-secure，SG 會把 LR[0] 清為 0（返回時要回到 Non-secure）。
 *      Non-secure 跳到 Secure 的任何其他位址（不是 SG）→ SecureFault（INVEP）。
 *   2. 呼叫一般 Secure C 函式（在 Secure 堆疊 MSP_S 上執行）。
 *   3. 清除呼叫者可見、可能殘留 Secure 資料的暫存器與旗標（r0 為回傳值除外）。
 *   4. BXNS lr：LR[0]=0 時切回 Non-secure。
 *
 * 不使用 cmse_nonsecure_entry / ld 自動 veneer：單一映像連結時，ld 會把
 * Non-secure 端的呼叫直接解析到函式本體（略過 SG），且 .gnu.sgstubs 的特殊
 * 處理與 SDK 的 linker 配置衝突。手寫閘道行為等同，且每一步都看得見。
 * 注意：Secure 服務不使用 FPU，因此不需清除浮點暫存器。
 */
    .syntax unified
    .thumb
    .section .tz_nsc, "ax"
    .balign 4

    .global tz_gw_hmac_sign
    .type   tz_gw_hmac_sign, %function
    .thumb_func
tz_gw_hmac_sign:
    sg
    push    {r4, lr}
    movs    r3, #0              @ r3 = from_ns（第 4 個參數）
    tst     lr, #1
    bne     1f
    movs    r3, #1              @ LR[0]==0 → 來自 Non-secure
1:  bl      tz_hmac_sign_impl
    pop     {r4, lr}
    movs    r1, #0              @ 清除 caller-saved 暫存器，避免洩漏 Secure 中間值
    movs    r2, #0
    movs    r3, #0
    mov     r12, r1
    msr     APSR_nzcvq, r1      @ 清除條件旗標
    bxns    lr
    .size   tz_gw_hmac_sign, . - tz_gw_hmac_sign
