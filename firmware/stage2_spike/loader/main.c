/*
 * stage-2 試做：loader
 * 目的：確認 rom_chain_image() 對 flash 區域（0x10020000）的行為——
 *       app 照一般方式連結在 0x10000000，若 bootrom 會設定位址轉換（ATRANS），app 即可正常執行。
 * 成功交棒時不初始化 USB（避免 app 重新初始化 USB 時衝突）；只有失敗才開 USB 印錯誤碼。
 */
#include <stdio.h>
#include "pico/stdlib.h"
#include "pico/bootrom.h"
#include "hardware/regs/addressmap.h"

#define APP_OFFSET 0x20000u
#define APP_WINDOW 0x100000u

static __attribute__((aligned(4))) uint8_t workarea[4 * 1024];

int main(void) {
    int rc = rom_chain_image(workarea, sizeof workarea, XIP_BASE + APP_OFFSET, APP_WINDOW);
    /* 只有失敗才會回到這裡 */
    stdio_init_all();
    for (;;) {
        printf("[loader] rom_chain_image(0x%08x) 失敗 rc=%d\n", XIP_BASE + APP_OFFSET, rc);
        sleep_ms(1000);
    }
}
