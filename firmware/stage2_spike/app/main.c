/*
 * stage-2 試做：app（一般方式連結在 0x10000000，實際燒在 flash 偏移 0x20000）
 * 印出執行位址與 flash 內容比對，判斷 bootrom 是否以位址轉換把 0x10020000 映射到 0x10000000。
 */
#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "hardware/structs/qmi.h"
#include "hardware/structs/scb.h"

static const char MARK[] = "STAGE2-SPIKE-APP-MARK";

int main(void) {
    stdio_init_all();
    for (;;) {
        printf("[app] 執行中：main=%p VTOR=0x%08lx MARK@%p\n",
               (void *)main, (unsigned long)scb_hw->vtor, (const void *)MARK);
        for (int i = 0; i < 4; i++)
            printf("[app] QMI ATRANS%d=0x%08lx\n", i, (unsigned long)qmi_hw->atrans[i]);
        sleep_ms(1000);
    }
}
