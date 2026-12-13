/*
 * s2_layout.h — stage-2 loader（等效 Secure Boot）的 flash 配置與簽章標頭格式
 * firmware/stage2 loader 與主韌體（v1）共用；主機端簽章工具 tools/s2_sign.py 依同一格式產生標頭。
 *
 *   flash 偏移           內容
 *   0x000000–0x01EFFF    stage-2 loader（本資料夾）
 *   0x01F000–0x01FFFF    簽章標頭 s2_hdr_t（1 個 sector）
 *   0x020000–0x11FFFF    主韌體視窗 1 MB（照常連結在 0x10000000；
 *                        rom_chain_image 以 QMI ATRANS 映射到 0x10000000，11/23 實測）
 */
#ifndef S2_LAYOUT_H
#define S2_LAYOUT_H

#include <stdint.h>

#define S2_LOADER_MAX   0x1F000u
#define S2_HDR_OFFSET   0x1F000u
#define S2_APP_OFFSET   0x20000u
#define S2_APP_WINDOW   0x100000u

#define S2_HDR_MAGIC    0x44483253u   /* "S2HD" */
#define S2_HDR_VER      1u
#define S2_SIG_MAX      80u           /* ECDSA-P256 DER 簽章最長 72 bytes */

/* 簽章 = ECDSA-P256(boot 私鑰, SHA-256(主韌體前 app_size bytes)) */
typedef struct {
    uint32_t magic;
    uint32_t hdr_ver;
    uint32_t app_size;
    uint32_t sig_len;
    uint8_t  sha256[32];
    uint8_t  sig[S2_SIG_MAX];
} s2_hdr_t;

/* loader → 主韌體的交棒紀錄：watchdog scratch[3]（SDK 用 [4..7]；v1 SecureFault 紀錄用 [0..2]）
 *   高 8 bits = S2_PASS_TAG（表示經 loader 驗簽通過），低 24 bits = 驗簽耗時（微秒）*/
#define S2_SCRATCH      3
#define S2_PASS_TAG     0x5Bu
#define S2_PASS_WORD(us) ((S2_PASS_TAG << 24) | ((us) & 0xFFFFFFu))

#endif /* S2_LAYOUT_H */
