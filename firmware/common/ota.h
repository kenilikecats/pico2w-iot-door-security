/*
 * ota.h — 韌體更新（OTA）接收與驗證，v0 / v1 共用
 *
 * 協定（MQTT）：
 *   ota/offer  文字：version=<N> size=<B> sha256=<64hex> sig=<DER hex>
 *   ota/data   二進位：韌體映像（<= OTA_MAX_IMAGE）
 *   ota/result 由裝置回報結果
 *
 * v1 定義 OTA_VERIFY 並提供 OTA 公鑰 → 驗證 SHA-256、版本防降級、ECDSA 簽章。
 * v0 不定義 OTA_VERIFY → 不驗證，直接接受（CWE-494 標靶行為）。
 *
 * 注意：本模組只負責「驗證並決定是否接受」——這正是 OTA 的安全關鍵。
 *       實際寫入 flash 與重開機不在本模組（單板展示，避免變磚）；
 *       接受時回報 "applied"，表示「此映像通過驗證、將被套用」。
 */
#ifndef OTA_H
#define OTA_H

#include <stdint.h>
#include <stdbool.h>

#define OTA_MAX_IMAGE 4096
#define OTA_RESULT_MAX 96

/* 回報結果：result 字串 + 版本（0 表示未知） */
typedef void (*ota_report_fn)(const char *result, uint32_t version);

/*
 * 初始化。
 *   current_version  裝置目前韌體版本（防降級基準）
 *   pubkey_pem/len   OTA 驗簽公鑰（含結尾 NUL）；v0 傳 NULL/0（不驗簽）
 *   report           驗證完成時呼叫（在 ota 處理內，呼叫端只設旗標、勿於此發 MQTT）
 */
void ota_init(uint32_t current_version, const char *pubkey_pem, uint32_t pubkey_len, ota_report_fn report);

/* 收到 ota/offer（可能分次送達，last=是否最後一段） */
void ota_on_offer(const uint8_t *data, uint16_t len, bool last);

/* 收到 ota/data（分次送達；累積到 offer.size 後標記完成，不在此驗證） */
void ota_on_data(const uint8_t *data, uint16_t len, bool last);

/* 映像已收齊、待驗證？（供主迴圈輪詢，避免在網路回呼內跑重運算） */
bool ota_pending(void);
/* 驗證並回報（在主迴圈呼叫）：SHA-256、版本防降級、ECDSA 簽章 */
void ota_process(void);

uint32_t ota_current_version(void);

#endif /* OTA_H */
