/*
 * secrets.h — v1 at-rest 金鑰保護（CWE-1191 / CWE-312 軟體等效防禦）
 *
 * WiFi 帳密、TLS 私鑰、HMAC 金鑰以 AES-256-CTR 加密存於 flash（secrets_enc.h）。
 * 開機時於 Secure 世界，用「晶片唯一碼 + 鹽」派生金鑰解密到 RAM。
 * flash dump 只得密文，且密文僅能在佈建時的那片板子上解開（金鑰綁定裝置）。
 *
 * 公開材料（CA / 裝置憑證 / OTA 公鑰）仍為明文（本就公開），放 secrets_gen.h。
 *
 * 限制：派生金鑰綁定晶片唯一碼（可讀，但每板不同）；真實產品應改綁 OTP（見報告）。
 */
#ifndef SECRETS_H
#define SECRETS_H

#include <stdint.h>
#include <stdbool.h>

/* 解密後填入（RAM，Secure 世界）*/
extern char    g_wifi_ssid[48];
extern char    g_wifi_pass[64];
extern char    DEVICE_KEY_PEM[800];    /* TLS 私鑰 PEM（NUL 結尾）*/
extern uint8_t DEVICE_HMAC_KEY[32];    /* HMAC 金鑰 */

/*
 * 解密並驗證。成功回傳 true 並填妥上列緩衝；
 * 失敗（未佈建或非此板）回傳 false，並把本板晶片唯一碼寫入 uid_hex_out（供佈建）。
 */
bool secrets_unlock(char *uid_hex_out, int uid_hex_cap);

#endif /* SECRETS_H */
