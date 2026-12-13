/* 佔位版本（未佈建）。執行 tools/encrypt-secrets.sh <晶片唯一碼> 會覆寫此檔。
 * 由工具產生的版本含加密後的金鑰（密文），不進版控。 */
#ifndef SECRETS_ENC_H
#define SECRETS_ENC_H
#include <stdint.h>
#define SECRETS_PROVISIONED 0
#define SECRETS_CT_LEN 1
static const uint8_t SECRETS_SALT[16]   = {0};
static const uint8_t SECRETS_IV[16]     = {0};
static const uint8_t SECRETS_PTHASH[32] = {0};
static const uint8_t SECRETS_CT[SECRETS_CT_LEN] = {0};
#endif
