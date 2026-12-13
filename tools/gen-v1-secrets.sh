#!/usr/bin/env bash
# 從 keys/pki/ 產生 firmware/v1/secrets_gen.h（含私鑰與 HMAC 金鑰，不進版控）
#   CA_CERT_PEM      驗證 broker 憑證
#   DEVICE_CERT_PEM  door-01 用戶端憑證（mTLS）
#   DEVICE_KEY_PEM   door-01 私鑰（mTLS）
#   DEVICE_HMAC_KEY  指令 HMAC 金鑰（只放 Secure 世界）
# 用法（Git Bash）：tools/gen-v1-secrets.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
K="$ROOT/keys/pki"
OUT="$ROOT/firmware/v1/secrets_gen.h"

for f in ca.crt door-01.crt door-01.key door-01.hmac.hex ota.pub; do
  [ -f "$K/$f" ] || { echo "缺少 $K/$f（先在 Kali 產生憑證 / OTA 金鑰並拷回）"; exit 1; }
done
hex="$(tr -d ' \r\n' < "$K/door-01.hmac.hex")"
[[ "$hex" =~ ^[0-9a-f]{64}$ ]] || { echo "door-01.hmac.hex 格式錯誤（需 64 個十六進位字元）"; exit 1; }

pem2c() {  # PEM → C 字串（mbedTLS 解析 PEM 時長度需含結尾 NUL）
  echo "static const char $1[] ="
  sed -e 's/\r$//' -e 's/^/    "/' -e 's/$/\\n"/' "$2"
  echo "    ;"
}

umask 077
{
  echo "/* 由 tools/gen-v1-secrets.sh 自動產生 — 含私鑰與金鑰，請勿提交、請勿分享 */"
  echo "#ifndef SECRETS_GEN_H"
  echo "#define SECRETS_GEN_H"
  echo "#include <stdint.h>"
  # 僅輸出公開材料（憑證、OTA 公鑰）；私鑰與 HMAC 金鑰改由 encrypt-secrets.sh 加密
  pem2c CA_CERT_PEM     "$K/ca.crt"
  pem2c DEVICE_CERT_PEM "$K/door-01.crt"
  pem2c OTA_PUBKEY_PEM  "$K/ota.pub"
  echo "#endif"
} > "$OUT"
echo "已產生 $OUT"
