#!/usr/bin/env bash
# encrypt-secrets.sh — 產生 firmware/v1/secrets_enc.h（加密的 WiFi 帳密 + TLS 私鑰 + HMAC 金鑰）
#   AES-256-CTR，金鑰 = SHA-256(salt || 晶片唯一碼)；只在佈建的那片板子上解得開。
#   含密文，不進版控。
# 用法：encrypt-secrets.sh <晶片唯一碼 hex>（裝置佈建模式開機時於序列埠印出）
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
K="$ROOT/keys/pki"; WS="$ROOT/firmware/v1/wifi_secrets.h"; OUT="$ROOT/firmware/v1/secrets_enc.h"
UID_HEX="${1:?用法: encrypt-secrets.sh <晶片唯一碼 hex（16 位）>}"
[[ "$UID_HEX" =~ ^[0-9a-fA-F]{16}$ ]] || { echo "唯一碼需 16 個十六進位字元（8 bytes）"; exit 1; }
UID_HEX=$(echo "$UID_HEX" | tr 'A-F' 'a-f')
for f in door-01.key door-01.hmac.hex; do [ -f "$K/$f" ] || { echo "缺少 $K/$f"; exit 1; }; done
[ -f "$WS" ] || { echo "缺少 $WS"; exit 1; }

ssid=$(grep -oP '#define\s+WIFI_SSID\s+"\K[^"]*' "$WS")
pass=$(grep -oP '#define\s+WIFI_PASSWORD\s+"\K[^"]*' "$WS")
hmac_hex=$(tr -d ' \r\n' < "$K/door-01.hmac.hex")

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# 明文 blob：ssid '\0' pass '\0' tlskey '\0' + 32 bytes HMAC
printf '%s\0%s\0' "$ssid" "$pass" > "$tmp/blob"
cat "$K/door-01.key" >> "$tmp/blob"; printf '\0' >> "$tmp/blob"
printf '%s' "$hmac_hex" | xxd -r -p >> "$tmp/blob"
ctlen=$(stat -c%s "$tmp/blob")

salt=$(openssl rand -hex 16)
iv=$(openssl rand -hex 16)
aeskey=$(printf '%s%s' "$salt" "$UID_HEX" | xxd -r -p | openssl dgst -sha256 -binary | xxd -p | tr -d '\n')
pthash=$(openssl dgst -sha256 -binary "$tmp/blob" | xxd -p | tr -d '\n')
openssl enc -aes-256-ctr -K "$aeskey" -iv "$iv" -in "$tmp/blob" -out "$tmp/ct"

arr() { printf 'static const uint8_t %s[] = {' "$1"; echo "$2" | sed -E 's/(..)/0x\1,/g'; printf '};\n'; }
umask 077
{
  echo "/* 由 tools/encrypt-secrets.sh 產生；綁定晶片唯一碼 $UID_HEX。含密文，勿提交。 */"
  echo "#ifndef SECRETS_ENC_H"
  echo "#define SECRETS_ENC_H"
  echo "#include <stdint.h>"
  echo "#define SECRETS_PROVISIONED 1"
  echo "#define SECRETS_CT_LEN $ctlen"
  arr SECRETS_SALT   "$salt"
  arr SECRETS_IV     "$iv"
  arr SECRETS_PTHASH "$pthash"
  printf 'static const uint8_t SECRETS_CT[SECRETS_CT_LEN] = {'
  xxd -p "$tmp/ct" | tr -d '\n' | sed -E 's/(..)/0x\1,/g'
  printf '};\n'
  echo "#endif"
} > "$OUT"
echo "已產生 $OUT（明文 $ctlen bytes 已加密，綁定唯一碼 $UID_HEX）"
