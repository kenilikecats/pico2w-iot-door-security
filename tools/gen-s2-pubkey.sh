#!/usr/bin/env bash
# 從 keys/pki/boot.pub 產生 firmware/stage2/boot_pubkey.h（loader 內嵌的開機驗簽公鑰）
# boot.key（私鑰）離線保管於 Kali ~/pki，不在本機。
# 用法（Git Bash）：tools/gen-s2-pubkey.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PUB="$ROOT/keys/pki/boot.pub"
OUT="$ROOT/firmware/stage2/boot_pubkey.h"
[ -f "$PUB" ] || { echo "缺少 $PUB（在 Kali 產生 boot 金鑰並拷回 boot.pub）"; exit 1; }
{
  echo "/* 由 tools/gen-s2-pubkey.sh 自動產生：stage-2 開機驗簽公鑰 */"
  echo "#ifndef BOOT_PUBKEY_H"
  echo "#define BOOT_PUBKEY_H"
  echo "static const char BOOT_PUBKEY_PEM[] ="
  sed -e 's/\r$//' -e 's/^/    "/' -e 's/$/\\n"/' "$PUB"
  echo "    ;"
  echo "#endif"
} > "$OUT"
echo "已產生 $OUT"
