#!/usr/bin/env bash
# door-cmd.sh — v1 合法管理者送出門鎖指令（在 Kali 執行）
#   · 以裝置 HMAC 金鑰簽章："door-01|<unlock|lock>|<計數器>"
#   · 計數器自動遞增（存在 ~/.door-01.ctr），防重送
#   · 經 mTLS（8883）以 operator 憑證發佈到 door/cmd
#
# 用法：
#   door-cmd.sh unlock            開鎖（計數器自動 +1）
#   door-cmd.sh lock              上鎖
#   door-cmd.sh unlock <計數器>   指定計數器（驗證防重送用：送出已用過的計數器應被拒）
#   door-cmd.sh fingerprint       顯示金鑰指紋（與 Pico 開機 log 比對）
set -euo pipefail
PKI="${PKI:-$HOME/pki}"
DEV="door-01"
HOST="${BROKER:-localhost}"
CTR_FILE="$HOME/.${DEV}.ctr"
KEY_HEX="$(tr -d ' \r\n' < "$PKI/$DEV.hmac.hex")"

if [ "${1:-}" = "fingerprint" ]; then
  echo "金鑰指紋: $(printf '%s' "$KEY_HEX" | xxd -r -p | sha256sum | cut -c1-8)"
  exit 0
fi

cmd="${1:-}"
[[ "$cmd" == "unlock" || "$cmd" == "lock" ]] || { echo "用法: $0 unlock|lock [計數器] | fingerprint"; exit 1; }

last="$(cat "$CTR_FILE" 2>/dev/null || echo 0)"
if [ $# -ge 2 ]; then
  ctr="$2"
else
  ctr=$(( last + 1 ))
fi
[[ "$ctr" =~ ^[1-9][0-9]{0,9}$ ]] || { echo "計數器需為 1..4294967295"; exit 1; }
(( ctr > last )) && echo "$ctr" > "$CTR_FILE"

tag="$(printf '%s' "$DEV|$cmd|$ctr" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$KEY_HEX" -r | cut -d' ' -f1)"

mosquitto_pub -h "$HOST" -p 8883 \
  --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key" \
  -q 1 -t door/cmd -m "$cmd $ctr $tag"
echo "已送出：$cmd（計數器 $ctr）"
