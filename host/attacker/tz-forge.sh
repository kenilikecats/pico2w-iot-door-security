#!/usr/bin/env bash
# tz-forge.sh — TrustZone 授權完整性測試（在 Kali 執行；僅限自有設備、隔離網段）
#
# 前提：裝置燒的是 TZ_FAULT_TEST 測試建置（含 tzforge，模擬「Non-secure 被攻破，
#       不經 HMAC 驗證就把開鎖決策 door_unlocked 改成 1、回報 unlock OK」）。
#   F0  先以合法指令上鎖，確定起始狀態為 locked
#   F1  送 tzforge                        → 門維持 locked（door/state 不變）、事件為 anomaly、無 unlock OK
#   F2  合法開鎖 / 上鎖                   → unlock OK / lock OK（修補未影響正常流程）
#
# 用法：tz-forge.sh
set -uo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
PKI="${PKI:-$HOME/pki}"
TLS=(-h localhost -p 8883 --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")
CMD="$LAB/../operator/door-cmd.sh"
EV=/tmp/tz-forge-events.log

: > "$EV"
mosquitto_sub "${TLS[@]}" -t events/door-01 -t door/state -F "%U %t %p" > "$EV" &
SUB=$!
trap 'kill $SUB 2>/dev/null' EXIT
sleep 2
mark() { wc -l < "$EV"; }
since() { tail -n +"$(( $1 + 1 ))" "$EV"; }

echo "── F0 合法上鎖（起始狀態）"
"$CMD" lock >/dev/null; sleep 3
since 0 | grep -E "door/state|lock OK" | tail -2

echo; echo "── F1 tzforge：Non-secure 竄改開鎖決策（無 HMAC）"
M=$(mark)
mosquitto_pub "${TLS[@]}" -q 1 -t door/cmd -m "tzforge"; sleep 4
since "$M"
F1=$(since "$M")
if echo "$F1" | grep -q '"event":"anomaly:'; then echo "✓ 裝置回報 anomaly（Secure 偵測到 NS 回報與驗證結果不一致）"; else echo "✗ 未收到 anomaly 事件"; fi
if echo "$F1" | grep -q '"lock":"unlocked"'; then echo "✗ 門被打開了！"; else echo "✓ 門鎖狀態未變（無 unlocked 狀態發佈）"; fi
if echo "$F1" | grep -q '"event":"unlock OK"'; then echo "✗ 出現 unlock OK 事件"; else echo "✓ 無 unlock OK 事件"; fi

echo; echo "── F2 合法開鎖 / 上鎖（正常流程不受影響）"
M=$(mark)
"$CMD" unlock >/dev/null; sleep 3; "$CMD" lock >/dev/null; sleep 3
since "$M" | grep -E "unlock OK|lock OK|door/state"
