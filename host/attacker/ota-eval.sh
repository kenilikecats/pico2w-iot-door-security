#!/usr/bin/env bash
# ota-eval.sh — OTA 攻防評測：依序推送合法/攻擊更新，讀取裝置 ota/result
# 板子為 v1 → 攻擊應全部被拒；板子為 v0 → 全部被接受（UNVERIFIED）。
set -uo pipefail
PKI="${PKI:-$HOME/pki}"; H="${BROKER:-localhost}"
L="$(cd "$(dirname "$0")" && pwd)"
PUSH="$L/ota-push.sh"; [ -f "$PUSH" ] || PUSH="$L/../operator/ota-push.sh"
ATK="$L/ota-attack.sh"
TLS=(-h "$H" -p 8883 --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")

: > /tmp/ota-result.log
mosquitto_sub "${TLS[@]}" -t ota/result -v > /tmp/ota-result.log &
SUB=$!; sleep 1
result() { sleep 3; grep ota/result /tmp/ota-result.log | tail -1 | sed -E 's/.*"ota":"([^"]*)".*"version":([0-9]+).*"current":([0-9]+).*/  → \1（version=\2, current=\3）/'; }

echo "── 1. 合法更新 v2（operator 簽章）"; bash "$PUSH" 2 >/dev/null; result
echo "── 2. 合法更新 v3（operator 簽章）"; bash "$PUSH" 3 >/dev/null; result
echo "── 3. 攻擊：未簽章 v4";              bash "$ATK" unsigned 4 >/dev/null; result
echo "── 4. 攻擊：竄改映像 v5";            bash "$ATK" tampered 5 >/dev/null; result
echo "── 5. 攻擊：版本降級 v2";            bash "$ATK" downgrade 2 >/dev/null; result

kill $SUB 2>/dev/null
echo "── 完整 ota/result 紀錄 ──"; sed -E 's/\{.*"ota":"([^"]*)".*"version":([0-9]+).*/[\2] \1/' /tmp/ota-result.log
