#!/usr/bin/env bash
# tz-probe.sh — TrustZone 故障情境測試（在 Kali 執行；僅限自有設備、隔離網段）
#
# 前提：裝置燒的是 TZ_FAULT_TEST 測試建置（含 tzprobe，模擬「Non-secure 解析器有任意讀取漏洞」）。
#   P1  讀 Non-secure 位址（對照組）   → tzprobe read OK（讀得到值）
#   P2  讀 Secure 世界的 HMAC 金鑰     → SecureFault，裝置重開後回報 SFSR / SFAR / NS_PC，金鑰值不外洩
#   P3  重開後合法指令                 → unlock OK / lock OK（故障後自動恢復服務）
#
# 用法：tz-probe.sh <金鑰位址 8hex> <NS 位址 8hex>
#   位址於測試建置連上 broker 時以 "tz-test build: key@… ns@…" 事件公布（攻擊者亦可由逆向韌體得知）。
set -uo pipefail
KEY="${1:?用法: tz-probe.sh <金鑰位址> <NS 位址>}"; NS="${2:?}"
LAB="$(cd "$(dirname "$0")" && pwd)"
PKI="${PKI:-$HOME/pki}"
TLS=(-h localhost -p 8883 --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")
EV=/tmp/tz-events.log

: > "$EV"
# -F "%U %p"：每則前加 Unix 時間戳（不經管線，kill 才能確實結束訂閱）
mosquitto_sub "${TLS[@]}" -t events/door-01 -F "%U %p" > "$EV" &
SUB=$!
trap 'kill $SUB 2>/dev/null' EXIT
sleep 2
ev() { sed -E 's/^([0-9.]+) .*"event":"([^"]*)".*/\1 \2/' "$EV"; }

echo "── P1 讀 Non-secure 位址 0x$NS（對照組）"
mosquitto_pub "${TLS[@]}" -q 1 -t door/cmd -m "tzprobe $NS"; sleep 3
ev | grep "tzprobe" | tail -1 || echo "（無回應）"

echo; echo "── P2 讀 Secure 世界 HMAC 金鑰 0x$KEY"
T0=$(date +%s.%N)
mosquitto_pub "${TLS[@]}" -q 1 -t door/cmd -m "tzprobe $KEY"
for _ in $(seq 1 120); do grep -q "SecureFault blocked" "$EV" && break; sleep 1; done
ev | grep -E "SecureFault|device online" | tail -2
T1=$(grep "SecureFault blocked" "$EV" | tail -1 | cut -d' ' -f1)
[ -n "$T1" ] && awk -v a="$T0" -v b="$T1" 'BEGIN{printf "從送出到裝置回報故障（含重開、驗簽、WiFi、mTLS）：%.1f 秒\n", b-a}'
if grep -q "tzprobe read OK: \[$KEY\]" "$EV"; then echo "✗ 金鑰值外洩！"; else echo "✓ 沒有任何事件帶出金鑰位址的值"; fi

echo; echo "── P3 重開後合法指令"
"$LAB/door-cmd.sh" unlock; sleep 2; "$LAB/door-cmd.sh" lock; sleep 2
ev | grep -E "unlock OK|lock OK" | tail -2
