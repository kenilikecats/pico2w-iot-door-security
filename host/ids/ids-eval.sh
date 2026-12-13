#!/usr/bin/env bash
# ids-eval.sh — IDS 偵測能力評測（在 Kali 執行，板子需為 v1）
# 量測：偵測延遲（攻擊→告警）、誤報（合法操作不應告警）、各規則是否觸發。
set -uo pipefail
PKI="${PKI:-$HOME/pki}"; H=localhost
T8=(-h "$H" -p 8883 --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")
CMD="$HOME/lab/door-cmd.sh"
IDS="$HOME/lab/ids.py"
ALOG=/tmp/ids-alerts.log

badtag() { openssl rand -hex 32; }                       # 隨機（錯誤）HMAC
pubcmd() { mosquitto_pub "${T8[@]}" -t door/cmd -m "$1"; }
now()    { date +%s.%3N; }
mark()   { echo "$(now) $1" >> /tmp/atk.log; }           # 記錄攻擊時間

: > "$ALOG"; : > /tmp/atk.log
echo "=== 啟動 IDS（PROTECT=0，純量測）==="
PKI="$PKI" BROKER="$H" PORT=8883 PROTECT=0 DOOR_CMD="$CMD" python3 "$IDS" > /tmp/ids.out 2>&1 &
IDSPID=$!
sleep 3; cat /tmp/ids.out

echo; echo "=== 階段 A：合法操作（不應產生任何告警）==="
"$CMD" unlock >/dev/null; sleep 2; "$CMD" lock >/dev/null; sleep 2
A_ALERTS=$(wc -l < "$ALOG")
echo "合法操作後，告警數 = $A_ALERTS（預期 0）"

echo; echo "=== 階段 B：重送攻擊 ==="
"$CMD" unlock >/dev/null; sleep 1                          # 先一則合法（重置失敗數）
CTR=$(cat "$HOME/.door-01.ctr")
mark replay; "$CMD" unlock "$CTR" >/dev/null               # 重送已用過的計數器
sleep 3
"$CMD" unlock >/dev/null; sleep 1                          # 合法成功，重置失敗數

echo; echo "=== 階段 C：偽造 + 暴力鎖定（連送 5 則錯誤 HMAC）==="
mark forge
for i in 1 2 3 4 5; do pubcmd "unlock $((900000+i)) $(badtag)"; sleep 0.4; done
sleep 1
mark lockout
"$CMD" unlock >/dev/null                                   # 鎖定後再送一則 → 誘發 "locked out" 回報
sleep 7                                                     # 等事件 + 一輪遙測計數器

kill $IDSPID 2>/dev/null; sleep 1

echo; echo "=== 告警紀錄 ==="; cat "$ALOG"
echo; echo "=== 偵測延遲 ==="
awk '
  FNR==NR { atk[$2]=$1; next }
  { for (r in atk) {} ; ts=$1; rule=$2;
    # 將告警對應到攻擊標記
    key=rule; if (rule ~ /^counter-/) key="forge"; if (rule=="forge-burst") key="forge";
    if (rule=="replay") key="replay"; if (rule=="lockout") key="lockout";
    if (key in atk && !(rule in seen)) { seen[rule]=1;
      printf "  %-14s 延遲 %.0f ms（%s）\n", rule, (ts-atk[key])*1000, $0 }
  }
' /tmp/atk.log "$ALOG"
echo; echo "=== 規則觸發彙總 ==="
for r in replay forge-burst counter-n_bad_mac lockout counter-n_locked_out; do
  grep -q " $r " "$ALOG" && echo "  ✓ $r" || true
done
echo "誤報（階段 A 告警數）：$A_ALERTS"