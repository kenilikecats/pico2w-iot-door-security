#!/usr/bin/env bash
# verify-v1.sh — v1 防禦驗證（在 Kali 執行；僅限自有設備、隔離網段）
# 逐項送出指令並記錄裝置回報的事件，確認每道防禦的實際行為。
#   T1/T2  合法管理者開鎖 / 上鎖                       → 應成功
#   T3     重送已用過的計數器（同一則已簽章訊息）       → rejected: replay        （CWE-294）
#   T4     v0 格式的明文指令 "unlock 0000"            → broker ACL 擋下，不到裝置（CWE-20/798；ACL 前為 rejected: bad format）
#   T5     以錯誤金鑰簽章                              → rejected: bad HMAC
#   T6     連續失敗達上限後，後續壞指令回報鎖定         → rejected: locked out    （CWE-307）
#   T7     鎖定期間持有金鑰的合法指令仍成功（第 4 點 DoS 修補）→ unlock OK（並解除鎖定）
#   另以 tcpdump 檢查：8883（v1）封包中看不到指令明文；1883（v0 埠）看得到（對照）
set -uo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
PKI="${PKI:-$HOME/pki}"
CMD="$LAB/door-cmd.sh"
TLS=(-h localhost -p 8883 --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")
EV=/tmp/v1-events.log; CAP=/tmp/v1-cap

: > "$EV"
mosquitto_sub "${TLS[@]}" -t events/door-01 -t door/state -v > "$EV" &
SUB=$!
echo kali | sudo -S -p "" tcpdump -i any -U -w "$CAP.pcap" "tcp port 8883 or tcp port 1883" 2>/dev/null &
sleep 2

step() { echo; echo "── $1"; }
last_event() { sleep "${1:-2}"; grep events/ "$EV" | tail -1 | sed -E 's/.*"event":"([^"]*)".*"ctr":([0-9]+).*/裝置回報：\1（ctr=\2）/'; }

step "T1 合法開鎖（請看 LED：亮 8 秒）"; "$CMD" unlock; last_event; sleep 6
step "T2 合法上鎖";                      "$CMD" lock;   last_event
CTR=$(cat "$HOME/.door-01.ctr")
step "T3 重送計數器 $CTR 的同一則已簽章指令"; "$CMD" lock "$CTR"; last_event
step "T4 v0 格式明文指令（經 1883 明文埠）"; mosquitto_pub -h localhost -p 1883 -t door/cmd -m "unlock 0000"; last_event
step "T5 錯誤金鑰簽章"
BAD=$(printf '%s' "door-01|unlock|999999" | openssl dgst -sha256 -mac HMAC -macopt hexkey:$(openssl rand -hex 32) -r | cut -d' ' -f1)
# QoS 1 + 間隔 2 秒：QoS 0、1 秒間隔時曾有一則在途中遺失，導致失敗次數不足、未觸發鎖定
bad() { mosquitto_pub "${TLS[@]}" -q 1 -t door/cmd -m "unlock 999999 $BAD"; last_event 2; }
bad
# 失敗累計：T3 重送 1 + T5 1 = 2；T4 已被 broker ACL 擋下、不會到裝置，不計入。
step "T6 再失敗 3 次達上限（共 5 次），再送 1 次壞指令確認鎖定回報"
bad; bad; bad     # 第 5 次達上限 → 觸發鎖定
bad               # 第 6 次：此時應回報 locked out（鎖定已生效）
grep -q '"event":"rejected: locked out"' "$EV" && echo "（確認：已觸發鎖定，壞指令回報 locked out）" || echo "⚠ 未觸發鎖定：T6/T7 結果無效"
# 第 4 點 DoS 修補：鎖定期間，持有金鑰的合法指令仍須成功（攻擊者無法用壞指令把合法使用者鎖在門外）
step "T7 鎖定期間送合法開鎖（修補前會被拒 locked out；修補後應成功、並解除鎖定）"
"$CMD" unlock; last_event
if grep events/ "$EV" | tail -1 | grep -q '"event":"unlock OK"'; then
  echo "（確認：鎖定期間合法指令仍成功 → 無 DoS）"
else
  echo "⚠ 合法指令在鎖定期間被拒：第 4 點 DoS 未修復"
fi
"$CMD" lock; last_event

sleep 1; kill $SUB 2>/dev/null; echo kali | sudo -S -p "" pkill -INT tcpdump; sleep 1
step "竊聽檢查（同一段時間的封包）"
echo kali | sudo -S -p "" tcpdump -r "$CAP.pcap" -A "tcp port 8883" 2>/dev/null > "$CAP-8883.txt"
echo kali | sudo -S -p "" tcpdump -r "$CAP.pcap" -A "tcp port 1883" 2>/dev/null > "$CAP-1883.txt"
printf "8883（v1 mTLS）：封包 %s 個，出現 \"unlock\" 明文 %s 次\n" \
  "$(echo kali | sudo -S -p "" tcpdump -r "$CAP.pcap" "tcp port 8883" 2>/dev/null | wc -l)" "$(grep -c unlock "$CAP-8883.txt")"
printf "1883（v0 明文）：封包 %s 個，出現 \"unlock\" 明文 %s 次\n" \
  "$(echo kali | sudo -S -p "" tcpdump -r "$CAP.pcap" "tcp port 1883" 2>/dev/null | wc -l)" "$(grep -c unlock "$CAP-1883.txt")"
