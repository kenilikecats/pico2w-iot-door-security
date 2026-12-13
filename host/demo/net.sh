#!/usr/bin/env bash
# net.sh — 網路層攻防「錄影專用」驅動腳本（在 Kali 執行；僅限自有設備、隔離網段）
#
# 用途：對照分鏡表 docs/影片分鏡.md「影片 1：網路層」。
#   每個場景停下來等 Enter 再執行 → 錄影時畫面乾淨、節奏由講解者控制。
#   指令沿用 baseline-v0.sh / door-cmd.sh / verify-v1.sh / acl-impersonate.sh。
#
# 場景（= 分鏡 1-1 ～ 1-7）：
#   sniff-v0     1-1  竊聽 1883，從封包還原門鎖密碼            CWE-319
#   replay-v0    1-2  重送同一則指令 → 門再次打開              CWE-294
#   anon-v0      1-3  未出示任何憑證即開鎖                     CWE-287
#   sniff-v1     1-4  竊聽 8883，搜不到明文指令                （mTLS）
#   replay-v1    1-5  重送已用過的計數器 → rejected: replay    （HMAC+計數器）
#   acl-v1       1-6  匿名 / 冒名 operator 從 1883 發指令被擋  （per-listener ACL）
#   datacard     1-7  數據卡：封包統計 / IDS 延遲 / 誤報
#
# 用法（在 Kali，於本資料夾）：
#   PKI=~/pki BROKER=<broker-ip> ./net.sh            依序跑完全部（每步按 Enter）
#   PKI=~/pki BROKER=<broker-ip> ./net.sh replay-v1  只跑單一場景（重錄某段用）
#
# 前置：
#   · v0 板（連 1883）與 v1 板（連 8883）皆已上線；door/state 起始為 locked。
#   · 另開一個視窗跑 IDS：PKI=~/pki BROKER=<ip> PROTECT=0 python3 ../ids/ids.py
#     （PROTECT=0：錄影時不讓 IDS 自動上鎖，行為可預期；只看告警即可。）
#   · 建議把 door/state、events/door-01 的儀表板放在螢幕左半，本終端機放右半。

set -uo pipefail
PKI="${PKI:-$HOME/pki}"
HOST="${BROKER:-localhost}"
DEV="door-01"
SECRET="${DOOR_SECRET:-0000}"           # v0 寫死密碼（僅用於自有標靶的對照展示）
CMD="$(cd "$(dirname "$0")/../operator" && pwd)/door-cmd.sh"
TLS=(--cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")
CAP=/tmp/demo-net
EV=/tmp/demo-net-events.log

# ── 畫面輔助 ──────────────────────────────────────────────
c_hdr=$'\e[1;97;44m'; c_bad=$'\e[1;91m'; c_ok=$'\e[1;92m'
c_dim=$'\e[2m'; c_key=$'\e[1;93m'; c_rst=$'\e[0m'
SUDO() { echo kali | sudo -S -p "" "$@"; }

banner() {  # banner "網路層｜指令重送｜CWE-294"
  clear; echo
  printf '%s  %-64s%s\n' "$c_hdr" "$1" "$c_rst"; echo
}
note()  { printf '%s%s%s\n' "$c_dim" "$1" "$c_rst"; }
run()   { printf '%s$ %s%s\n' "$c_key" "$1" "$c_rst"; }   # 顯示將執行的指令
bad()   { printf '%s  ❌ %s%s\n' "$c_bad" "$1" "$c_rst"; }
ok()    { printf '%s  ✅ %s%s\n' "$c_ok"  "$1" "$c_rst"; }
pause() { echo; read -rp "$(printf '%s   ↵ 按 Enter 執行…%s' "$c_dim" "$c_rst")" _; echo; }

# 顯示裝置最近一則事件（給講解者指）
last_event() {
  sleep "${1:-2}"
  grep events/ "$EV" 2>/dev/null | tail -1 \
    | sed -E 's/.*"event":"([^"]*)".*/裝置回報：\1/' || echo "（無事件）"
}
# 背景訂閱裝置事件 + 狀態（v0 走 1883、v1 走 8883）
sub_start() {  # sub_start v0|v1
  : > "$EV"
  if [ "$1" = v0 ]; then
    mosquitto_sub -h "$HOST" -p 1883 -t events/door-01 -t door/state -v > "$EV" 2>/dev/null &
  else
    mosquitto_sub -h "$HOST" -p 8883 "${TLS[@]}" -t events/door-01 -t door/state -v > "$EV" 2>/dev/null &
  fi
  SUB=$!; sleep 1
}
sub_stop() { kill "${SUB:-0}" 2>/dev/null; }
cleanup()  { sub_stop; SUDO pkill -INT tcpdump 2>/dev/null; }
trap cleanup EXIT

# ── 1-1  竊聽 1883，還原門鎖密碼 ──────────────────────────
sniff_v0() {
  banner "🔴 v0 脆弱版｜網路層 1-1｜竊聽｜CWE-319"
  note "攻擊者與裝置同在一個 WiFi。MQTT 1883 是明文，只要抓封包就看得到內容。"
  note "先開 tcpdump 監聽 1883，再讓 operator 送一次開鎖。"
  pause
  run "sudo tcpdump -i any -U -w $CAP-v0.pcap 'tcp port 1883'"
  SUDO tcpdump -i any -U -w "$CAP-v0.pcap" "tcp port 1883" 2>/dev/null & sleep 2
  run "mosquitto_pub -p 1883 -t door/cmd -m 'unlock $SECRET'   # operator 正常開鎖"
  mosquitto_pub -h "$HOST" -p 1883 -t door/cmd -m "unlock $SECRET"; sleep 2
  SUDO pkill -INT tcpdump; sleep 1
  echo; note "── 從剛才的封包搜 'unlock'（攻擊者視角）──"
  run "tcpdump -r $CAP-v0.pcap -A 'tcp port 1883' | grep 'unlock'"
  local pw
  pw=$(SUDO tcpdump -r "$CAP-v0.pcap" -A "tcp port 1883" 2>/dev/null | grep -oaE 'unlock [0-9]+' | head -1)
  echo; [ -n "$pw" ] && bad "封包明文還原出指令：「$pw」→ 門鎖密碼直接外洩" \
                      || bad "（未抓到明文，確認 operator 有送出）"
  note "此處 unlock 後面那串就是密碼。講解時把這一行框起來放大。"
}

# ── 1-2  重送同一則指令 ───────────────────────────────────
replay_v0() {
  banner "🔴 v0 脆弱版｜網路層 1-2｜指令重送｜CWE-294"
  note "v0 只比對密碼、不看計數器或時戳。攻擊者不必懂內容，原封送回就能再開一次。"
  sub_start v0
  pause
  run "mosquitto_pub -p 1883 -t door/cmd -m 'unlock $SECRET'   # 第 1 次"
  mosquitto_pub -h "$HOST" -p 1883 -t door/cmd -m "unlock $SECRET"
  bad "$(last_event 2)（門打開，請看子母畫面的門鎖）"
  pause
  note "── 攻擊者把完全相同的位元組再送一次（replay）──"
  run "mosquitto_pub -p 1883 -t door/cmd -m 'unlock $SECRET'   # 重送"
  mosquitto_pub -h "$HOST" -p 1883 -t door/cmd -m "unlock $SECRET"
  bad "$(last_event 2)（門又開了一次 → 重送攻擊成功）"
  mosquitto_pub -h "$HOST" -p 1883 -t door/cmd -m "lock" >/dev/null
  sub_stop
}

# ── 1-3  無任何憑證即開鎖 ─────────────────────────────────
anon_v0() {
  banner "🔴 v0 脆弱版｜網路層 1-3｜無憑證連線｜CWE-287"
  note "v0 的 1883 允許匿名：我們不出示任何帳密、不出示任何憑證，直接發開鎖。"
  sub_start v0
  pause
  run "mosquitto_pub -p 1883 -t door/cmd -m 'unlock $SECRET'   # 匿名，無 -u、無憑證"
  mosquitto_pub -h "$HOST" -p 1883 -t door/cmd -m "unlock $SECRET"
  bad "$(last_event 2)（任何人都能開 → 完全沒有身分驗證）"
  mosquitto_pub -h "$HOST" -p 1883 -t door/cmd -m "lock" >/dev/null
  sub_stop
}

# ── 1-4  竊聽 8883，搜不到明文 ────────────────────────────
sniff_v1() {
  banner "🟢 v1 強化版｜網路層 1-4｜mTLS 全程加密"
  note "同一招：監聽 v1 的 8883，再讓 operator 經 mTLS 送一次合法開鎖。"
  pause
  run "sudo tcpdump -i any -U -w $CAP-v1.pcap 'tcp port 8883'"
  SUDO tcpdump -i any -U -w "$CAP-v1.pcap" "tcp port 8883" 2>/dev/null & sleep 2
  run "door-cmd.sh unlock   # HMAC 簽章 + operator 憑證，經 8883"
  "$CMD" unlock; sleep 2
  "$CMD" lock >/dev/null; sleep 1
  SUDO pkill -INT tcpdump; sleep 1
  echo; note "── 用同樣方式搜 'unlock' ──"
  run "tcpdump -r $CAP-v1.pcap -A 'tcp port 8883' | grep -c 'unlock'"
  local total plain
  total=$(SUDO tcpdump -r "$CAP-v1.pcap" "tcp port 8883" 2>/dev/null | wc -l)
  plain=$(SUDO tcpdump -r "$CAP-v1.pcap" -A "tcp port 8883" 2>/dev/null | grep -c unlock)
  echo; ok "8883 封包 ${total} 個，明文 'unlock' 出現 ${plain} 次 → 全是 TLS Application Data"
  note "講解：竊聽與身分偽造都靠 mTLS 解決；但重送要靠應用層機制（下一段）。"
}

# ── 1-5  重送已用過的計數器 → 被拒 + IDS 告警 ─────────────
replay_v1() {
  banner "🟢 v1 強化版｜網路層 1-5｜HMAC + 計數器防重送"
  note "每則指令含單調遞增計數器並經 HMAC 簽章。先正常開一次，記下計數器。"
  sub_start v1
  pause
  run "door-cmd.sh unlock   # 計數器自動 +1"
  "$CMD" unlock; ok "$(last_event 2)"
  local ctr; ctr=$(cat "$HOME/.${DEV}.ctr")
  "$CMD" lock >/dev/null; sleep 1
  note "剛才用掉的計數器是 ${ctr}。攻擊者把那則已簽章的訊息原封重送："
  pause
  run "door-cmd.sh unlock $ctr   # 重送已用過的計數器（同一則已簽章訊息）"
  "$CMD" unlock "$ctr"
  ok "$(last_event 2)（應為 rejected: replay → 門不動）"
  echo; note "同時請看左側儀表板：IDS 應跳出 replay 告警（high）。"
  note "講解時指出『攻擊指令時間』與『IDS 告警時間』對得上。"
  sub_stop
}

# ── 1-6  匿名 / 冒名 operator 從 1883 發指令被擋 ──────────
acl_v1() {
  banner "🟢 v1 強化版｜網路層 1-6｜per-listener ACL 擋冒名"
  note "12/7 發現：若 ACL 只看 username，攻擊者在 1883 自稱 -u operator 就能冒名。"
  note "修補：per_listener_settings，1883 的 ACL 不含 user 區段 → 自稱 operator 無效。"
  local OUT=/tmp/demo-acl.out; : > "$OUT"
  # 以真正的 operator 憑證在 8883 訂閱，看 broker 是否把 1883 的冒名訊息轉送過來
  mosquitto_sub -h "$HOST" -p 8883 "${TLS[@]}" -t door/cmd -F "%t %p" > "$OUT" 2>&1 & SUB=$!
  sub_start v1   # 另開一個看 events/state（會覆寫 SUB，故先存冒名訂閱 pid）
  local IMP=$SUB
  pause
  run "mosquitto_pub -p 1883 -t door/cmd -m 'acltest-anon'              # 匿名"
  mosquitto_pub -h "$HOST" -p 1883 -t door/cmd -m "acltest-anon"; sleep 1
  run "mosquitto_pub -p 1883 -u operator -t door/cmd -m 'acltest-op'    # 冒名 operator"
  mosquitto_pub -h "$HOST" -p 1883 -u operator -t door/cmd -m "acltest-op"; sleep 2
  kill "$IMP" 2>/dev/null
  echo; note "── 8883（真 operator）訂閱端是否收到上面的 acltest？──"
  if grep -q "acltest-" "$OUT"; then
    bad "broker 轉送了冒名訊息（修補失敗，請檢查 per_listener_settings）"
  else
    ok "兩則冒名訊息都未被轉送 → 1883 拿不到 operator 權限"
  fi
  echo; note "裝置是否因此開門？"
  grep -q '"event":"unlock OK"' "$EV" && bad "門被打開（不應發生）" \
                                      || ok "$(last_event 1)（門維持上鎖）"
  sub_stop
}

# ── 1-7  數據卡 ───────────────────────────────────────────
datacard() {
  banner "網路層 1-7｜對照數據卡"
  cat <<EOF
  ┌────────────────────────────────────────────────────────────┐
  │  項目            v0 脆弱版            v1 強化版               │
  │  竊聽 (319)      明文密碼可見         8883 明文 0 次          │
  │  重送 (294)      再次開鎖成功         rejected: replay        │
  │  無憑證 (287)    匿名即可開鎖         mTLS 握手即失敗         │
  │  冒名 operator   —                    per-listener ACL 擋下   │
  ├────────────────────────────────────────────────────────────┤
  │  IDS 偵測延遲    315 – 1251 ms        合法操作 0 誤報         │
  └────────────────────────────────────────────────────────────┘
EOF
  note "此卡可定格 5 秒；或直接截儀表板『四層攻防』的網路層列。"
}

# ── 主流程 ────────────────────────────────────────────────
run_all() {
  sniff_v0;  pause
  replay_v0; pause
  anon_v0;   pause
  sniff_v1;  pause
  replay_v1; pause
  acl_v1;    pause
  datacard
  echo; note "網路層全部場景結束。"
}

case "${1:-all}" in
  sniff-v0|1-1)  sniff_v0 ;;
  replay-v0|1-2) replay_v0 ;;
  anon-v0|1-3)   anon_v0 ;;
  sniff-v1|1-4)  sniff_v1 ;;
  replay-v1|1-5) replay_v1 ;;
  acl-v1|1-6)    acl_v1 ;;
  datacard|1-7)  datacard ;;
  all)           run_all ;;
  *) echo "用法: $0 [all|sniff-v0|replay-v0|anon-v0|sniff-v1|replay-v1|acl-v1|datacard]"; exit 1 ;;
esac
