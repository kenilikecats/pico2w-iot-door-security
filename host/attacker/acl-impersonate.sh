#!/usr/bin/env bash
# acl-impersonate.sh — broker ACL 冒名 / 偽造測試（在 Kali 執行；僅限自有設備、隔離網段）
#
# 假設：mosquitto 全域 allow_anonymous true、無 password_file、無 per_listener_settings。
#       1883/9001 不驗證 username，而 acl-v1 依 username 給權限 →
#       自稱 operator 即取得 readwrite #。payload 皆為無害標記（裝置只會判為 bad format）。
#
#   I1 匿名        1883 door/cmd        → 預期被擋（基準，= verify-v1 T4）
#   I2 -u operator 1883 door/cmd        → 轉送＝冒名繞過 ACL（會到達裝置）
#   I3 -u operator 1883 ota/offer       → 轉送＝可冒名投遞 OTA（仍需簽章才會被接受）
#   I5 匿名        1883 events/door-01   → ACL 本就允許：偽造裝置事件
#   I6 匿名        1883 ids/alert        → ACL 本就允許：偽造 IDS 告警
#   I7 匿名        1883 lab/results/door → ACL 本就允許：竄改儀表板結果
#
# 用法：PKI=~/pki ./acl-impersonate.sh
set -uo pipefail
PKI="${PKI:-$HOME/pki}"
HOST="${BROKER:-localhost}"
T=(--cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")
OUT=/tmp/acl-impersonate.out

# 以 operator 憑證在 8883 訂閱，觀察 broker 是否轉送上述訊息
mosquitto_sub -h "$HOST" -p 8883 "${T[@]}" \
  -t door/cmd -t ota/offer -t events/door-01 -t ids/alert -t "lab/results/#" \
  -F "%t %p" > "$OUT" 2>&1 &
SUB=$!
trap 'kill $SUB 2>/dev/null' EXIT
sleep 2

pub() { mosquitto_pub -h "$HOST" "$@"; }
echo "== I1 匿名        1883 door/cmd";        pub -p 1883                -t door/cmd        -m "acltest-I1-anon-door";     sleep 1
echo "== I2 -u operator 1883 door/cmd";        pub -p 1883 -u operator    -t door/cmd        -m "acltest-I2-op-door";       sleep 1
echo "== I3 -u operator 1883 ota/offer";       pub -p 1883 -u operator    -t ota/offer       -m "acltest-I3-op-ota";        sleep 1
echo "== I5 匿名        1883 events/door-01";   pub -p 1883                -t events/door-01  -m "acltest-I5-forged-event";  sleep 1
echo "== I6 匿名        1883 ids/alert";        pub -p 1883                -t ids/alert       -m "acltest-I6-forged-alert";  sleep 1
echo "== I7 匿名        1883 lab/results/door"; pub -p 1883                -t lab/results/door -m "acltest-I7-forged-result"; sleep 2

kill $SUB 2>/dev/null; sleep 1
echo
echo "== 8883 訂閱端收到的 acltest（= broker 轉送成功＝可被冒名/偽造）"
for id in I1 I2 I3 I5 I6 I7; do
  if grep -q "acltest-$id-" "$OUT"; then echo "  $id  ❌ 已轉送"; else echo "  $id  ✓ 未轉送（被擋）"; fi
done
echo
echo "== 裝置對 door/cmd 的回應"
grep events/door-01 "$OUT" | grep -v acltest || echo "  （無）"
