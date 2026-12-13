#!/usr/bin/env bash
# deploy.sh — 把本資料夾的 broker 設定與 ACL 部署到 Kali 的 mosquitto，並重啟
#   conf.d：00-global.conf、v0-lab.conf、v1-mtls.conf、dashboard-ws.conf
#   ACL   ：acl-8883、acl-1883、acl-9001（放 /etc/mosquitto/certs/）
# 移除已被取代的舊檔：conf.d/v1-acl.conf、certs/acl-v1
#
# 用法（在 Kali，於本資料夾）：sudo ./deploy.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF=/etc/mosquitto/conf.d
CERT=/etc/mosquitto/certs

install -m 644 "$HERE/00-global.conf"    "$CONF/00-global.conf"
install -m 644 "$HERE/v0-lab.conf"       "$CONF/v0-lab.conf"
install -m 644 "$HERE/v1-mtls.conf"      "$CONF/v1-mtls.conf"
install -m 644 "$HERE/dashboard-ws.conf" "$CONF/dashboard-ws.conf"
rm -f "$CONF/v1-acl.conf"                     # 全域 acl_file 已由 per-listener 取代

install -m 644 "$HERE/acl-8883" "$CERT/acl-8883"
install -m 644 "$HERE/acl-1883" "$CERT/acl-1883"
install -m 644 "$HERE/acl-9001" "$CERT/acl-9001"
rm -f "$CERT/acl-v1"                           # 已拆成三個 per-listener ACL

systemctl restart mosquitto
sleep 1
systemctl is-active mosquitto && echo "mosquitto 已重啟" || { journalctl -u mosquitto -n 20 --no-pager; exit 1; }
