#!/usr/bin/env bash
# ota-attack.sh — OTA 攻擊（僅限自有設備、隔離網段）
# 威脅模型：攻擊者已取得「OTA 投遞用的發佈憑證」(operator)，但沒有離線保管的
#           OTA 簽章私鑰。用以隔離「簽章 OTA」這道防禦（與 broker ACL 分開驗證）。
#   unsigned   有效映像與雜湊，但簽章無效（全 0）          → v1 應拒：bad signature
#   tampered   簽章對應原映像，實際送出竄改後的不同映像    → v1 應拒：hash mismatch
#   downgrade  合法簽章但版本 ≤ 目前（重放舊版更新）        → v1 應拒：downgrade
# 用法：ota-attack.sh unsigned|tampered|downgrade <version>
set -uo pipefail
PKI="${PKI:-$HOME/pki}"; H="${BROKER:-localhost}"
MODE="${1:?用法: ota-attack.sh unsigned|tampered|downgrade <version>}"; VER="${2:?需指定 version}"
# 以被攻破的投遞憑證發佈（有傳輸權限，但無 OTA 簽章私鑰）
TLS=(-h "$H" -p 8883 --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")

tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
head -c 1024 /dev/urandom > "$tmp"
size=$(stat -c%s "$tmp"); sha=$(sha256sum "$tmp" | cut -d' ' -f1)

case "$MODE" in
  unsigned)
    sig=$(printf '%0142d' 0) ;;                                   # 71 bytes 全 0（無效 DER）
  tampered)
    sig=$(printf 'ota|%s|%s' "$VER" "$sha" | openssl dgst -sha256 -sign "$PKI/ota.key" | xxd -p | tr -d '\n')
    head -c 1024 /dev/urandom > "$tmp" ;;                          # 簽章後才竄改映像 → 雜湊不符
  downgrade)
    sig=$(printf 'ota|%s|%s' "$VER" "$sha" | openssl dgst -sha256 -sign "$PKI/ota.key" | xxd -p | tr -d '\n') ;;
  *) echo "未知模式：$MODE"; exit 1 ;;
esac

mosquitto_pub "${TLS[@]}" -t ota/offer -m "version=$VER size=$size sha256=$sha sig=$sig"
mosquitto_pub "${TLS[@]}" -t ota/data -f "$tmp"
echo "已送出 OTA 攻擊：$MODE（v$VER）"
