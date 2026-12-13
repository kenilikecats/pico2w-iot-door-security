#!/usr/bin/env bash
# ota-push.sh — 合法 OTA 更新（以 OTA 私鑰簽章，operator 憑證投遞）
#   簽章內容：ECDSA-P256 over sha256("ota|<version>|<映像 sha256hex>")
# 用法：ota-push.sh <version> [映像檔；預設隨機 1KB]
set -euo pipefail
PKI="${PKI:-$HOME/pki}"; H="${BROKER:-localhost}"
VER="${1:?用法: ota-push.sh <version> [映像檔]}"; IMG="${2:-}"
TLS=(-h "$H" -p 8883 --cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")

tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
if [ -n "$IMG" ]; then cp "$IMG" "$tmp"; else head -c 1024 /dev/urandom > "$tmp"; fi
size=$(stat -c%s "$tmp")
sha=$(sha256sum "$tmp" | cut -d' ' -f1)
sig=$(printf 'ota|%s|%s' "$VER" "$sha" | openssl dgst -sha256 -sign "$PKI/ota.key" | xxd -p | tr -d '\n')

mosquitto_pub "${TLS[@]}" -t ota/offer -m "version=$VER size=$size sha256=$sha sig=$sig"
mosquitto_pub "${TLS[@]}" -t ota/data -f "$tmp"
echo "已推送合法 OTA v$VER（size=$size, sha=${sha:0:8}…）"
