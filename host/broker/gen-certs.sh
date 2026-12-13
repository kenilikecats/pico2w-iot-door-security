#!/usr/bin/env bash
# 產生 v1 mTLS 所需的測試 PKI（在 Kali 內執行）
#   CA            → 簽發下列憑證，Pico 與 broker 都以它驗證對方
#   broker        → CN/SAN = broker.lab（不綁 IP：熱點換網段不必重簽）
#   door-01       → 裝置用戶端憑證（CN 即 MQTT 身分）
#   operator      → 儀表板 / 管理工具用戶端憑證
# 全部 ECDSA P-256 + SHA-256（Pico 的 mbedTLS 運算成本遠低於 RSA）
#
# 用法：gen-certs.sh <輸出目錄> [有效天數，預設 825]
# 私鑰只存在輸出目錄；專案端放 keys/（已 gitignore），絕不進版控。
set -euo pipefail
OUT="${1:?用法: gen-certs.sh <輸出目錄> [天數]}"; DAYS="${2:-825}"
mkdir -p "$OUT"; cd "$OUT"; umask 077

key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }

if [ ! -f ca.key ]; then
  key ca
  openssl req -x509 -new -key ca.key -sha256 -days "$DAYS" -subj "/O=pico-2w-lab/CN=pico-2w-lab CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
  echo "[CA] 已建立"
else
  echo "[CA] 沿用既有 ca.key"
fi

# issue <名稱> <CN> <extendedKeyUsage> [subjectAltName]
issue() {
  local n="$1" cn="$2" eku="$3" san="${4:-}"
  key "$n"
  openssl req -new -key "$n.key" -subj "/O=pico-2w-lab/CN=$cn" -out "$n.csr"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$eku"
    [ -n "$san" ] && echo "subjectAltName=$san"
  } > "$n.ext"
  openssl x509 -req -in "$n.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$n.ext" -out "$n.crt" 2>/dev/null
  rm -f "$n.csr" "$n.ext"
  openssl verify -CAfile ca.crt "$n.crt"
}

issue broker   broker.lab serverAuth "DNS:broker.lab,DNS:localhost,IP:127.0.0.1"
issue door-01  door-01    clientAuth
issue operator operator   clientAuth

chmod 600 *.key; chmod 644 *.crt
echo "--- 產出 ---"; ls -l
