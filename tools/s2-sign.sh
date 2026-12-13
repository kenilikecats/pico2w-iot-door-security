#!/usr/bin/env bash
# s2-sign.sh — 在 Kali 以離線保管的 boot 私鑰（~/pki/boot.key）為主韌體簽章，產生 stage-2 標頭
# 用法（Git Bash）：tools/s2-sign.sh <app.bin> [out_hdr.bin]（預設輸出 <app>.s2hdr.bin）
# 燒錄：picotool load stage2_loader.uf2 -f
#       picotool load <app.bin>       -o 0x10020000 -f
#       picotool load <app>.s2hdr.bin -o 0x1001F000 -f
set -euo pipefail
export MSYS_NO_PATHCONV=1
VB="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
VM="${KALI_VM:-kali-linux-2026.3-virtualbox-amd64}"
GU="${KALI_USER:-kali}"; GP="${KALI_PASS:-kali}"
[ $# -ge 1 ] || { echo "用法: $0 <app.bin> [out_hdr.bin]"; exit 1; }
APP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
OUT="${2:-${APP%.bin}.s2hdr.bin}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

gc()  { local sub="$1"; shift; "$VB" guestcontrol "$VM" "$sub" --username "$GU" --password "$GP" "$@"; }
G=/tmp/s2sign
gc run --exe /bin/bash --wait-stdout -- -c "rm -rf $G && mkdir -p $G"
gc copyto --target-directory "$G/" "$(cygpath -w "$APP")" "$(cygpath -w "$ROOT/tools/s2_sign.py")"
gc run --exe /bin/bash --wait-stdout --wait-stderr -- -c \
  "python3 $G/s2_sign.py sign $G/$(basename "$APP") \$HOME/pki/boot.key $G/hdr.bin"
gc copyfrom "$G/hdr.bin" "$(cygpath -w "$OUT")"
gc run --exe /bin/bash --wait-stdout -- -c "rm -rf $G"
echo "已輸出: $OUT"
