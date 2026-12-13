#!/usr/bin/env bash
# 在 Kali VM 內編譯 Pico 專案，並把 .uf2 複製回 Windows 的 <專案>/build/
# 原因：Windows Smart App Control 會封鎖 Pico SDK 的 pioasm.exe（無簽章），改在 Linux 編譯。
#
# 用法（Git Bash）:  tools/kali-build.sh <專案資料夾> [PICO_BOARD，預設 pico2_w] [其他 cmake 參數…]
# 例：              tools/kali-build.sh firmware/v0
#                    tools/kali-build.sh firmware/v1 pico2_w -DTZ_FAULT_TEST=ON
# 前提：Kali VM 已開機（可 headless），且已執行過 SDK 環境建置。
set -euo pipefail
export MSYS_NO_PATHCONV=1

VB="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
VM="${KALI_VM:-kali-linux-2026.3-virtualbox-amd64}"
GU="${KALI_USER:-kali}"; GP="${KALI_PASS:-kali}"

[ $# -ge 1 ] || { echo "用法: $0 <專案資料夾> [PICO_BOARD]"; exit 1; }
SRC="$(cd "$1" && pwd)"; NAME="$(basename "$SRC")"; BOARD="${2:-pico2_w}"; EXTRA="${*:3}"
GDIR="/home/$GU/build/$NAME"

gc()  { local sub="$1"; shift; "$VB" guestcontrol "$VM" "$sub" --username "$GU" --password "$GP" "$@"; }
run() { gc run --exe /bin/bash --wait-stdout --wait-stderr -- -c "$1"; }

# 1. 打包原始碼（排除 build/ 與 .vscode/），送進 VM
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
# 專案 + 同層 common/（若存在），讓 ../common/*.c 於 VM 內解析得到
PARENT="$(dirname "$SRC")"
TARARGS=(--exclude="$NAME/build" --exclude="$NAME/.vscode" "$NAME")
[ -d "$PARENT/common" ] && TARARGS+=("common")
tar -C "$PARENT" -cf "$STAGE/src.tar" "${TARARGS[@]}"
run "rm -rf '$GDIR' && mkdir -p /home/$GU/build"
gc copyto --target-directory "/home/$GU/build/" "$(cygpath -w "$STAGE/src.tar")"
run "cd /home/$GU/build && tar -xf src.tar && rm src.tar"

# 2. 在 VM 內編譯
echo ">> 編譯 $NAME (PICO_BOARD=$BOARD $EXTRA)"
run "export PICO_SDK_PATH=\$HOME/pico/pico-sdk picotool_DIR=\$HOME/pico/picotool-install/picotool \
         PICO_TOOLCHAIN_PATH=\$HOME/pico/toolchain/15_2_Rel1 PATH=\$HOME/pico/toolchain/15_2_Rel1/bin:\$PATH && \
  cmake -G Ninja -S '$GDIR' -B '$GDIR/_kbuild' -DPICO_BOARD=$BOARD $EXTRA > '$GDIR/_cmake.log' 2>&1 || { tail -30 '$GDIR/_cmake.log'; exit 1; } && \
  ninja -C '$GDIR/_kbuild' 2>&1 | tail -3"

# 3. 把 .uf2 複製回 Windows
mkdir -p "$SRC/build"
# .bin 供燒到 flash 偏移位置用（stage-2 loader 後方的主韌體：picotool load x.bin -o <位址>）
for f in $(run "ls '$GDIR/_kbuild'/*.uf2 '$GDIR/_kbuild'/*.bin 2>/dev/null" | tr -d '\r'); do
  gc copyfrom "$f" "$(cygpath -w "$SRC/build/$(basename "$f")")"
  echo ">> 已輸出: $SRC/build/$(basename "$f")"
done
