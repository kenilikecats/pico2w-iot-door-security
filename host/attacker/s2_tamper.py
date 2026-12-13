#!/usr/bin/env python3
"""s2_tamper.py — 竄改韌體映像 1 個 byte（等效 Secure Boot 測試用；僅限自有設備）

在 .bin 中找開機標語的版本字串，把其中 1 個 byte 改掉（預設 'v1' → 'v9'，'v0' → 'v9'），
讓「竄改後的韌體是否被執行」可以直接從序列埠看出來。
用法：s2_tamper.py <in.bin> <out.bin> [標記字串，預設自動找 v1/v0 標語]
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
d = bytearray(open(src, "rb").read())
marks = [sys.argv[3].encode()] if len(sys.argv) > 3 else ["門禁節點 v1".encode(), "門禁節點 v0".encode()]
for m in marks:
    i = d.find(m)
    if i >= 0:
        pos = i + len(m) - 1            # 版本數字那個 byte
        old = d[pos]
        d[pos] = ord("9")
        open(dst, "wb").write(d)
        print(f"已竄改 offset 0x{pos:x}：0x{old:02x} '{chr(old)}' → 0x39 '9'（其餘 {len(d) - 1} bytes 不變）")
        break
else:
    sys.exit("找不到標記字串")
