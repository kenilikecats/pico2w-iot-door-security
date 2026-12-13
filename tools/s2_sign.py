#!/usr/bin/env python3
"""s2_sign.py — 為主韌體 .bin 產生 stage-2 簽章標頭（格式見 firmware/stage2/s2_layout.h）

用法：
  s2_sign.py sign  <app.bin> <boot.key> <out_hdr.bin>     以私鑰簽章（在 Kali，私鑰離線保管處執行）
  s2_sign.py forge <app.bin> <out_hdr.bin>                攻擊者：雜湊正確、但用自己隨機產生的金鑰簽章
簽章 = ECDSA-P256(SHA-256(app.bin))，由 openssl 產生 DER 格式。
"""
import hashlib, os, struct, subprocess, sys, tempfile

MAGIC, HDR_VER, SIG_MAX, WINDOW = 0x44483253, 1, 80, 0x100000

def build(app_path, key_path, out_path):
    app = open(app_path, "rb").read()
    if not 0 < len(app) <= WINDOW:
        sys.exit(f"主韌體大小 {len(app)} 超出視窗 {WINDOW}")
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path, app_path],
                         capture_output=True, check=True).stdout
    if len(sig) > SIG_MAX:
        sys.exit("簽章過長")
    hdr = struct.pack("<IIII", MAGIC, HDR_VER, len(app), len(sig)) + hashlib.sha256(app).digest()
    hdr += sig.ljust(SIG_MAX, b"\xff")
    open(out_path, "wb").write(hdr.ljust(4096, b"\xff"))   # 1 個 sector
    print(f"已產生 {out_path}：app {len(app)} bytes，sha256 {hashlib.sha256(app).hexdigest()[:16]}…，簽章 {len(sig)} bytes")

if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "sign":
        build(sys.argv[2], sys.argv[3], sys.argv[4])
    elif len(sys.argv) == 4 and sys.argv[1] == "forge":
        with tempfile.TemporaryDirectory() as d:
            k = os.path.join(d, "attacker.key")
            subprocess.run(["openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", k], check=True)
            build(sys.argv[2], k, sys.argv[3])
    else:
        sys.exit(__doc__)
