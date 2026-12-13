#!/usr/bin/env python3
"""boot-timing.py — 量測 Pico 開機各階段耗時（Windows 主機，讀 USB 序列埠）

以 picotool 重開機為 t=0，記錄序列埠每一行的主機時間，取出各階段第一次出現的時間點：
  banner（韌體 main 開始印字；含 USB 列舉與程式內 sleep 1.5 s）→ WiFi 連上 → MQTT 連上（v1 含 mTLS 握手）
重複 N 次取中位數。v1 另取 loader 驗簽耗時與 TLS 握手時間。
用法：python -I tools/boot-timing.py <COM 埠> <v0|v1> [-n 3] [--secs 40]
"""
import argparse, re, statistics, subprocess, sys, time, glob, os
import serial

MARKS = {
    "banner": r"=== 門禁節點",
    "wifi":   r"\[wifi\] 已連線",
    "mqtt":   r"\[mqtt\] (mTLS 連線成功|已連線 broker)",
}

def picotool():
    return glob.glob(os.path.expandvars(r"%USERPROFILE%\.pico-sdk\picotool\*\picotool\picotool.exe"))[0]

def run_once(port, secs):
    subprocess.run([picotool(), "reboot", "-f"], capture_output=True)
    t0 = time.perf_counter()
    lines, s, buf = [], None, b""
    while time.perf_counter() - t0 < secs:
        try:
            if s is None:
                s = serial.Serial(port, 115200, timeout=0.2)
            buf += s.read(4096)
            while b"\n" in buf:
                l, buf = buf.split(b"\n", 1)
                lines.append((time.perf_counter() - t0, l.decode("utf-8", "replace").strip()))
        except Exception:
            s = None; time.sleep(0.05)
        if any(re.search(MARKS["mqtt"], l) for _, l in lines):
            break
    if s: s.close()
    r = {}
    for k, pat in MARKS.items():
        hit = next((t for t, l in lines if re.search(pat, l)), None)
        r[k] = None if hit is None else round(hit, 2)
    for t, l in lines:
        m = re.search(r"耗時 ([\d.]+) ms", l)
        if m: r["loader_ms"] = float(m.group(1))
        m = re.search(r"TLS 握手 (\d+) ms", l)
        if m: r["tls_ms"] = int(m.group(1))
        m = re.search(r"heap 峰值 (\d+) bytes，目前使用 (\d+)", l)
        if m: r["heap_peak"], r["heap_used"] = int(m.group(1)), int(m.group(2))
    return r

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port"); ap.add_argument("ver")
    ap.add_argument("-n", type=int, default=3); ap.add_argument("--secs", type=float, default=40)
    a = ap.parse_args()
    runs = []
    for i in range(a.n):
        r = run_once(a.port, a.secs)
        runs.append(r)
        print(f"[{a.ver} 第 {i + 1} 次] {r}", flush=True)
        time.sleep(3)
    keys = sorted({k for r in runs for k in r})
    med = {k: statistics.median([r[k] for r in runs if r.get(k) is not None]) for k in keys
           if any(r.get(k) is not None for r in runs)}
    print(f"[{a.ver} 中位數] {med}")

if __name__ == "__main__":
    main()
