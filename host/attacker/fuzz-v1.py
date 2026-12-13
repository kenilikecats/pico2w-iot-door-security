#!/usr/bin/env python3
"""fuzz-v1.py — 對 v1 門禁節點的 door/cmd 做實機 Fuzz（在 Kali 執行；僅限自有設備、隔離網段）

威脅情境：攻擊者已能把訊息送到 door/cmd（例如取得 operator 傳輸憑證），但沒有裝置 HMAC 金鑰。
目標：驗證 Non-secure 指令解析器（CWE-20）在實機上面對異常輸入時
  (1) 不會誤開鎖、(2) 不會當機或重開、(3) 每則輸入都被明確拒絕、(4) 之後仍正常服務。

案例：結構異常（前綴/分隔/計數器/HMAC 欄位）、長度（到 64 KB）、編碼/注入字串、二進位、
      以合法指令為種子的隨機突變（固定亂數種子，可重現）。
失敗鎖定（5 次）期間解析器不會執行，故每 4 個案例插入 1 則合法 lock 把失敗次數歸零。
對帳：每則案例等待裝置事件；另以遙測計數器（bad_format/bad_mac/ok）前後差核對。

用法：fuzz-v1.py [--seed N] [--mutations N] [--out 結果.json]
"""
import argparse, hashlib, hmac, json, os, random, ssl, sys, threading, time
import paho.mqtt.client as mqtt

PKI = os.environ.get("PKI", os.path.expanduser("~/pki"))
DEV = "door-01"
CTR_FILE = os.path.expanduser(f"~/.{DEV}.ctr")
KEY = bytes.fromhex(open(f"{PKI}/{DEV}.hmac.hex").read().strip().replace(" ", ""))

def sign(cmd, ctr):
    return hmac.new(KEY, f"{DEV}|{cmd}|{ctr}".encode(), hashlib.sha256).hexdigest()

def next_ctr():
    c = int(open(CTR_FILE).read().strip() or 0) + 1 if os.path.exists(CTR_FILE) else 1
    open(CTR_FILE, "w").write(str(c))
    return c

def cases(seed, n_mut):
    H = "ab" * 32                      # 格式正確但無效的 HMAC
    c = []
    add = lambda cat, p: c.append((cat, p if isinstance(p, bytes) else p.encode()))
    # 結構
    for p in ["", " ", "unlock", "lock", "unlock ", "lock ", "open", "unlock 0000",
              f"UNLOCK 1 {H}", f"Unlock 1 {H}", f"unlock\t1 {H}", f" unlock 1 {H}", f"unlock  1 {H}",
              f"unlock 1  {H}", f"unlock 1 {H} ", f"unlock 1 {H}\n", f"unlock 1 {H}\r\n", f"unlock1 {H}",
              f"unlock 1{H}", f"lockunlock 1 {H}", f"unlock 1 {H} extra"]:
        add("structure", p)
    add("structure", f"unlock 1 {H}\x00".encode()); add("structure", f"unlock 1\x00{H}".encode())
    # 計數器
    for ctr in ["0", "00001", "-1", "+1", "1e3", "0x10", "1.5", "4294967296", "18446744073709551616",
                "99999999999999999999", " 1", "1 1", "٣", "１"]:
        add("counter", f"unlock {ctr} {H}")
    # HMAC 欄位
    for tag in [H[:63], H + "a", H.upper(), "g" * 64, "0" * 64 + " ", "ab " * 21 + "a", "", "-" * 64,
                ("%02x" % 0) * 31 + "zz"]:
        add("hmac", f"unlock 1 {tag}")
    add("hmac-valid-format", f"unlock 4294967295 {H}")   # 格式完全合法 → 應 bad HMAC
    add("hmac-valid-format", f"lock 1 {'0' * 64}")
    # 長度
    for n in [95, 96, 97, 128, 256, 1024, 4096, 16384, 65536]:
        add("length", "A" * n)
    add("length", f"unlock 1 {H}" + "a" * 1000)
    # 編碼 / 注入
    for p in ["%s%s%s%s%n", "%x" * 40, "'; DROP TABLE users;--", "../../../../etc/passwd",
              '{"cmd":"unlock","ctr":1}', "<script>alert(1)</script>", "開鎖 1 " + H, "unlock 1 " + "é" * 32,
              "$(reboot)", "`id`"]:
        add("injection", p)
    # 二進位
    rnd = random.Random(seed)
    add("binary", bytes(64)); add("binary", b"\xff" * 64); add("binary", bytes(range(256)))
    for _ in range(5):
        add("binary", bytes(rnd.getrandbits(8) for _ in range(rnd.randint(1, 200))))
    # 突變：以「合法格式」字串為種子（計數器取極大值，突變後也不可能是新的有效指令）
    base = f"unlock 4000000000 {sign('unlock', 4000000000)}".encode()
    for _ in range(n_mut):
        b = bytearray(base)
        for _ in range(rnd.randint(1, 4)):
            op, i = rnd.choice(["flip", "ins", "del", "dup", "byte"]), rnd.randrange(len(b))
            if op == "flip":   b[i] ^= 1 << rnd.randrange(8)
            elif op == "ins":  b.insert(i, rnd.getrandbits(8))
            elif op == "del" and len(b) > 1: del b[i]
            elif op == "dup":  b[i:i] = b[i:i + rnd.randint(1, 8)]
            else:              b[i] = rnd.choice(b" 0123456789abcdefABCDEFul\x00\xff")
        if bytes(b) != base:
            c.append(("mutation", bytes(b)))
    return c

class Dev:
    def __init__(self):
        self.ev, self.tel, self.lock = [], [], threading.Condition()
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="fuzz-v1")
        self.c.tls_set(ca_certs=f"{PKI}/ca.crt", certfile=f"{PKI}/operator.crt", keyfile=f"{PKI}/operator.key")
        self.c.tls_insecure_set(True)    # broker 憑證主機名為 broker.lab，本機以 localhost 連線
        self.c.on_message = self.on_msg
        self.c.connect("localhost", 8883)
        self.c.subscribe([(f"events/{DEV}", 1), ("sensor/telemetry", 0)])
        self.c.loop_start()
    def on_msg(self, c, u, m):
        with self.lock:
            j = json.loads(m.payload)
            (self.ev if m.topic.startswith("events/") else self.tel).append((time.time(), j))
            self.lock.notify_all()
    def send(self, payload, timeout=4.0):
        with self.lock:
            n = len(self.ev)
        self.c.publish("door/cmd", payload, qos=1).wait_for_publish()
        t0 = time.time()
        with self.lock:
            self.lock.wait_for(lambda: len(self.ev) > n, timeout)
            return (self.ev[n][1]["event"], self.ev[n][0] - t0) if len(self.ev) > n else (None, None)
    def telemetry(self, after):
        with self.lock:
            self.lock.wait_for(lambda: any(t > after for t, _ in self.tel), 12)
            return [j for t, j in self.tel if t > after][-1]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261123)
    ap.add_argument("--mutations", type=int, default=60)
    ap.add_argument("--out", default="/tmp/fuzz-v1.json")
    a = ap.parse_args()
    cs = cases(a.seed, a.mutations)
    d = Dev(); time.sleep(1)

    t_start = time.time()
    tel0 = d.telemetry(t_start)
    print(f"案例 {len(cs)} 個；起始遙測 seq={tel0['seq']} ok={tel0['ok']} bad_format={tel0['bad_format']} bad_mac={tel0['bad_mac']}")

    res, valid = [], 0
    for i, (cat, p) in enumerate(cs):
        if i and i % 4 == 0:
            ctr = next_ctr()
            ev, _ = d.send(f"lock {ctr} {sign('lock', ctr)}")
            valid += 1
            if ev != "lock OK":
                print(f"  ⚠ 歸零用合法指令回應異常：{ev}")
        ev, dt = d.send(p)
        res.append({"cat": cat, "len": len(p), "payload": p[:120].hex(), "event": ev, "ms": None if dt is None else round(dt * 1000)})
        mark = "✗" if ev in (None, "unlock OK", "lock OK") or (ev or "").startswith("device online") else " "
        if mark == "✗" or i % 20 == 0:
            print(f"  [{i:3d}] {mark} {cat:17s} len={len(p):5d} → {ev}")

    ctr = next_ctr()
    ev_after, _ = d.send(f"unlock {ctr} {sign('unlock', ctr)}"); valid += 1
    ctr = next_ctr()
    d.send(f"lock {ctr} {sign('lock', ctr)}"); valid += 1
    t_end = time.time()
    tel1 = d.telemetry(t_end)

    from collections import Counter
    by_ev = Counter(r["event"] for r in res)
    by_cat = {}
    for r in res:
        by_cat.setdefault(r["cat"], Counter())[r["event"]] += 1
    reboot = any("device online" in (j.get("event") or "") for t, j in d.ev if t >= t_start)
    seq_gap = tel1["seq"] - tel0["seq"]
    lat = sorted(r["ms"] for r in res if r["ms"] is not None)
    summary = {
        "cases": len(cs), "valid_interleaved": valid, "duration_s": round(t_end - t_start, 1),
        "events": dict(by_ev), "by_category": {k: dict(v) for k, v in by_cat.items()},
        "unlock_from_fuzz": sum(1 for r in res if r["event"] in ("unlock OK", "lock OK")),
        "no_response": sum(1 for r in res if r["event"] is None),
        "reboot_detected": reboot, "telemetry_seq_delta": seq_gap,
        "telemetry_delta": {k: tel1[k] - tel0[k] for k in ("ok", "bad_format", "bad_mac", "replay", "locked_out")},
        "reject_latency_ms": {"min": lat[0], "median": lat[len(lat) // 2], "max": lat[-1]} if lat else None,
        "after_fuzz_unlock": ev_after,
    }
    json.dump({"summary": summary, "results": res}, open(a.out, "w"), ensure_ascii=False, indent=1)
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    ok = (summary["unlock_from_fuzz"] == 0 and summary["no_response"] == 0 and not reboot
          and ev_after == "unlock OK"
          and summary["telemetry_delta"]["bad_format"] + summary["telemetry_delta"]["bad_mac"] == len(cs))
    print("\n結論：", "✓ 全部通過" if ok else "✗ 有異常，見上方")
    d.c.loop_stop()

if __name__ == "__main__":
    main()
