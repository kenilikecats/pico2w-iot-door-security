#!/usr/bin/env python3
"""latency.py — 量測門鎖指令端到端延遲（在 Kali 執行），v0 / v1 防禦開銷對照

以同一個常駐 MQTT 用戶端（operator 憑證，8883）發佈 door/cmd，量測「發佈 → 收到裝置事件」的往返時間。
v0 以 1883 匿名訂閱 door/cmd，operator 經 8883 發佈的指令同樣會送達 v0，兩版走同一條路徑：
  v0：明文指令 "unlock 0000" / "lock"
  v1：HMAC 簽章指令 "<unlock|lock> <計數器> <HMAC>"（裝置端經 mTLS、TrustZone 閘道驗簽）
用法：latency.py v0|v1 [-n 30]
"""
import argparse, hashlib, hmac, json, os, statistics, threading, time
import paho.mqtt.client as mqtt

PKI = os.environ.get("PKI", os.path.expanduser("~/pki"))
DEV = "door-01"
CTR_FILE = os.path.expanduser(f"~/.{DEV}.ctr")

def v1_cmd(cmd):
    key = bytes.fromhex(open(f"{PKI}/{DEV}.hmac.hex").read().strip().replace(" ", ""))
    c = int(open(CTR_FILE).read().strip() or 0) + 1 if os.path.exists(CTR_FILE) else 1
    open(CTR_FILE, "w").write(str(c))
    return f"{cmd} {c} {hmac.new(key, f'{DEV}|{cmd}|{c}'.encode(), hashlib.sha256).hexdigest()}"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ver", choices=["v0", "v1"])
    ap.add_argument("-n", type=int, default=30)
    a = ap.parse_args()

    ev, cv = [], threading.Condition()
    def on_msg(c, u, m):
        with cv:
            ev.append((time.perf_counter(), json.loads(m.payload).get("event", "")))
            cv.notify_all()
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"latency-{a.ver}")
    c.tls_set(ca_certs=f"{PKI}/ca.crt", certfile=f"{PKI}/operator.crt", keyfile=f"{PKI}/operator.key")
    c.tls_insecure_set(True)
    c.on_message = on_msg
    c.connect("localhost", 8883)
    c.subscribe(f"events/{DEV}", 1)
    c.loop_start(); time.sleep(1.5)

    lat, bad = [], []
    for i in range(a.n):
        cmd = "unlock" if i % 2 == 0 else "lock"
        payload = (f"unlock 0000" if cmd == "unlock" else "lock") if a.ver == "v0" else v1_cmd(cmd)
        with cv:
            n = len(ev)
        t0 = time.perf_counter()
        c.publish("door/cmd", payload, qos=1)
        with cv:
            cv.wait_for(lambda: len(ev) > n, 5)
            got = ev[n] if len(ev) > n else None
        if got and ("OK" in got[1] or got[1] == "lock"):
            lat.append((got[0] - t0) * 1000)
        else:
            bad.append(got[1] if got else None)
        time.sleep(0.6)
    c.loop_stop()

    s = sorted(lat)
    q = lambda p: s[min(len(s) - 1, int(p * len(s)))]
    out = {"ver": a.ver, "n": a.n, "ok": len(lat), "failed": bad,
           "ms": {"min": round(s[0], 1), "median": round(statistics.median(s), 1), "mean": round(statistics.mean(s), 1),
                  "p90": round(q(0.9), 1), "max": round(s[-1], 1), "stdev": round(statistics.stdev(s), 1)}}
    print(json.dumps(out, ensure_ascii=False))

if __name__ == "__main__":
    main()
