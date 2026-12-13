#!/usr/bin/env python3
"""
ids.py — 門禁系統入侵偵測（跑在 broker 主機 Kali，對應 設計.md §5）

以 operator 憑證連 8883 監看 MQTT 行為，偵測攻擊並發佈 ids/alert 到儀表板告警時間線。
偵測訊號來自裝置自己回報的事件與遙測計數器（v1），以及指令速率：

  規則              觸發                                   嚴重度   對應攻擊
  replay            events 出現 "rejected: replay"         high     重送（verify B3/T3）
  forge-burst       10 秒內 ≥3 次 bad HMAC / bad format    medium   偽造/字典（T5、Fuzz）
  lockout           裝置回報 locked out 或計數器跳動        high     暴力破解（T6）
  cmd-flood         5 秒內 door/cmd ≥10 則                  medium   指令洪水
  ns-tamper         events 出現 "anomaly:"                  high     Non-secure 竄改開鎖決策（tzforge）

偵測到 high 事件且啟用保護模式（PROTECT=1）時，以 operator 身分發佈 lock，
令門鎖關閉（受害節點進入保護模式，暫停開鎖）。

用法（在 Kali）：
  PKI=~/pki BROKER=localhost PROTECT=1 python3 ids.py
量測：ids.py 每發一則告警就寫一行到 stdout 與 /tmp/ids-alerts.log（含時間戳），
      供 ids-eval 計算偵測延遲與誤報率。
"""
import json, os, subprocess, sys, threading, time, queue

PKI     = os.path.expanduser(os.environ.get("PKI", "~/pki"))
BROKER  = os.environ.get("BROKER", "localhost")
PORT    = os.environ.get("PORT", "8883")
PROTECT = os.environ.get("PROTECT", "1") == "1"
DEVICE  = "door-01"

TLS = ["--cafile", f"{PKI}/ca.crt", "--cert", f"{PKI}/operator.crt", "--key", f"{PKI}/operator.key"]

# 規則門檻
FORGE_WINDOW, FORGE_MIN = 10.0, 3       # 10 秒內 ≥3 次偽造/格式錯誤
FLOOD_WINDOW, FLOOD_MIN = 5.0, 10       # 5 秒內 ≥10 則 door/cmd
ALERT_COOLDOWN = 5.0                     # 同規則冷卻，避免洗版

q = queue.Queue()

def sub_thread():
    """以 operator 憑證訂閱相關主題，將每則訊息丟進佇列。"""
    cmd = ["mosquitto_sub", "-h", BROKER, "-p", PORT, *TLS,
           "-t", "events/door-01", "-t", "sensor/telemetry", "-t", "door/cmd",
           "-F", "%j"]
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        for line in p.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                m = json.loads(line)
                q.put((m.get("topic", ""), m.get("payload", ""), time.time()))
            except json.JSONDecodeError:
                pass
        time.sleep(2)   # 斷線重連

def publish_alert(rule, severity, detail, src=DEVICE):
    payload = json.dumps({"rule": rule, "severity": severity, "detail": detail,
                          "src": src, "ts": int(time.time())}, ensure_ascii=False)
    subprocess.run(["mosquitto_pub", "-h", BROKER, "-p", PORT, *TLS,
                    "-t", "ids/alert", "-m", payload], check=False)
    line = f"{time.strftime('%H:%M:%S')} [{severity}] {rule}: {detail}"
    print(line, flush=True)
    try:
        with open("/tmp/ids-alerts.log", "a") as f:
            f.write(f"{time.time():.3f} {rule} {severity} {detail}\n")
    except OSError:
        pass

_last_protect = 0.0
def protect():
    """保護模式回應：以 operator 身分發合法 lock 指令關閉門鎖。"""
    global _last_protect
    if not PROTECT:
        return
    now = time.time()
    if now - _last_protect < 10.0:      # 避免重複關鎖洗版
        return
    _last_protect = now
    door_cmd = os.environ.get("DOOR_CMD",
                              os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                           "..", "operator", "door-cmd.sh"))
    if not os.path.exists(door_cmd):
        publish_alert("protect", "info", "保護模式觸發，但找不到 door-cmd.sh，未能自動關鎖")
        return
    subprocess.run(["bash", door_cmd, "lock"], check=False,
                   env={**os.environ, "PKI": PKI, "BROKER": BROKER})
    publish_alert("protect", "info", "保護模式：已發出關鎖指令")

def main():
    threading.Thread(target=sub_thread, daemon=True).start()
    forge_times, flood_times = [], []
    last_alert = {}
    last_counters = {}

    def fire(rule, severity, detail):
        now = time.time()
        if now - last_alert.get(rule, 0) < ALERT_COOLDOWN:
            return
        last_alert[rule] = now
        publish_alert(rule, severity, detail)
        if severity == "high":
            protect()

    print(f"[ids] 啟動；broker={BROKER}:{PORT} 保護模式={'開' if PROTECT else '關'}", flush=True)
    while True:
        try:
            topic, payload, ts = q.get(timeout=1.0)
        except queue.Empty:
            continue

        if topic == "door/cmd":
            flood_times.append(ts)
            flood_times[:] = [t for t in flood_times if ts - t <= FLOOD_WINDOW]
            if len(flood_times) >= FLOOD_MIN:
                fire("cmd-flood", "medium", f"{FLOOD_WINDOW:.0f} 秒內 {len(flood_times)} 則 door/cmd")
            continue

        try:
            j = json.loads(payload)
        except (json.JSONDecodeError, TypeError):
            continue

        if topic == "events/door-01":
            ev = j.get("event", "")
            if ev.startswith("anomaly:"):          # 須先判斷：事件文字內含 NS 回報的結果字串
                fire("ns-tamper", "high", "Non-secure 回報與 Secure 驗證不一致（業務邏輯疑遭竄改），門鎖未採信")
            elif "replay" in ev:
                fire("replay", "high", "偵測到重送：收到已用過計數器的指令")
            elif "bad HMAC" in ev or "bad format" in ev:
                forge_times.append(ts)
                forge_times[:] = [t for t in forge_times if ts - t <= FORGE_WINDOW]
                if len(forge_times) >= FORGE_MIN:
                    fire("forge-burst", "medium",
                         f"{FORGE_WINDOW:.0f} 秒內 {len(forge_times)} 次未授權指令（偽造/字典）")
            elif "locked out" in ev:
                fire("lockout", "high", "裝置因連續失敗進入鎖定（暴力破解跡象）")

        elif topic == "sensor/telemetry":
            for key, label in (("n_bad_mac", "HMAC 錯誤"), ("n_replay", "重送"),
                               ("n_locked_out", "鎖定")):
                cur = j.get(key)
                if cur is None:
                    continue
                prev = last_counters.get(key)
                last_counters[key] = cur
                if prev is not None and cur > prev:
                    sev = "high" if key == "n_locked_out" else "medium"
                    fire(f"counter-{key}", sev, f"遙測計數器 {label} 由 {prev} 增至 {cur}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[ids] 停止", flush=True)
