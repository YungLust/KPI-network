#!/usr/bin/env python3
"""ЛР6. Комплексний аналіз проєкту ЛР1: Docker SDK + Zabbix + власний PCAP.

  lab6.py zabbix --delay 10s   задати інтервал веб-сценарію Zabbix (ЛР3)
  lab6.py check                перевірка готовності стенда
  lab6.py run                  захоплення трафіку + штатна робота + 3 досліди + аналіз
  lab6.py analyze              повторний аналіз вже записаного PCAP (без нових дослідів)
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import docker
import requests

PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
SERVICES = ["proxy", "app", "db"]
TITLES = {"proxy": "Збій проксі", "app": "Збій застосунку", "db": "Збій БД"}
FILTER = "tcp port 8080 or tcp port 80 or tcp port 8000 or tcp port 6379"
HERE = os.path.dirname(os.path.abspath(__file__))


def hms(t):
    return datetime.fromtimestamp(t).strftime("%H:%M:%S")


def log(msg):
    print(f"[{hms(time.time())}] {msg}", flush=True)


# ---------------- Docker SDK ----------------
def containers(client, project, service=None):
    found = client.containers.list(all=True, filters={"label": f"{PROJECT_LABEL}={project}"})
    if service:
        found = [c for c in found if c.labels.get(SERVICE_LABEL) == service]
    return sorted(found, key=lambda c: c.name)


def sdk_state(client, project, service):
    out = []
    for c in containers(client, project, service):
        c.reload()
        st = c.attrs["State"]
        out.append({"name": c.name, "status": c.status, "exit_code": st.get("ExitCode"),
                    "health": (st.get("Health") or {}).get("Status")})
    return out


def fmt_state(states):
    parts = []
    for s in states:
        x = f"{s['name']}: {s['status']}"
        if s["status"] != "running":
            x += f" (код {s['exit_code']})"
        elif s["health"]:
            x += f" ({s['health']})"
        parts.append(x)
    return "; ".join(parts)


def capture_interfaces(client, project):
    """lo + bridge-інтерфейси мереж проєкту ЛР1 на хості."""
    ifaces = {"lo": "клієнт -> порт проксі на хості"}
    nets = {}
    for c in containers(client, project):
        for name in c.attrs["NetworkSettings"]["Networks"]:
            nets[name] = c.labels.get(SERVICE_LABEL)
    for name in sorted(nets):
        if name in ("bridge", "host", "none"):
            continue
        n = client.networks.get(name)
        br = (n.attrs.get("Options") or {}).get("com.docker.network.bridge.name") or "br-" + n.id[:12]
        ifaces[br] = f"мережа {name}"
    return ifaces


# ---------------- HTTP ----------------
def probe(url, marker, timeout=30):
    u = f"{url}{'&' if '?' in url else '?'}lab6={marker}"
    t0 = time.time()
    res = {"marker": marker, "url": u, "t": t0, "status": None, "visits": None, "error": None}
    try:
        r = requests.get(u, headers={"User-Agent": "lab6-check"}, timeout=timeout)
        m = re.search(r"Visits:\s*(\d+)", r.text)
        res.update(status=r.status_code, visits=int(m.group(1)) if m else None)
    except requests.exceptions.Timeout:
        res["error"] = "timeout"
    except requests.exceptions.ConnectionError as e:
        res["error"] = "Connection refused" if "refused" in str(e).lower() else "ConnectionError"
    except requests.exceptions.RequestException as e:
        res["error"] = type(e).__name__
    res["dur"] = round(time.time() - t0, 3)
    return res


def fmt_probe(p):
    if p["status"] is None:
        return f"{p['error']} ({p['dur']} с)"
    v = f", Visits {p['visits']}" if p["visits"] is not None else ""
    return f"HTTP {p['status']}{v}, {p['dur'] * 1000:.0f} мс"


def wait_recovered(url, prefix, timeout=120):
    """Успіх = HTTP 200 і лічильник Visits зростає між двома запитами поспіль (є операція з БД)."""
    end, n, prev, probes = time.time() + timeout, 0, None, []
    while time.time() < end:
        n += 1
        p = probe(url, f"{prefix}-{n}")
        probes.append(p)
        if p["status"] == 200 and p["visits"] is not None:
            if prev is not None and p["visits"] > prev:
                p["confirmed"] = True
                return True, probes
            prev = p["visits"]
        else:
            prev = None
        time.sleep(3)
    return False, probes


# ---------------- Zabbix ----------------
class Zbx:
    def __init__(self, url, password):
        self.url, self.token, self.n = url, None, 0
        self.token = self.call("user.login", {"username": "Admin", "password": password}, auth=False)

    def call(self, method, params=None, auth=True):
        self.n += 1
        body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params if params is not None else {},
                           "id": self.n}).encode()
        h = {"Content-Type": "application/json-rpc"}
        if auth and self.token:
            h["Authorization"] = "Bearer " + self.token
        with urllib.request.urlopen(urllib.request.Request(self.url, body, h), timeout=30) as r:
            data = json.load(r)
        if "error" in data:
            raise RuntimeError(f"{method}: {data['error']['message']} {data['error'].get('data', '')}")
        return data["result"]


def zbx_connect(args):
    pw = None
    with open(os.path.join(os.path.expanduser(args.lab3), ".env"), encoding="utf-8") as f:
        for line in f:
            if line.startswith("ZBX_ADMIN_PASSWORD="):
                pw = line.strip().split("=", 1)[1]
    if not pw:
        raise RuntimeError("не знайдено ZBX_ADMIN_PASSWORD у .env проєкту lab3")
    return Zbx(args.zbx_url, pw)


def zbx_polls(z, t_from, t_to):
    """Опитування веб-сценарію lr1 app за період: [{t, rspcode, fail, error}]."""
    host = z.call("host.get", {"filter": {"host": ["lr1-app"]}, "output": ["hostid"]})[0]["hostid"]
    items = z.call("item.get", {"hostids": host, "webitems": True, "search": {"key_": "web.test"},
                                "output": ["itemid", "key_", "value_type"]})
    names = {"web.test.rspcode": "rspcode", "web.test.fail": "fail", "web.test.error": "error"}
    polls = {}
    for it in items:
        kind = next((v for k, v in names.items() if it["key_"].startswith(k)), None)
        if not kind:
            continue
        rows = z.call("history.get", {"itemids": it["itemid"], "history": int(it["value_type"]),
                                      "time_from": int(t_from), "time_till": int(t_to) + 1,
                                      "sortfield": "clock", "sortorder": "ASC", "output": "extend"})
        for r in rows:
            polls.setdefault(int(r["clock"]), {"t": int(r["clock"])})[kind] = r["value"]
    return [polls[k] for k in sorted(polls)]


def fmt_poll(p):
    s = f"{hms(p['t'])} код {p.get('rspcode', 'немає значення')}, fail={p.get('fail', '-')}"
    if p.get("error"):
        s += f", «{p['error'][:70]}»"
    return s


def zbx_text(polls, t_from, t_to):
    sel = [p for p in polls if t_from <= p["t"] <= t_to]
    return "; ".join(fmt_poll(p) for p in sel) if sel else "опитувань не було"


# ---------------- tshark ----------------
FIELDS = ["frame.number", "frame.time_epoch", "frame.interface_name", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
          "tcp.srcport", "tcp.dstport", "tcp.stream", "tcp.flags", "tcp.len", "http.request.uri",
          "http.response.code", "http.response.phrase", "http.user_agent", "tcp.payload"]


def read_pcap(pcap):
    cmd = ["tshark", "-r", pcap, "-d", "tcp.port==8000,http", "-Y", "tcp", "-T", "fields", "-E", "separator=|"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError("tshark: " + out.stderr.strip()[:300])
    rows = []
    for line in out.stdout.splitlines():
        p = line.split("|")
        p += [""] * (len(FIELDS) - len(p))
        d = dict(zip(FIELDS, p))
        rows.append({"no": int(d["frame.number"]), "t": float(d["frame.time_epoch"]), "iface": d["frame.interface_name"],
                     "src": d["ip.src"] or d["ipv6.src"], "dst": d["ip.dst"] or d["ipv6.dst"],
                     "sport": d["tcp.srcport"], "dport": d["tcp.dstport"], "stream": d["tcp.stream"],
                     "flags": int(d["tcp.flags"], 16) if d["tcp.flags"] else 0, "len": int(d["tcp.len"] or 0),
                     "uri": d["http.request.uri"], "code": d["http.response.code"],
                     "phrase": d["http.response.phrase"], "ua": d["http.user_agent"], "resp": bytes.fromhex(d["tcp.payload"].replace(":", "")).decode("latin-1") if d["tcp.payload"] else ""})  # Redis-команди шукаємо за байтами, це не залежить від версії tshark
    return rows


def find_frames(rows, p, fe, be):
    """Номери кадрів для одного запиту (за маркером lab6=... в URI)."""
    m = p["marker"]
    t0, t1 = p["t"] - 1, p["t"] + p["dur"] + 1
    fr = {}
    lo = [r for r in rows if r["iface"] == "lo"]
    req = next((r for r in lo if m in r["uri"]), None)
    if req:
        t0 = req["t"] - 0.5  # час самого кадру точніший за час запуску запиту
        fr["client_req"] = req["no"]
        resp = next((r for r in lo if r["stream"] == req["stream"] and r["code"] and r["no"] > req["no"]), None)
        if resp:
            fr["client_resp"] = resp["no"]
            fr["client_code"] = f"{resp['code']} {resp['phrase']}"
    else:
        syn = next((r for r in lo if t0 <= r["t"] <= t1 and r["dport"] == "8080" and r["flags"] & 2 and not r["flags"] & 16), None)
        if syn:
            fr["client_syn"] = syn["no"]
            rst = next((r for r in lo if r["stream"] == syn["stream"] and r["flags"] & 4), None)
            if rst:
                fr["client_rst"] = rst["no"]
    for name, port in (("edge", "80"), ("app", "8000")):  # docker-proxy -> proxy та proxy -> app
        rq = next((r for r in rows if r["iface"] == fe and r["dport"] == port and m in r["uri"]), None)
        if rq:
            fr[f"{name}_req"] = rq["no"]
            rs = next((r for r in rows if r["iface"] == fe and r["stream"] == rq["stream"] and r["code"] and r["no"] > rq["no"]), None)
            if rs:
                fr[f"{name}_resp"] = rs["no"]
                fr[f"{name}_code"] = f"{rs['code']} {rs['phrase']}"
    if be:
        end = (next((r["t"] for r in lo if r["no"] == fr.get("client_resp")), None)) or t1
        redis = [r for r in rows if r["iface"] == be and r["dport"] == "6379" and r["len"] > 0]
        inc = next((r for r in redis if t0 <= r["t"] <= end and "INCRBY" in r["resp"]), None)
        if inc:
            fr["db_req"] = inc["no"]  # операція з лічильником visits для цього запиту
        else:
            ping = next((r for r in redis if t0 - 1 <= r["t"] <= end and "PING" in r["resp"]), None)
            if ping:
                fr["db_ping"] = ping["no"]  # службовий PING healthcheck, не пов'язаний із запитом
    return fr


def fmt_frames(fr):
    parts = []
    if "client_syn" in fr:
        parts.append(f"lo №{fr['client_syn']} (SYN)" + (f" → №{fr['client_rst']} (RST,ACK)" if "client_rst" in fr else ""))
    if "client_req" in fr:
        parts.append(f"lo №{fr['client_req']} (GET)" + (f" → №{fr['client_resp']} ({fr['client_code']})" if "client_resp" in fr else ""))
    if "edge_req" in fr:
        parts.append(f"мережа проксі №{fr['edge_req']}" + (f" → №{fr['edge_resp']} ({fr['edge_code']})" if "edge_resp" in fr else ""))
    if "app_req" in fr:
        parts.append(f"проксі→застосунок №{fr['app_req']}" + (f" → №{fr['app_resp']} ({fr['app_code']})" if "app_resp" in fr else ""))
    else:
        parts.append("проксі→застосунок: кадрів немає")
    if "db_req" in fr:
        parts.append(f"застосунок→БД (Redis INCRBY) №{fr['db_req']}")
    elif "db_ping" in fr:
        parts.append(f"застосунок→БД: операції з лічильником немає (лише службовий PING №{fr['db_ping']})")
    else:
        parts.append("застосунок→БД: кадрів немає")
    return "; ".join(parts)


def frame_filter(fr):
    nums = sorted({v for k, v in fr.items() if isinstance(v, int)})
    return "frame.number in {" + " ".join(map(str, nums)) + "}" if nums else ""


def service_logs(client, project, service, t0, t1, pattern=None, limit=14):
    lines = []
    for c in containers(client, project, service):
        raw = c.logs(since=int(t0), until=int(t1) + 1, timestamps=True).decode("utf-8", "replace")
        for ln in raw.splitlines():
            if not pattern or re.search(pattern, ln):
                lines.append(f"{c.name}: {ln[:210]}")
    return lines[-limit:]


# ---------------- capture ----------------
def start_capture(ifaces, pcap):
    cmd = ["sudo", "-n", "dumpcap", "-q"]
    for i in ifaces:
        cmd += ["-i", i]
    cmd += ["-f", FILTER, "-w", pcap]
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)
    time.sleep(2.5)
    if proc.poll() is not None:
        raise RuntimeError("dumpcap не запустився: " + proc.stderr.read().strip()[:300] +
                           "\nВиконай `sudo -v` і повтори команду.")
    return proc


def stop_capture(proc, pcap):
    time.sleep(2)
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        subprocess.run(["sudo", "-n", "pkill", "-INT", "dumpcap"])
        proc.wait(timeout=10)
    subprocess.run(["sudo", "-n", "chown", f"{os.getuid()}:{os.getgid()}", pcap])


# ---------------- команди ----------------
def cmd_zabbix(args):
    z = zbx_connect(args)
    ht = z.call("httptest.get", {"filter": {"name": "lr1 app"}, "output": ["httptestid", "name", "delay"],
                                 "selectSteps": ["url"]})
    if not ht:
        sys.exit("веб-сценарій «lr1 app» не знайдено (потрібен проєкт ЛР3)")
    if args.delay:
        z.call("httptest.update", {"httptestid": ht[0]["httptestid"], "delay": args.delay})
        ht = z.call("httptest.get", {"filter": {"name": "lr1 app"}, "output": ["name", "delay"], "selectSteps": ["url"]})
    print(f"Веб-сценарій «{ht[0]['name']}»: інтервал {ht[0]['delay']}, URL кроку {ht[0]['steps'][0]['url']}")


def cmd_check(args):
    ok_all = True

    def line(ok, text):
        nonlocal ok_all
        ok_all &= ok
        print(("OK     " if ok else "ПОМИЛКА"), text)
    client = docker.from_env()
    for s in SERVICES:
        st = sdk_state(client, args.project, s)
        line(bool(st) and all(x["status"] == "running" for x in st), f"{s}: {fmt_state(st) or 'контейнерів немає'}")
    p = probe(args.url, "check-1")
    line(p["status"] == 200, f"HTTP-запит {p['url']}: {fmt_probe(p)}")
    ifaces = capture_interfaces(client, args.project)
    line(len(ifaces) >= 2, "точки захоплення: " + ", ".join(f"{k} ({v})" for k, v in ifaces.items()))
    line(subprocess.run(["which", "dumpcap"], capture_output=True).returncode == 0, "dumpcap встановлено")
    line(subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0, "sudo без пароля (якщо ні, виконай `sudo -v`)")
    try:
        z = zbx_connect(args)
        ht = z.call("httptest.get", {"filter": {"name": "lr1 app"}, "output": ["delay"], "selectSteps": ["url"]})
        line(bool(ht), f"Zabbix: веб-сценарій lr1 app, інтервал {ht[0]['delay']}, {ht[0]['steps'][0]['url']}" if ht else "Zabbix: сценарій не знайдено")
        n = len(z.call("problem.get", {"output": ["eventid"]}))
        line(n == 0, f"Zabbix: відкритих проблем {n} (перед дослідом має бути 0)")
    except Exception as e:
        line(False, f"Zabbix недоступний: {e}")
    print("\nГОТОВО ДО ЗАПУСКУ" if ok_all else "\nВиправ пункти з ПОМИЛКА")


def run_scenario(client, args, svc):
    rec = {"service": svc, "title": TITLES[svc], "down": [], "up": []}
    ok, pre = wait_recovered(args.url, f"{svc}-pre", 90)
    if not ok:
        raise RuntimeError(f"перед дослідом «{svc}» стенд не працює штатно")
    log(f"=== {TITLES[svc]}: стенд штатний, зупиняю {svc}")
    rec["stop_cmd_at"] = time.time()
    with ThreadPoolExecutor() as ex:  # репліки зупиняємо одночасно
        list(ex.map(lambda c: c.stop(timeout=10), containers(client, args.project, svc)))
    rec["stopped_at"] = time.time()
    log(f"{svc} зупинено о {hms(rec['stopped_at'])}")
    n, hold_end = 0, rec["stopped_at"] + args.hold
    while time.time() < hold_end or n == 0:
        time.sleep(3 if n == 0 else 10)
        n += 1
        st = sdk_state(client, args.project, svc)
        p = probe(args.url, f"{svc}-down-{n}")
        p["sdk"] = st
        rec["down"].append(p)
        log(f"SDK: {fmt_state(st)} | {fmt_probe(p)}")
        if svc == "app" and n == 1 and not args.no_manual:
            print("\n>>> ВРУЧНУ в ДРУГОМУ терміналі виконай (поки застосунок зупинений):\n"
                  "    curl -sS -i -A lab6-check 'http://127.0.0.1:8080/?lab6=manual-down'\n"
                  ">>> потім натисни Enter тут", flush=True)
            input()
            rec["manual_down_at"] = time.time()
    log(f"запускаю {svc}")
    rec["start_cmd_at"] = time.time()
    with ThreadPoolExecutor() as ex:
        list(ex.map(lambda c: c.start(), containers(client, args.project, svc)))
    rec["started_at"] = time.time()
    log(f"{svc} запущено о {hms(rec['started_at'])}")
    ok, up = wait_recovered(args.url, f"{svc}-up", 120)
    rec["up"], rec["recovered"] = up, ok
    rec["recovered_at"] = up[-1]["t"] + up[-1]["dur"] if ok else None
    rec["sdk_up"] = sdk_state(client, args.project, svc)
    for p in up:
        log(f"після запуску: {fmt_probe(p)}")
    log(f"SDK: {fmt_state(rec['sdk_up'])} | відновлення {'підтверджено' if ok else 'НЕ підтверджено'}")
    if svc == "app" and ok and not args.no_manual:
        print("\n>>> ВРУЧНУ в другому терміналі (застосунок уже працює):\n"
              "    curl -sS -i -A lab6-check 'http://127.0.0.1:8080/?lab6=manual-up'\n"
              ">>> потім натисни Enter тут", flush=True)
        input()
        rec["manual_up_at"] = time.time()
    log(f"чекаю {args.zbx_wait} с, щоб Zabbix зробив опитування після відновлення")
    time.sleep(args.zbx_wait)
    rec["end_at"] = time.time()
    return rec


def cmd_run(args):
    client = docker.from_env()
    ifaces = capture_interfaces(client, args.project)
    pcap = os.path.join(HERE, "captures", "lab6.pcapng")
    log("Точки захоплення: " + ", ".join(ifaces))
    proc = start_capture(list(ifaces), pcap)
    res = {"project": args.project, "url": args.url, "ifaces": ifaces, "pcap": pcap, "started": time.time()}
    try:
        log("=== Штатна робота")
        base = {"probes": [], "t0": time.time()}
        for i in range(1, 4):
            p = probe(args.url, f"baseline-{i}")
            base["probes"].append(p)
            log(f"{fmt_probe(p)}")
            time.sleep(5)
        base["sdk"] = {s: sdk_state(client, args.project, s) for s in SERVICES}
        log("SDK: " + " | ".join(fmt_state(v) for v in base["sdk"].values()))
        time.sleep(max(0, args.zbx_wait - 10))
        base["end_at"] = time.time()
        res["baseline"] = base
        res["scenarios"] = [run_scenario(client, args, s) for s in SERVICES]
    finally:
        stop_capture(proc, pcap)
        log(f"Захоплення зупинено: {pcap}")
    res["ended"] = time.time()
    with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    analyze(args, res, client)


def analyze(args, res, client=None):
    client = client or docker.from_env()
    iface_names = list(res["ifaces"])
    fe = next((i for i in iface_names if i != "lo"), None)
    be = [i for i in iface_names if i != "lo"][1] if len([i for i in iface_names if i != "lo"]) > 1 else None
    # мережа frontend - та, де проксі; визначаємо за описом (мережа з проксі) або за порядком імен
    for i, d in res["ifaces"].items():
        if d.endswith("frontend"):
            fe = i
        if d.endswith("backend"):
            be = i
    rows = read_pcap(res["pcap"])
    try:
        z = zbx_connect(args)
        polls = zbx_polls(z, res["baseline"]["t0"] - 30, res["ended"] + 30)
    except Exception as e:
        print("УВАГА: Zabbix недоступний:", e)
        polls = []
    os.makedirs(os.path.join(HERE, "logs"), exist_ok=True)

    def frames_of(p):
        p["frames"] = find_frames(rows, p, fe, be)
        return p["frames"]
    out = ["# Таблиця 1. Результати перевірки роботи проєкту", ""]
    filters = []
    base = res["baseline"]
    for p in base["probes"]:
        frames_of(p)
    zb = next((r for r in rows if r["iface"] == fe and r["ua"].startswith("Zabbix") and r["dport"] == "80"
               and base["t0"] - 5 <= r["t"] <= base["end_at"]), None)
    f0 = base["probes"][0]["frames"]
    out += ["## Штатна робота",
            f"- Етап і час: штатна робота, {hms(base['t0'])}–{hms(base['end_at'])}",
            "- Docker SDK і HTTP: " + " | ".join(fmt_state(v) for v in base["sdk"].values()) + "; "
            + "; ".join(fmt_probe(p) for p in base["probes"]),
            "- Опитування Zabbix: " + zbx_text(polls, base["t0"] - 5, base["end_at"]),
            "- Кадри: " + fmt_frames(f0) + (f"; опитування Zabbix у мережі проксі: №{zb['no']}" if zb else ""), ""]
    filters.append(("Штатна робота", frame_filter({**f0, **({"z": zb["no"]} if zb else {})})))
    for rec in res["scenarios"]:
        svc = rec["service"]
        d1 = rec["down"][0]
        for p in rec["down"] + rec["up"]:
            frames_of(p)
        up_ok = next((p for p in rec["up"] if p.get("confirmed")), rec["up"][-1])
        logs = []
        if svc == "app":
            logs = service_logs(client, args.project, "proxy", rec["stopped_at"], rec["started_at"], r"error|resolved|502")
        elif svc == "db":
            logs = service_logs(client, args.project, "app", rec["stopped_at"], rec["started_at"], r"Error|error|Traceback|500")
        with open(os.path.join(HERE, "logs", f"{svc}_log.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(logs) if logs else "(журнал сервісу не потрібен або порожній)")
        manual = {}
        for key, tk in (("manual-down", "manual_down_at"), ("manual-up", "manual_up_at")):
            if rec.get(tk):
                manual[key] = find_frames(rows, {"marker": key, "t": rec[tk], "dur": 0}, fe, be)
        rec["manual_frames"] = manual
        out += [f"## {rec['title']}",
                f"- Етап і час: зупинка {hms(rec['stopped_at'])} (команда {hms(rec['stop_cmd_at'])}), запуск {hms(rec['started_at'])}, "
                f"відновлення підтверджено {hms(rec['recovered_at']) if rec['recovered_at'] else 'НІ'}",
                f"- Docker SDK під час збою: {fmt_state(d1['sdk'])}; після відновлення: {fmt_state(rec['sdk_up'])}",
                f"- HTTP під час збою: {fmt_probe(d1)}; після відновлення: {fmt_probe(up_ok)}",
                "- Опитування Zabbix під час збою: " + zbx_text(polls, rec["stopped_at"], rec["started_at"]),
                "- Опитування Zabbix після запуску: " + zbx_text(polls, rec["started_at"], rec["end_at"]),
                f"- Кадри під час збою: {fmt_frames(d1['frames'])}",
                f"- Кадри після відновлення: {fmt_frames(up_ok['frames'])}"]
        for key, fr in manual.items():
            out.append(f"- Ручний запит {key}: {fmt_frames(fr)}")
        out.append("- Журнал: logs/%s_log.txt" % svc)
        out.append("")
        filters.append((rec["title"] + " (збій)", frame_filter(d1["frames"])))
        filters.append((rec["title"] + " (відновлення)", frame_filter(up_ok["frames"])))
        for key, fr in manual.items():
            filters.append((f"ручний запит {key}", frame_filter(fr)))
    out += ["## Фільтри Wireshark (вставляти в рядок Display filter)"]
    out += [f"- {t}: `{f}`" for t, f in filters if f]
    out += ["", f"Інтерфейси: {json.dumps(res['ifaces'], ensure_ascii=False)}"]
    text = "\n".join(out)
    with open(os.path.join(HERE, "table1.md"), "w", encoding="utf-8") as f:
        f.write(text)
    with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    print("\n" + text + "\n\nЗбережено: table1.md, results.json, logs/, " + res["pcap"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["zabbix", "check", "run", "analyze"])
    ap.add_argument("--project", default="lab1")
    ap.add_argument("--url", default="http://127.0.0.1:8080/")
    ap.add_argument("--lab3", default="~/lab3")
    ap.add_argument("--zbx-url", default="http://localhost:8081/api_jsonrpc.php")
    ap.add_argument("--delay", help="інтервал веб-сценарію для команди zabbix, наприклад 10s")
    ap.add_argument("--hold", type=int, default=45, help="скільки секунд тримати сервіс зупиненим")
    ap.add_argument("--zbx-wait", type=int, default=25, help="пауза для опитувань Zabbix після відновлення, с")
    ap.add_argument("--no-manual", action="store_true", help="без ручних запитів (додаткове завдання)")
    args = ap.parse_args()
    try:
        if args.command == "zabbix":
            cmd_zabbix(args)
        elif args.command == "check":
            cmd_check(args)
        elif args.command == "run":
            cmd_run(args)
        else:
            with open(os.path.join(HERE, "results.json"), encoding="utf-8") as f:
                analyze(args, json.load(f))
    except (RuntimeError, docker.errors.DockerException, OSError) as e:
        sys.exit(f"ПОМИЛКА: {e}")


if __name__ == "__main__":
    main()
