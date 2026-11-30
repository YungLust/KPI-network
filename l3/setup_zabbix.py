#!/usr/bin/env python3
"""ЛР3. Налаштування Zabbix через API (лише стандартна бібліотека Python).

  python3 setup_zabbix.py setup      - вузли, веб-сценарій, тригери, користувач Grafana, шаблон, SLA
  python3 setup_zabbix.py evidence   - вивід для звіту: елементи даних, тригери, макроси, SLA
  python3 setup_zabbix.py report     - проблеми експерименту із часом виникнення/закриття та затримками
  python3 setup_zabbix.py override   - перевизначити макрос порога на вузлі lr1-app (додаткове завдання)
  python3 setup_zabbix.py reset      - прибрати перевизначення макросу
"""
import json
import os
import sys
import time
import urllib.request
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
URL = os.environ.get("ZBX_URL", "http://localhost:8081/api_jsonrpc.php")
APP_URL = "http://host.docker.internal:8080/"      # застосунок ЛР1 через порт хоста
TEMPLATE = "LR3-LR1-Traffic"                        # власний шаблон (додаткове завдання)
MACRO = "{$LR1.VISITS.PER.MIN}"                     # користувацький макрос порога
SERVICE_TAG = {"tag": "service", "value": "lr1"}


def load_env():
    env = {}
    with open(os.path.join(HERE, ".env"), encoding="utf-8") as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v
    return env


ENV = load_env()


class Api:
    def __init__(self):
        self.token = None
        self.n = 0

    def call(self, method, params=None, auth=True):
        self.n += 1
        body = json.dumps({"jsonrpc": "2.0", "method": method,
                           "params": {} if params is None else params, "id": self.n}).encode()
        headers = {"Content-Type": "application/json-rpc"}
        if auth and self.token:
            headers["Authorization"] = "Bearer " + self.token
        with urllib.request.urlopen(urllib.request.Request(URL, body, headers), timeout=60) as r:
            data = json.load(r)
        if "error" in data:
            raise RuntimeError(f"{method}: {data['error']['message']} {data['error'].get('data', '')}")
        return data["result"]


def connect():
    api = Api()
    for _ in range(60):  # чекаємо запуску веб-інтерфейсу та ініціалізації БД
        try:
            api.call("apiinfo.version", [], auth=False)
            break
        except Exception:
            time.sleep(5)
    else:
        sys.exit("Zabbix API недоступний. Перевір: docker compose ps")
    new = ENV["ZBX_ADMIN_PASSWORD"]
    try:
        api.token = api.call("user.login", {"username": "Admin", "password": new}, auth=False)
        return api
    except RuntimeError:
        pass
    api.token = api.call("user.login", {"username": "Admin", "password": "zabbix"}, auth=False)
    uid = api.call("user.get", {"filter": {"username": "Admin"}, "output": ["userid"]})[0]["userid"]
    api.call("user.update", {"userid": uid, "passwd": new, "current_passwd": "zabbix"})
    print("  Типовий пароль Admin змінено на значення з .env")
    api.token = api.call("user.login", {"username": "Admin", "password": new}, auth=False)
    return api


# ---------- допоміжні функції ----------
def hostid(api, name):
    r = api.call("host.get", {"filter": {"host": [name]}, "output": ["hostid"]})
    return r[0]["hostid"] if r else None


def template_id(api, name):
    r = api.call("template.get", {"filter": {"host": [name]}, "output": ["templateid"]})
    if not r:
        raise RuntimeError(f"шаблон не знайдено: {name}")
    return r[0]["templateid"]


def ensure_trigger(api, description, expression, priority, tags=None):
    if api.call("trigger.get", {"filter": {"description": [description]}, "output": ["triggerid"]}):
        return
    p = {"description": description, "expression": expression, "priority": priority}
    if tags:
        p["tags"] = tags
    api.call("trigger.create", p)


def kick_lld(api, hostids):
    """Запускає правила автовиявлення негайно (Execute now)."""
    rules = api.call("discoveryrule.get", {"hostids": hostids, "output": ["itemid"]})
    if rules:
        api.call("task.create", [{"type": 6, "request": {"itemid": r["itemid"]}} for r in rules])


def wait_item(api, hid, key_part, must_contain, hostids, timeout=480):
    t0, last = time.time(), 0
    while time.time() - t0 < timeout:
        for it in api.call("item.get", {"hostids": hid, "search": {"key_": key_part}, "output": ["itemid", "key_"]}):
            if must_contain in it["key_"]:
                return it
        if time.time() - last > 60:
            try:
                kick_lld(api, hostids)
            except RuntimeError:
                pass
            last = time.time()
        time.sleep(10)
    return None


# ---------- кроки setup ----------
def step_hosts(api):
    gid = api.call("hostgroup.get", {"filter": {"name": ["lab3"]}, "output": ["groupid"]})
    gid = gid[0]["groupid"] if gid else api.call("hostgroup.create", {"name": "lab3"})["groupids"][0]
    grp = [{"groupid": gid}]
    if not hostid(api, "docker-host"):
        api.call("host.create", {"host": "docker-host", "groups": grp,
                                 "interfaces": [{"type": 1, "main": 1, "useip": 0, "ip": "",
                                                 "dns": "zabbix-agent", "port": "10050"}],
                                 "templates": [{"templateid": template_id(api, "Linux by Zabbix agent")},
                                               {"templateid": template_id(api, "Docker by Zabbix agent 2")}]})
    if not hostid(api, "lr1-app"):
        api.call("host.create", {"host": "lr1-app", "groups": grp})
    if not hostid(api, "net-device"):
        api.call("host.create", {"host": "net-device", "groups": grp,
                                 "interfaces": [{"type": 2, "main": 1, "useip": 0, "ip": "", "dns": "net-device",
                                                 "port": "161", "details": {"version": 2, "bulk": 1,
                                                                            "community": "{$SNMP_COMMUNITY}"}}],
                                 "templates": [{"templateid": template_id(api, "Network Generic Device by SNMP")}],
                                 "macros": [{"macro": "{$SNMP_COMMUNITY}", "value": "lab3ro"}]})
    zs = hostid(api, "Zabbix server")  # типовий вузол без агента вимикаємо
    if zs:
        api.call("host.update", {"hostid": zs, "status": 1})


def step_web(api):
    h = hostid(api, "lr1-app")
    if not api.call("httptest.get", {"hostids": h, "filter": {"name": "lr1 app"}, "output": ["httptestid"]}):
        api.call("httptest.create", {"name": "lr1 app", "hostid": h, "delay": "30s",
                                     "steps": [{"name": "index", "url": APP_URL, "status_codes": "200", "no": 1}]})


def step_triggers_ac(api):
    ensure_trigger(api, "LR3 Застосунок ЛР1 недоступний (HTTP код не 200)",
                   "last(/lr1-app/web.test.rspcode[lr1 app,index])<>200", 4, [SERVICE_TAG])
    ensure_trigger(api, "LR3 SNMP-пристрій недоступний",
                   "nodata(/net-device/system.net.uptime[sysUpTime.0],90s)=1", 3)


def step_trigger_db(api):
    docker, net = hostid(api, "docker-host"), hostid(api, "net-device")
    kick_lld(api, [docker, net])
    it = wait_item(api, docker, "docker.container_info.state.status", '"/db"', [docker, net])
    if not it:
        raise RuntimeError("елемент стану контейнера db ще не виявлено; повтори setup за кілька хвилин")
    key = it["key_"]
    ensure_trigger(api, "LR3 Контейнер бази даних ЛР1 не працює",
                   f'last(/docker-host/{key})<>"running" or nodata(/docker-host/{key},5m)=1', 4, [SERVICE_TAG])


def step_grafana_user(api):
    gid = api.call("hostgroup.get", {"filter": {"name": ["lab3"]}, "output": ["groupid"]})[0]["groupid"]
    ug = api.call("usergroup.get", {"filter": {"name": ["Grafana RO"]}, "output": ["usrgrpid"]})
    ug = ug[0]["usrgrpid"] if ug else api.call("usergroup.create", {
        "name": "Grafana RO", "hostgroup_rights": [{"id": gid, "permission": 2}]})["usrgrpids"][0]
    if not api.call("user.get", {"filter": {"username": ["grafana"]}, "output": ["userid"]}):
        role = api.call("role.get", {"filter": {"name": ["User role"]}, "output": ["roleid"]})[0]["roleid"]
        api.call("user.create", {"username": "grafana", "passwd": ENV["GRAFANA_ZBX_PASSWORD"],
                                 "roleid": role, "usrgrps": [{"usrgrpid": ug}]})


def step_template(api):
    """Власний шаблон: HTTP-елемент, залежний елемент, обчислюваний елемент, макрос, тригер."""
    if not api.call("template.get", {"filter": {"host": [TEMPLATE]}, "output": ["templateid"]}):
        tg = api.call("templategroup.get", {"filter": {"name": ["Templates"]}, "output": ["groupid"]})[0]["groupid"]
        tid = api.call("template.create", {
            "host": TEMPLATE, "name": "LR3 LR1 App Traffic", "groups": [{"groupid": tg}],
            "macros": [{"macro": MACRO, "value": "60",
                        "description": "Поріг: запитів до застосунку за хвилину"}]})["templateids"][0]
        body = api.call("item.create", {
            "name": "LR1: HTTP body", "key_": "lr1.http.body", "hostid": tid, "type": 19, "value_type": 4,
            "delay": "30s", "url": APP_URL, "request_method": 0, "retrieve_mode": 0, "timeout": "5s",
            "history": "1d"})["itemids"][0]
        api.call("item.create", {
            "name": "LR1: visits counter", "key_": "lr1.visits", "hostid": tid, "type": 18, "value_type": 3,
            "master_itemid": body,
            "preprocessing": [{"type": 5, "params": "Visits:\\s*(\\d+)\n\\1", "error_handler": 0,
                               "error_handler_params": ""}]})
        api.call("item.create", {
            "name": "LR1: visits per minute", "key_": "lr1.visits.rate", "hostid": tid, "type": 15,
            "value_type": 0, "delay": "1m", "params": "rate(//lr1.visits,5m)*60", "units": "/min"})
    tid = template_id(api, TEMPLATE)
    ensure_trigger(api, "LR3 Навантаження на застосунок ЛР1 перевищує поріг",
                   f"last(/{TEMPLATE}/lr1.visits.rate)>{MACRO}", 2)
    h = hostid(api, "lr1-app")
    linked = api.call("host.get", {"hostids": h, "selectParentTemplates": ["templateid"], "output": ["hostid"]})
    if tid not in [t["templateid"] for t in linked[0]["parentTemplates"]]:
        api.call("host.massadd", {"hosts": [{"hostid": h}], "templates": [{"templateid": tid}]})


def step_sla(api):
    """Розширення (в): послуга в Services + SLA із SLO."""
    if not api.call("service.get", {"filter": {"name": ["LR1 застосунок"]}, "output": ["serviceid"]}):
        api.call("service.create", {"name": "LR1 застосунок", "algorithm": 2, "sortorder": 0,
                                    "problem_tags": [{"tag": "service", "operator": 0, "value": "lr1"}],
                                    "tags": [{"tag": "sla", "value": "lr1"}]})
    if not api.call("sla.get", {"filter": {"name": ["LR1 SLA 99.9"]}, "output": ["slaid"]}):
        midnight = int(datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
        api.call("sla.create", {"name": "LR1 SLA 99.9", "period": 0, "slo": 99.9, "effective_date": midnight,
                                "timezone": "Europe/Kyiv", "status": 1,
                                "service_tags": [{"tag": "sla", "operator": 0, "value": "lr1"}]})


def do_setup():
    print("Підключення до Zabbix API ...")
    api = connect()
    print("Zabbix API версія", api.call("apiinfo.version", [], auth=False))
    failed = []
    for title, fn in [("Вузли docker-host, lr1-app, net-device", step_hosts),
                      ("Веб-сценарій lr1 app", step_web),
                      ("Тригери (а) застосунок і (в) SNMP", step_triggers_ac),
                      ("Користувач grafana (лише читання)", step_grafana_user),
                      ("Власний шаблон, макрос, тригер", step_template),
                      ("Послуга та SLA", step_sla),
                      ("Тригер (б) контейнер db (чекаємо автовиявлення до 8 хв)", step_trigger_db)]:
        print(f"-> {title} ...", flush=True)
        try:
            fn(api)
            print("   OK")
        except Exception as e:
            failed.append(title)
            print("   ПОМИЛКА:", e)
    print("\nГОТОВО" if not failed else "\nЗавершено з помилками: " + "; ".join(failed))
    print("Вхід: http://localhost:8081, користувач Admin, пароль у файлі .env (ZBX_ADMIN_PASSWORD)")


# ---------- evidence ----------
def fmt_val(it):
    v = it.get("lastvalue", "")
    return f"{v[:28]} {it.get('units', '')}".strip() if v != "" else "(ще немає)"


def do_evidence():
    api = connect()
    specs = [("docker-host", ["Load average (1m avg)", "Available memory in %", "FS [/etc/hosts]: Space: Used, in %",
                              "Interface eth0: Bits received", "Interface eth0: Bits sent", "Container /db: Status"]),
             ("lr1-app", ["Response code for step", "Response time for step", "LR1:"]),
             ("net-device", ["Uptime (network)", "Interface eth0(): Operational", "Interface eth0(): Bits"])]
    print("== ЕЛЕМЕНТИ ДАНИХ (вузол | назва | ключ | інтервал | останнє значення)")
    web_ids = []
    for h, names in specs:
        hid = hostid(api, h)
        items = api.call("item.get", {"hostids": hid, "search": {"name": names}, "searchByAny": True, "webitems": True,
                                      "output": ["itemid", "name", "key_", "delay", "lastvalue", "units", "value_type"]})
        for it in sorted(items, key=lambda x: x["name"]):
            if it["name"].startswith("Container") and not it["name"].startswith("Container /db: Status"):
                continue
            print(f"{h:11} | {it['name'][:42]:42} | {it['key_'][:44]:44} | {it['delay']:>4} | {fmt_val(it)}")
            if h == "lr1-app" and it["name"].startswith(("Response code", "Response time")):
                web_ids.append(it)
    print("\n== ІСТОРІЯ КРОКУ ВЕБ-СЦЕНАРІЮ (останні значення, інтервал 30 с)")
    for it in web_ids:
        rows = api.call("history.get", {"itemids": it["itemid"], "history": int(it["value_type"]),
                                        "sortfield": "clock", "sortorder": "DESC", "limit": 5, "output": "extend"})
        print(it["name"][:40], "->", ", ".join(f"{datetime.fromtimestamp(int(r['clock'])):%H:%M:%S}={r['value'][:6]}"
                                              for r in rows))
    print("\n== ТРИГЕРИ (вузол | важливість | вираз)")
    pr = {"0": "Not classified", "1": "Information", "2": "Warning", "3": "Average", "4": "High", "5": "Disaster"}
    for t in api.call("trigger.get", {"search": {"description": "LR3"}, "expandExpression": True,
                                      "selectHosts": ["host"], "output": ["description", "expression", "priority"]}):
        print(f"{t['hosts'][0]['host']:11} | {pr[t['priority']]:8} | {t['expression']}")
        print(f"{'':11} | {'':8} | {t['description']}")
    print("\n== МАКРОС ПОРОГА (власник | макрос | значення)")
    tid, h = template_id(api, TEMPLATE), hostid(api, "lr1-app")
    for m in api.call("usermacro.get", {"hostids": [tid, h], "filter": {"macro": MACRO}, "output": "extend"}):
        print(f"{'шаблон ' + TEMPLATE if m['hostid'] == tid else 'вузол lr1-app':28} | {m['macro']} | {m['value']}")
    print("\n== КОРИСТУВАЧ GRAFANA")
    for g in api.call("usergroup.get", {"filter": {"name": ["Grafana RO"]}, "selectUsers": ["username"],
                                        "selectHostGroupRights": "extend", "output": ["name"]}):
        rights = [f"група {r['id']} permission={r['permission']} (2 = лише читання)" for r in g["hostgroup_rights"]]
        print(g["name"], "| користувачі:", [u["username"] for u in g["users"]], "|", "; ".join(rights))
    print("\n== SLA (показник доступності за сьогодні)")
    try:
        sla = api.call("sla.get", {"filter": {"name": ["LR1 SLA 99.9"]}, "output": ["slaid", "slo"]})[0]
        svc = api.call("service.get", {"filter": {"name": ["LR1 застосунок"]}, "output": ["serviceid"]})[0]
        now = int(time.time())
        start = int(datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
        r = api.call("sla.getsli", {"slaid": sla["slaid"], "serviceids": [svc["serviceid"]],
                                    "period_from": start, "period_to": now, "periods": 1})
        s = r["sli"][0][0]
        print(f"SLO {sla['slo']}% | SLI {float(s['sli']):.4f}% | uptime {s['uptime']} с | downtime {s['downtime']} с")
    except Exception as e:
        print("не вдалося отримати SLI через API:", e)


def do_report():
    api = connect()
    log = {}
    try:
        for line in open(os.path.join(HERE, "experiment.log"), encoding="utf-8"):
            k, v = line.split()
            log[k] = int(v)
    except OSError:
        print("Немає experiment.log: спочатку запусти ./experiment.sh")
    since = (log.get("STOP", int(time.time()) - 3600)) - 600
    ev = api.call("event.get", {"source": 0, "object": 0, "value": 1, "time_from": since,
                                "output": "extend", "sortfield": "clock", "sortorder": "ASC"})
    ev = [e for e in ev if "LR3" in e["name"]]
    rec = {}
    ids = [e["r_eventid"] for e in ev if e["r_eventid"] != "0"]
    if ids:
        rec = {r["eventid"]: int(r["clock"]) for r in api.call("event.get", {"eventids": ids, "output": ["eventid", "clock"]})}
    f = lambda t: datetime.fromtimestamp(t).strftime("%H:%M:%S")
    if log:
        print(f"Зупинка db: {f(log['STOP'])}   Запуск db: {f(log['START'])}")
    print(f"{'Проблема':58} | {'виникла':8} | {'закрита':8} | затримка виявл. | затримка закриття")
    for e in ev:
        c = int(e["clock"])
        r = rec.get(e["r_eventid"])
        d1 = f"{c - log['STOP']} с" if log else "-"
        d2 = f"{r - log['START']} с" if (log and r) else "-"
        print(f"{e['name'][:58]:58} | {f(c)} | {f(r) if r else 'відкрита':8} | {d1:>15} | {d2}")


def do_macro(value):
    api = connect()
    h = hostid(api, "lr1-app")
    cur = api.call("usermacro.get", {"hostids": h, "filter": {"macro": MACRO}, "output": ["hostmacroid"]})
    if value is None:
        if cur:
            api.call("usermacro.delete", [cur[0]["hostmacroid"]])
        print("Перевизначення макросу прибрано, діє значення шаблону (60)")
    elif cur:
        api.call("usermacro.update", {"hostmacroid": cur[0]["hostmacroid"], "value": value})
        print(f"{MACRO} на вузлі lr1-app = {value}")
    else:
        api.call("usermacro.create", {"hostid": h, "macro": MACRO, "value": value})
        print(f"{MACRO} на вузлі lr1-app = {value}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        {"setup": do_setup, "evidence": do_evidence, "report": do_report,
         "override": lambda: do_macro("1"), "reset": lambda: do_macro(None)}[cmd]()
    except KeyError:
        print(__doc__)
    except RuntimeError as e:
        sys.exit(f"ПОМИЛКА: {e}")
