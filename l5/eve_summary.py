#!/usr/bin/env python3
"""Зведення сповіщень Suricata з eve.json: сигнатура, кількість, джерела, призначення, межі часу (UTC).
Запуск:  python3 eve_summary.py eve.json      (JSON: додайте --json)"""
import sys, json, collections
path = sys.argv[1]; as_json = "--json" in sys.argv
g = collections.OrderedDict()
for line in open(path, encoding="utf-8"):
    e = json.loads(line)
    if e.get("event_type") != "alert": continue
    a = e["alert"]; k = (a["signature_id"], a["signature"])
    x = g.setdefault(k, {"count": 0, "src": collections.Counter(), "dst": collections.Counter(), "ts": []})
    x["count"] += 1; x["src"][e["src_ip"]] += 1; x["dst"][e["dest_ip"]] += 1; x["ts"].append(e["timestamp"])
rows = []
for (sid, sig), x in g.items():
    rows.append({"sid": sid, "signature": sig, "count": x["count"], "unique_src": len(x["src"]),
                 "top_src": x["src"].most_common(2), "dst": dict(x["dst"].most_common(3)),
                 "first": min(x["ts"]), "last": max(x["ts"])})
if as_json: print(json.dumps(rows, ensure_ascii=False, indent=2))
else:
    print(f"{'SID':<9}{'К-сть':>6}  {'Джерел':>6}  {'Призначення':<28}{'Перше (UTC)':<33}{'Останнє (UTC)':<33}Сигнатура")
    for r in sorted(rows, key=lambda r: -r["count"]):
        print(f"{r['sid']:<9}{r['count']:>6}  {r['unique_src']:>6}  {','.join(r['dst'])[:27]:<28}{r['first']:<33}{r['last']:<33}{r['signature']}")
    if not rows: print("Сповіщень типу alert немає.")
