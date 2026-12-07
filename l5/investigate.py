#!/usr/bin/env python3
"""
ЛР5, додаткове завдання, розширення (а): автоматизоване розслідування дампу.
Визначає: ARP/ICMP-розвідку, сканування портів (тип + межі), DoS-атаку (тип, ціль, межі,
пікова/середня інтенсивність, унікальні джерела) та вплив на HTTP; пише результат у JSON.

Запуск (одна команда):   TZ=UTC python3 investigate.py lr5_v41.pcap > investigation.json
Потрібно: tshark в PATH, Python 3.8+. Сторонніх бібліотек не потрібно.
"""
import sys, json, subprocess, collections, statistics, datetime, ipaddress

FIELDS = ["frame.number", "frame.time_epoch", "eth.src", "eth.dst", "arp.opcode", "arp.src.proto_ipv4",
          "arp.dst.proto_ipv4", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.flags",
          "tcp.window_size_value", "udp.dstport", "icmp.type", "icmp.code", "http.request.method",
          "http.time", "tcp.analysis.retransmission"]


def utc(ts):
    return datetime.datetime.fromtimestamp(float(ts), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"


def first(v):                       # ICMP-помилки містять внутрішню IP-заголовок: беремо зовнішній
    return v.split(",")[0] if v else ""


def read(pcap):
    cmd = ["tshark", "-r", pcap, "-T", "fields", "-E", "separator=/t"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        p = line.split("\t")
        p += [""] * (len(FIELDS) - len(p))
        r = dict(zip(FIELDS, p))
        r["n"] = int(r["frame.number"]); r["t"] = float(r["frame.time_epoch"])
        r["src"] = first(r["ip.src"]); r["dst"] = first(r["ip.dst"])
        r["icmp"] = r["icmp.type"]; r["isicmp"] = r["icmp.type"] != ""
        rows.append(r)
    return rows


def window(rs):
    return {"first_packet": min(r["n"] for r in rs), "last_packet": max(r["n"] for r in rs),
            "start_utc": utc(min(r["t"] for r in rs)), "end_utc": utc(max(r["t"] for r in rs)),
            "duration_s": round(max(r["t"] for r in rs) - min(r["t"] for r in rs), 3)}


def main(pcap):
    rows = read(pcap)
    t0 = rows[0]["t"]
    res = {"pcap": pcap, "packets": len(rows), "first_utc": utc(rows[0]["t"]), "last_utc": utc(rows[-1]["t"])}

    # ---- 1. розвідка: ARP-обхід (>=50 різних цілей від одного джерела)
    arp_t = collections.defaultdict(set); arp_rows = collections.defaultdict(list)
    for r in rows:
        if r["arp.opcode"] == "1":
            arp_t[r["arp.src.proto_ipv4"]].add(r["arp.dst.proto_ipv4"]); arp_rows[r["arp.src.proto_ipv4"]].append(r)
    sweeper = next((s for s, t in sorted(arp_t.items(), key=lambda x: -len(x[1])) if len(t) >= 50), None)
    recon = {"detected": sweeper is not None}
    if sweeper:
        w = window(arp_rows[sweeper])
        ans = [r for r in rows if r["arp.opcode"] == "2" and r["arp.dst.proto_ipv4"] == sweeper
               and w["start_utc"] <= utc(r["t"]) <= utc(float(rows[-1]["t"]))]
        resp = sorted({r["arp.src.proto_ipv4"] for r in ans if r["t"] >= min(x["t"] for x in arp_rows[sweeper])},
                      key=lambda x: tuple(map(int, x.split("."))))
        echo = [r for r in rows if r["src"] == sweeper and r["icmp"] == "8"]
        recon.update({"source": sweeper, "arp_targets": len(arp_t[sweeper]), **w, "responders": resp,
                      "icmp_echo_from_source": len(echo),
                      "type": "ARP sweep + ICMP" if echo else "ARP sweep only"})
    res["recon"] = recon

    # ---- 2. сканування портів: >=100 різних dst-портів SYN від одного джерела до однієї цілі
    pairs = collections.defaultdict(list)
    for r in rows:
        if r["tcp.flags"] == "0x0002" and r["src"]:
            pairs[(r["src"], r["dst"])].append(r)
    scan = {"detected": False}
    cand = [(k, v) for k, v in pairs.items() if len({x["tcp.dstport"] for x in v}) >= 100]
    if cand:
        (s, d), syns = max(cand, key=lambda kv: len(kv[1]))
        ports = {x["tcp.dstport"] for x in syns}
        back = [r for r in rows if r["src"] == d and r["dst"] == s and r["tcp.srcport"] in ports]
        openp = sorted({int(r["tcp.srcport"]) for r in back if r["tcp.flags"] == "0x0012"})
        closed = {r["tcp.srcport"] for r in back if r["tcp.flags"] in ("0x0014", "0x0004")} - {str(p) for p in openp}
        # ознака типу: чи шле джерело ACK після SYN/ACK (повне з'єднання) чи одразу RST (SYN-сканування)
        ack_after = [r for r in rows if r["src"] == s and r["dst"] == d and r["tcp.flags"] == "0x0010"]
        syn_win = collections.Counter(x["tcp.window_size_value"] for x in syns).most_common(1)[0][0]
        kind = "повне з'єднання (connect scan)" if ack_after else "SYN-сканування (half-open)"
        allp = [r for r in rows if {r["src"], r["dst"]} == {s, d} and r["tcp.flags"]]
        scan = {"detected": True, "source": s, "target": d, "type": kind, "ports_probed": len(ports),
                "open_ports": openp, "closed_ports": len(closed), "syn_window": syn_win,
                "ack_after_synack": len(ack_after), **window(allp)}
    res["port_scan"] = scan

    # ---- 3. DoS: UDP flood / SYN flood / HTTP flood (пошук за піком на секунду по цілі)
    def per_sec(sel):
        c = collections.Counter(int(r["t"] - t0) for r in sel); return c
    dos = {"detected": False}
    udp = [r for r in rows if r["udp.dstport"] and not r["isicmp"] and r["dst"]]
    syn = [r for r in rows if r["tcp.flags"] == "0x0002"]
    get = [r for r in rows if r["http.request.method"]]
    cands = []
    for kind, sel in (("UDP flood", udp), ("SYN flood", syn), ("HTTP flood", get)):
        bydst = collections.defaultdict(list)
        for r in sel: bydst[r["dst"]].append(r)
        for dst, rs in bydst.items():
            ps = per_sec(rs)
            if ps and max(ps.values()) >= 500: cands.append((len(rs), kind, dst, rs, ps))
    if cands:
        _, kind, dst, rs, ps = max(cands, key=lambda x: x[0])
        thr = max(ps.values()) * 0.05           # межі атаки: перша і остання секунда, де інтенсивність > 5% піку
        act = [r for r in rs if ps[int(r["t"] - t0)] > thr]
        w = window(act)
        srcs = {r["src"] for r in act}
        spoofed_hint = [s for s in srcs if ipaddress.ip_address(s).is_private]
        pk = max(ps.items(), key=lambda x: x[1])
        dos = {"detected": True, "type": kind, "target": dst, "units": len(act), **w,
               "peak_per_s": pk[1], "peak_interval_utc": utc(t0 + pk[0]),
               "avg_per_s": round(len(act) / w["duration_s"], 1), "unique_sources": len(srcs),
               "unique_sources_ratio": round(len(srcs) / len(act), 4),
               "sources_private_or_reserved": len(spoofed_hint),
               "spoofed_assessment": "ймовірно підроблені: майже кожен пакет від нового IP" if len(srcs) / len(act) > .9 else "джерела повторюються"}
        if kind == "SYN flood":
            ws = [r for r in rows if w["start_utc"] <= utc(r["t"]) <= w["end_utc"]]
            dos["syn"] = sum(1 for r in ws if r["tcp.flags"] == "0x0002")
            dos["syn_ack"] = sum(1 for r in ws if r["tcp.flags"] == "0x0012")
    res["dos"] = dos

    # ---- 4. вплив на легітимні HTTP-запити
    http = [(r["t"], float(r["http.time"])) for r in rows if r["http.time"]]
    if http and dos["detected"]:
        a, b = dos["start_utc"], dos["end_utc"]
        part = lambda f: [x for t, x in http if f(utc(t))]
        before, during, after = part(lambda u: u < a), part(lambda u: a <= u <= b), part(lambda u: u > b)
        st = lambda v: ({"n": len(v), "mean_ms": round(statistics.mean(v) * 1000, 1),
                         "median_ms": round(statistics.median(v) * 1000, 1), "max_ms": round(max(v) * 1000, 1)} if v else {"n": 0})
        res["impact"] = {"before": st(before), "during": st(during), "after": st(after),
                         "retransmissions": sum(1 for r in rows if r["tcp.analysis.retransmission"])}
    json.dump(res, sys.stdout, ensure_ascii=False, indent=2); print()


if __name__ == "__main__":
    if len(sys.argv) != 2: sys.exit("usage: investigate.py <pcap>")
    main(sys.argv[1])
