"""ЛР2. Інвентаризація та перевірка контейнерної мережі проєкту ЛР1 через SSH:
Docker CLI (Paramiko) та Docker Engine API (Docker SDK for Python)."""
import argparse
import csv
import json
import os
import re
import time
from datetime import datetime

import docker
import paramiko
import requests

PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"

# Шаблон docker inspect: 1-й рядок - дані контейнера, далі по рядку "мережа|IP"
INSPECT_FORMAT = (
    "'{{index .Config.Labels \"" + SERVICE_LABEL + "\"}}|{{.Config.Image}}|"
    "{{.State.Status}}|{{.State.StartedAt}}\n"
    "{{range $name, $net := .NetworkSettings.Networks}}{{$name}}|{{$net.IPAddress}}\n{{end}}'"
)


def get_args():
    p = argparse.ArgumentParser(description="Інвентаризація і моніторинг проєкту ЛР1")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=2222)
    p.add_argument("--user", default=os.environ.get("LAB2_USER"))
    p.add_argument("--project", default="lab1")
    p.add_argument("--url", default="http://127.0.0.1:8080/")
    p.add_argument("--monitor", action="store_true", help="періодичний моніторинг")
    p.add_argument("--interval", type=int, default=10, help="інтервал моніторингу, с")
    args = p.parse_args()
    if not args.user:
        p.error("вкажіть --user або змінну середовища LAB2_USER")
    return args


# ---------- SSH / CLI ----------
def connect(args):
    ssh = paramiko.SSHClient()
    ssh.load_system_host_keys()  # довіряємо лише хостам із known_hosts
    ssh.connect(args.host, port=args.port, username=args.user, timeout=10)
    return ssh


def run(ssh, command, check=True):
    """Виконує команду через SSH; ненульовий код виходу -> виняток."""
    _, stdout, stderr = ssh.exec_command(command, timeout=20)
    out = stdout.read().decode()
    err = stderr.read().decode().strip()
    code = stdout.channel.recv_exit_status()
    if code != 0 and check:
        raise RuntimeError(f"команда завершилась з кодом {code}: {command}\n{err}")
    return out


def parse_inspect(text):
    lines = text.splitlines()
    service, image, state, started = lines[0].split("|")
    networks = {}
    for line in lines[1:]:
        if "|" in line:
            name, ip = line.split("|", 1)
            networks[name] = "" if ip == "invalid IP" else ip  # для зупиненого контейнера
    return service, image, state, started, networks


def parse_ports(text):
    ports = []
    for line in text.splitlines():
        if "->" not in line:
            continue
        container_port, host_part = [s.strip() for s in line.split("->")]  # "80/tcp", "[::]:8080"
        host_ip, host_port = host_part.rsplit(":", 1)  # ділимо по ОСТАННІЙ двокрапці (IPv6)
        ports.append({"container_port": container_port,
                      "host_ip": host_ip.strip("[]"), "host_port": host_port})
    return ports


def collect_cli(ssh, project):
    cmd = ("docker ps -a --no-trunc --filter label=" + PROJECT_LABEL + "=" + project
           + " --format '{{.ID}}'")
    containers = []
    for cid in run(ssh, cmd).split():
        service, image, state, started, networks = parse_inspect(
            run(ssh, "docker inspect --format " + INSPECT_FORMAT + " " + cid))
        ports = parse_ports(run(ssh, "docker port " + cid, check=False))  # у зупиненого порожньо
        containers.append({"service": service, "id": cid, "image": image, "state": state,
                           "started_at": started, "networks": networks, "ports": ports})
    return containers


# ---------- Docker Engine API ----------
def api_client(args):
    return docker.DockerClient(base_url=f"ssh://{args.user}@{args.host}:{args.port}",
                               version="auto", timeout=20)


def api_list(client, project):
    return client.containers.list(all=True, filters={"label": PROJECT_LABEL + "=" + project})


def collect_api(client, project):
    containers = []
    for c in api_list(client, project):
        a = c.attrs
        networks = {n: v["IPAddress"] for n, v in a["NetworkSettings"]["Networks"].items()}
        ports = []
        # Ports: {"80/tcp": [{"HostIp": "::", "HostPort": "8080"}], "6379/tcp": None}
        for container_port, bindings in (a["NetworkSettings"]["Ports"] or {}).items():
            for b in bindings or []:  # None = порт лише оголошений, не опублікований
                ports.append({"container_port": container_port,
                              "host_ip": b["HostIp"], "host_port": b["HostPort"]})
        containers.append({"service": a["Config"]["Labels"][SERVICE_LABEL], "id": a["Id"],
                           "image": a["Config"]["Image"], "state": a["State"]["Status"],
                           "started_at": a["State"]["StartedAt"], "networks": networks,
                           "ports": ports})
    return containers


# ---------- Спільна структура, перевірки ----------
def make_snapshot(source, host, project, containers):
    return {"source": source, "host": host, "project": project,
            "collected_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "containers": sorted(containers, key=lambda c: (c["service"], c["id"]))}


def check_network(snapshot):
    table, violations = {}, []
    for c in snapshot["containers"]:
        for net, ip in c["networks"].items():
            table.setdefault(net, []).append(f"{c['service']} ({ip})")
        if c["service"] == "proxy" and not c["ports"]:
            violations.append("proxy: немає опублікованого порту")
        if c["service"] != "proxy":
            for p in c["ports"]:
                violations.append(f"{c['service']}: {p['host_ip']}:{p['host_port']} -> {p['container_port']}")
    return table, violations


def http_get(url):
    start = time.time()
    try:
        r = requests.get(url, timeout=5)
        m = re.search(r"Visits:\s*(\d+)", r.text)
        return r.status_code, round(time.time() - start, 4), int(m.group(1)) if m else None
    except requests.RequestException:
        return None, round(time.time() - start, 4), None


def normalize(snapshot):
    """Ключ - повний ID; порти - множина рядків; стан - нижній регістр."""
    result = {}
    for c in snapshot["containers"]:
        ports = {f"{p['container_port']} {p['host_ip']}:{p['host_port']}" for p in c["ports"]}
        result[c["id"]] = {"service": c["service"], "state": c["state"].lower(),
                           "networks": dict(c["networks"]), "ports": ports}
    return result


def compare(cli, api):
    a, b = normalize(cli), normalize(api)
    diffs = [f"{a[i]['service']}: є лише в CLI" for i in a if i not in b]
    diffs += [f"{b[i]['service']}: є лише в API" for i in b if i not in a]
    for i in a:
        if i in b:
            for field in ("state", "networks", "ports"):
                if a[i][field] != b[i][field]:
                    diffs.append(f"{a[i]['service']}: {field} CLI={a[i][field]} API={b[i][field]}")
    return diffs


def save_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        csv.writer(f, delimiter=";").writerows(rows)


# ---------- Основний режим (пункти 1-8) ----------
def full_run(args):
    ssh, client = connect(args), api_client(args)
    try:
        host = run(ssh, "hostname").strip()
        cli = make_snapshot("cli", host, args.project, collect_cli(ssh, args.project))
        api = make_snapshot("api", host, args.project, collect_api(client, args.project))
        if not api["containers"]:
            raise RuntimeError(f"контейнерів проєкту {args.project} не знайдено")
        print(f"Хост: {host}, проєкт: {args.project}")
        print(f"Знайдено контейнерів: CLI={len(cli['containers'])}, API={len(api['containers'])}")

        diffs = compare(cli, api)
        if diffs:  # перевірка відмінностей повторним збором
            print("Відмінності:", *diffs, sep="\n  ")
            cli = make_snapshot("cli", host, args.project, collect_cli(ssh, args.project))
            api = make_snapshot("api", host, args.project, collect_api(client, args.project))
            diffs = compare(cli, api)
            print("Після повторного збору:",
                  "відмінності залишились - можлива помилка обробки" if diffs
                  else "відмінності зникли - змінився стан контейнерів між опитуваннями")
        else:
            print(f"Порівняння CLI/API: збігаються ({len(api['containers'])} контейнерів: "
                  "склад, стани, мережі, порти)")
    finally:
        client.close()
        ssh.close()

    with open("inventory.json", "w", encoding="utf-8") as f:
        json.dump({"cli": cli, "api": api}, f, ensure_ascii=False, indent=2)
    print("Збережено inventory.json")

    table, violations = check_network(api)
    print("\nМережа -> підключені контейнери:")
    for net, items in table.items():
        print(f"  {net}: {', '.join(items)}")
    print("Публікація портів:", "відповідає вимогам (на хост опубліковано лише proxy)"
          if not violations else "ПОРУШЕННЯ: " + "; ".join(violations))

    r1, r2 = http_get(args.url), http_get(args.url)
    print("\nHTTP-перевірка через proxy:")
    for i, (status, sec, visits) in enumerate((r1, r2), 1):
        print(f"  запит {i}: статус {status}, час {sec} с, Visits {visits}")
    path_ok = (r1[0] == 200 and r2[0] == 200 and r1[2] is not None and r2[2] == r1[2] + 1)
    print("Шлях proxy -> app -> db", "працює (лічильник зріс на 1)" if path_ok else "НЕ підтверджено")

    rows = [["перевірка", "результат", "деталі"],
            ["Порівняння CLI/API", "OK" if not diffs else "РІЗНИЦЯ",
             "склад, стани, мережі, порти збігаються" if not diffs else "; ".join(diffs)]]
    rows += [[f"Контейнер {c['service']}", c["state"], c["id"][:12]] for c in api["containers"]]
    rows += [[f"Мережа {n}", len(v), ", ".join(v)] for n, v in table.items()]
    rows.append(["Публікація портів", "OK" if not violations else "ПОРУШЕННЯ",
                 "на хост опубліковано лише proxy" if not violations else "; ".join(violations)])
    rows += [[f"HTTP-запит {i}", s, f"{t} с, Visits {v}"] for i, (s, t, v) in enumerate((r1, r2), 1)]
    rows.append(["Шлях proxy -> app -> db", "OK" if path_ok else "ПОМИЛКА",
                 "лічильник зріс на 1" if path_ok else "лічильник не підтвердив шлях"])
    save_csv("report.csv", rows)
    print("\nЗбережено report.csv")


# ---------- Моніторинг (додаткове завдання) ----------
def monitor(args):
    client = api_client(args)
    containers = api_list(client, args.project)
    services = sorted({c.labels[SERVICE_LABEL] for c in containers})
    print(f"Моніторинг кожні {args.interval} с, запис у monitoring.csv. Зупинка: Ctrl+C")
    with open("monitoring.csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f, delimiter=";")
        header = ["time"] + services + ["http_status"]
        writer.writerow(header)
        print(" ", *header)
        try:
            while True:
                row = [datetime.now().strftime("%Y-%m-%d %H:%M:%S")]
                for s in services:
                    states = []
                    for c in containers:
                        if c.labels[SERVICE_LABEL] == s:
                            try:
                                c.reload()  # оновлює стан із Docker
                                states.append(c.status)
                            except docker.errors.NotFound:
                                states.append("removed")
                    row.append("+".join(states))
                status = http_get(args.url)[0]
                row.append(status if status is not None else "ERROR")  # помилка не зупиняє цикл
                writer.writerow(row)
                f.flush()
                print(" ", *row)
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("Моніторинг зупинено")
        finally:
            client.close()


if __name__ == "__main__":
    arguments = get_args()
    try:
        monitor(arguments) if arguments.monitor else full_run(arguments)
    except (paramiko.SSHException, OSError, RuntimeError, docker.errors.DockerException) as e:
        print(f"ПОМИЛКА: не вдалося зібрати дані з {arguments.host}:{arguments.port} - {e}")
        raise SystemExit(1)
