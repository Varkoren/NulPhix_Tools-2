import concurrent.futures
import ipaddress
import os
import re
import subprocess
import time

import requests

from .config import BASE_DIR, C
from .router import UA, default_gateway, find_router
from .state import load_json, save_json
from .util import ask

requests.packages.urllib3.disable_warnings()

OPEN_FILE = os.path.join(BASE_DIR, "open_doors.json")
WEB_PORTS = [(80, "http"), (443, "https"), (8080, "http"), (8443, "https"),
             (8000, "http"), (8888, "http"), (81, "http")]
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
LOGIN_RE = re.compile(
    r"type\s*=\s*[\"']password[\"']|name\s*=\s*[\"'](?:password|passwd|pass|pwd|login)[\"']"
    r"|войти|sign\s*in|log\s*in|login", re.I)


def _private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _arp_entries():
    out = []
    try:
        text = subprocess.check_output(["arp", "-a"], text=True, timeout=8)
    except Exception:
        return out
    for line in text.splitlines():
        if "incomplete" in line:
            continue
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]+)", line, re.I)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def _title(text):
    m = TITLE_RE.search(text or "")
    if not m:
        return ""
    value = re.sub(r"\s+", " ", m.group(1)).strip()
    return value[:70]


def _fetch(item):
    scheme = "https" if item["port"] in (443, 8443) else "http"
    url = f"{scheme}://{item['ip']}:{item['port']}/"
    res = dict(item, url=url, status=None, final="", title="", server="",
               auth=False, error="")
    try:
        resp = requests.get(url, timeout=3.0, verify=False, allow_redirects=True,
                            headers={"User-Agent": UA})
        body = (resp.text or "")[:150000]
        res.update(status=resp.status_code, final=resp.url,
                   title=_title(body), server=(resp.headers.get("Server") or "")[:40],
                   auth=bool(LOGIN_RE.search(body)))
    except Exception as exc:
        res["error"] = exc.__class__.__name__
    return res


def _kind(door):
    if door["error"]:
        return "no-http"
    if door["auth"]:
        return "auth"
    if door["status"] and door["status"] < 400:
        return "open"
    return "denied"


def scan_open_doors(log=print):
    targets = []
    gw = ""
    r = None
    try:
        r = find_router(None, log=lambda _: None)
    except Exception:
        r = None
    if r:
        gw = r.gw
        try:
            from .netinfo import collect_devices
            for d in collect_devices(r):
                if not d.get("online") or not d.get("ip") or d.get("is_self"):
                    continue
                targets.append({"ip": d["ip"],
                                "name": d.get("name") or d.get("mac") or d["ip"],
                                "mac": d.get("mac") or ""})
        except Exception as exc:
            log(C["ye"] + f"  список устройств не получен: {exc}" + C["r"])
        if not any(t["ip"] == gw for t in targets):
            targets.insert(0, {"ip": gw, "name": "роутер", "mac": ""})
    else:
        gw = default_gateway()
        targets.append({"ip": gw, "name": "шлюз", "mac": ""})
        for ip, mac in _arp_entries():
            if ip != gw and _private(ip):
                targets.append({"ip": ip, "name": mac, "mac": mac})
    seen = set()
    targets = [t for t in targets if not (t["ip"] in seen or seen.add(t["ip"]))]

    log(C["dim"] + f"  проверяю веб-панели на {len(targets)} адресах..." + C["r"])
    from .recon import scan_ports
    endpoints = []
    for t in targets:
        ports = scan_ports(t["ip"], WEB_PORTS, timeout=0.28, workers=8)
        for port, _ in ports:
            endpoints.append({"ip": t["ip"], "port": port, "name": t["name"],
                              "mac": t["mac"]})
    doors = []
    if endpoints:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            doors = list(ex.map(_fetch, endpoints))
    result = {"ts": int(time.time()), "gw": gw,
              "targets": len(targets), "doors": doors}
    save_json(OPEN_FILE, result)
    print_doors(result)
    return result


def print_doors(result):
    doors = result.get("doors") or []
    print()
    print(C["cy"] + "  ┌─ OPEN DOOR ─ открытые панели и сайты ───────────────┐" + C["r"])
    if not doors:
        print(C["ye"] + "  открытых веб-интерфейсов не найдено" + C["r"])
        return
    opened = [d for d in doors if _kind(d) == "open"]
    auth = [d for d in doors if _kind(d) == "auth"]
    other = [d for d in doors if _kind(d) not in ("open", "auth")]
    for d in opened:
        print(C["re"] + f"  !! БЕЗ ВХОДА  {d['url']}" + C["r"])
        print(C["dim"] + f"     {d['name'][:28]}  HTTP {d['status']}  {d['title'] or 'без заголовка'}"
              + (f"  [{d['server']}]" if d["server"] else "") + C["r"])
    for d in auth:
        print(C["gr"] + f"   вход        {d['url']}" + C["r"])
        print(C["dim"] + f"     {d['name'][:28]}  HTTP {d['status']}  {d['title'] or 'панель входа'}"
              + (f"  [{d['server']}]" if d["server"] else "") + C["r"])
    for d in other:
        print(C["dim"] + f"   порт открыт  {d['url']}  {d['error'] or 'HTTP ' + str(d['status'])}" + C["r"])
    print()
    print(C["gr"] + f"  всего: {len(doors)}  без входа: {len(opened)}  с входом: {len(auth)}" + C["r"])


def show_last():
    result = load_json(OPEN_FILE)
    if not result:
        print(C["ye"] + "  сканов ещё не было" + C["r"])
        return
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(result.get("ts", 0)))
    print(C["dim"] + f"  последний скан: {stamp}  адресов: {result.get('targets', 0)}  найдено: "
          f"{len(result.get('doors') or [])}" + C["r"])
    print_doors(result)


def show_sites():
    result = load_json(OPEN_FILE)
    if not result:
        print(C["ye"] + "  сканов ещё не было" + C["r"])
        return
    doors = result.get("doors") or []
    if not doors:
        print(C["ye"] + "  открытых сайтов нет" + C["r"])
        return
    for d in doors:
        mark = "БЕЗ ВХОДА" if _kind(d) == "open" else "вход"
        print(C["gr"] + f"  {d['url']:<34}" + C["r"] + C["dim"] + f" {mark}  {d['title']}" + C["r"])


def opendoor_menu():
    while True:
        print()
        print(C["cy"] + "  ┌─ OPEN DOOR ─ открытые панели сети ───────────────────┐" + C["r"])
        print(C["dim"] + "  веб-интерфейсы устройств: роутеры, камеры, принтеры, NAS" + C["r"])
        last = load_json(OPEN_FILE)
        if last:
            stamp = time.strftime("%H:%M", time.localtime(last.get("ts", 0)))
            print(C["dim"] + f"  последний скан: {stamp}, найдено {len(last.get('doors') or [])}" + C["r"])
        print(C["gr"] + "   1) сканировать сеть" + C["r"])
        print(C["gr"] + "   2) показать последний результат" + C["r"])
        print(C["gr"] + "   3) только ссылки (сайты)" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  door> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            scan_open_doors(log=print)
        elif choice == "2":
            show_last()
        elif choice == "3":
            show_sites()
        else:
            print(C["re"] + "  нет такого" + C["r"])
