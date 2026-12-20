# extras.py — дополнительные идеи: Watch (новые устройства), Pulse (ping-тест), Snapshot (снимок конфига)
import json
import os
import socket
import time

from .config import C, SNAPSHOT_DIR, WATCH_FILE
from .util import ask, fmt_clock, fmt_duration

# --- WATCH: сторож новых устройств --------------------------------------------

def _load_watch():
    try:
        with open(WATCH_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None


def _save_watch(data):
    tmp = WATCH_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, WATCH_FILE)


def _device_brief(d):
    marks = []
    if d.get("wifi"):
        marks.append(d.get("essid") or "wi-fi")
    if d.get("port"):
        marks.append(d["port"])
    tail = (" [" + ", ".join(marks) + "]") if marks else ""
    return f"{(d['name'] or d['mac'])[:24]:<24} {d['ip'] or '-':<15} {d['mac']}{tail}"


def watch_scan(r):
    """Сверяет текущие устройства со списком известных. Возвращает (новые, пропавшие, все)."""
    from .netinfo import collect_devices
    devs = [d for d in collect_devices(r) if not d["is_router"]]
    now = int(time.time())
    w = _load_watch() or {"known": {}, "first_run": False}
    known = w.get("known") or {}
    fresh = []
    for d in devs:
        mac = d["mac"]
        if not mac:
            continue
        if mac in known:
            known[mac]["last_seen"] = now
            if d["ip"]:
                known[mac]["ip"] = d["ip"]
            known[mac]["name"] = d["name"] or known[mac].get("name", "")
            known[mac]["online"] = d["online"]
        else:
            known[mac] = {
                "name": d["name"] or d["mac"], "ip": d["ip"], "mac": mac,
                "port": d.get("port", ""), "essid": d.get("essid", ""),
                "first_seen": now, "last_seen": now, "online": d["online"],
                "self": bool(d.get("is_self")),
            }
            fresh.append(d)
    # помечаем offline тех, кого нет среди онлайн
    online_macs = {d["mac"] for d in devs if d["online"]}
    for mac, item in known.items():
        item["online"] = mac in online_macs
        if item.get("mac") == r.gw:
            item["online"] = True
    gone = [item for item in known.values()
            if not item.get("online") and item.get("self") is False and
            (now - item.get("last_seen", 0)) < 7 * 86400]
    w["known"] = known
    w["last_scan"] = now
    w["first_run"] = True
    _save_watch(w)
    return fresh, gone, list(known.values())


def watch_menu():
    from .router import find_router
    while True:
        w = _load_watch()
        print()
        print(C["cy"] + "  ┌─ WATCH ─ сторож новых устройств в сети ────────────┐" + C["r"])
        if w:
            known = w.get("known") or {}
            on = sum(1 for x in known.values() if x.get("online"))
            print(C["dim"] + f"  известно устройств: {len(known)}  онлайн: {on}  "
                  f"последняя проверка: {fmt_clock(w.get('last_scan', 0))}" + C["r"])
        else:
            print(C["dim"] + "  база ещё не снята — первый скан запомнит всех как своих" + C["r"])
        print(C["gr"] + "   1) проверить сеть сейчас (новые / пропавшие)" + C["r"])
        print(C["gr"] + "   2) показать все известные устройства" + C["r"])
        print(C["gr"] + "   3) забыть устройство (убрать из базы)" + C["r"])
        print(C["gr"] + "   4) сбросить базу (следующий скан снова baseline)" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  watch> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            r = find_router(None, log=print)
            if not r:
                print(C["ye"] + "  роутер не найден" + C["r"])
                continue
            first = not (w and w.get("first_run"))
            fresh, gone, allk = watch_scan(r)
            if first:
                print(C["gr"] + f"  база снята: {len(allk)} устройств запомнено как свои" + C["r"])
                for d in sorted(allk, key=lambda x: x.get("ip", "")):
                    print(C["dim"] + "    " + f"{(d.get('name') or d['mac'])[:24]:<24} {d.get('ip', ''):<15} {d['mac']}" + C["r"])
            else:
                try:
                    uniq = {}
                    for d in fresh:
                        uniq[d["mac"]] = d
                    fresh = list(uniq.values())
                except Exception:
                    pass
                if fresh:
                    print(C["ye"] + f"  НОВЫЕ УСТРОЙСТВА: {len(fresh)}" + C["r"])
                    for d in fresh:
                        print(C["ye"] + "    + " + _device_brief(d) + C["r"])
                else:
                    print(C["gr"] + "  новых устройств нет" + C["r"])
                if gone:
                    print(C["dim"] + f"  сейчас не в сети: {len(gone)}" + C["r"])
                    for g in gone[:8]:
                        print(C["dim"] + f"    - {(g.get('name') or g['mac'])[:24]:<24} {g.get('ip', ''):<15} {g['mac']}  "
                              f"(был {fmt_clock(g.get('last_seen', 0))})" + C["r"])
        elif choice == "2":
            if not w:
                print(C["dim"] + "  базы нет — сначала скан (п. 1)" + C["r"])
                continue
            known = sorted((w.get("known") or {}).values(), key=lambda x: x.get("ip", ""))
            for x in known:
                mark = C["gr"] + "●" + C["r"] if x.get("online") else C["dim"] + "○" + C["r"]
                tag = (C["dim"] + " [я]" + C["r"]) if x.get("self") else ""
                print(f"  {mark} {(x.get('name') or x['mac'])[:24]:<24} {x.get('ip', ''):<15} {x['mac']}"
                      + C["dim"] + f"  первый раз {fmt_clock(x.get('first_seen', 0))}" + C["r"] + tag)
        elif choice == "3":
            if not w:
                continue
            known = sorted((w.get("known") or {}).values(), key=lambda x: x.get("ip", ""))
            for i, x in enumerate(known, 1):
                print(C["gr"] + f"  {i:>2}) " + C["r"] + f"{(x.get('name') or x['mac'])[:24]:<24} "
                      + C["dim"] + f"{x.get('ip', ''):<15} {x['mac']}" + C["r"])
            sel = ask(C["gr"] + "  кого забыть (номер или mac)" + C["r"])
            if not sel:
                continue
            mac = sel.lower()
            if sel.isdigit() and 1 <= int(sel) <= len(known):
                mac = known[int(sel) - 1]["mac"]
            if mac in w.get("known", {}):
                w["known"].pop(mac, None)
                _save_watch(w)
                print(C["gr"] + "  убрано из базы" + C["r"])
            else:
                print(C["re"] + "  не нашёл такое устройство" + C["r"])
        elif choice == "4":
            if os.path.exists(WATCH_FILE):
                os.remove(WATCH_FILE)
            print(C["gr"] + "  база сброшена" + C["r"])
        else:
            print(C["re"] + "  нет такого" + C["r"])


# --- PULSE: ping-тест ---------------------------------------------------------

def _tcp_latency(host, port, timeout=2.0):
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
        return (time.monotonic() - t0) * 1000.0
    except OSError:
        return None


def pulse_once():
    from .router import find_router
    r = find_router(None, log=None)
    gw = r.gw if r else "192.168.1.1"
    dg = None
    try:
        from .router import default_gateway
        dg = default_gateway()
    except Exception:
        pass
    print()
    print(C["cy"] + "  ┌─ PULSE ─ ping-тест сети ─────────────────────────────┐" + C["r"])
    checks = [
        ("роутер (панель)", gw, 80),
        ("локальный шлюз", dg, 80) if dg and dg != gw else None,
        ("DNS 1.1.1.1", "1.1.1.1", 443),
        ("DNS 8.8.8.8", "8.8.8.8", 53),
        ("Cloudflare 1.0.0.1", "1.0.0.1", 443),
    ]
    checks = [c for c in checks if c]
    ok_cnt = 0
    for label, host, port in checks:
        ms = _tcp_latency(host, port)
        if ms is not None:
            ok_cnt += 1
            color = C["gr"] if ms < 150 else (C["ye"] if ms < 500 else C["re"])
            print(C["gr"] + f"  {label:<24}" + C["r"] + color + f"{ms:6.1f} мс" + C["r"])
        else:
            print(C["gr"] + f"  {label:<24}" + C["r"] + C["re"] + "  недоступен" + C["r"])
    # DNS-резолв
    for host in ("example.com", "ya.ru"):
        t0 = time.monotonic()
        try:
            socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            ms = (time.monotonic() - t0) * 1000.0
            print(C["gr"] + f"  DNS {host:<20}" + C["r"] + C["gr"] + f"{ms:6.1f} мс" + C["r"]
                  + C["dim"] + "  resolving" + C["r"])
        except OSError as e:
            print(C["gr"] + f"  DNS {host:<20}" + C["r"] + C["re"] + f"  не резолвится ({e.__class__.__name__})" + C["r"])
    # HTTPS-проверка через requests
    try:
        import requests
        t0 = time.monotonic()
        resp = requests.get("https://www.wikipedia.org/", timeout=6, stream=True)
        ms = (time.monotonic() - t0) * 1000.0
        resp.close()
        print(C["gr"] + "  HTTPS wikipedia.org       " + C["r"] + C["gr"] + f"{ms:6.1f} мс" + C["r"]
              + C["dim"] + f"  http {resp.status_code}" + C["r"])
        net = resp.status_code < 500
    except Exception:
        print(C["gr"] + "  HTTPS wikipedia.org       " + C["r"] + C["re"] + "  недоступен" + C["r"])
        net = False
    print()
    if net and ok_cnt >= 2:
        print(C["gr"] + "  интернет работает" + C["r"])
    elif not net:
        print(C["ye"] + "  интернет не отвечает — проверь: активен ли PANIC / блокировку locker?" + C["r"])
    else:
        print(C["ye"] + "  часть узлов недоступна — сеть нестабильна" + C["r"])


def pulse_menu():
    while True:
        print()
        print(C["cy"] + "  ┌─ PULSE ─ ping-тест сети ─────────────────────────────┐" + C["r"])
        print(C["dim"] + "  проверяет роутер, шлюз, DNS-резолв и HTTPS" + C["r"])
        print(C["gr"] + "   1) проверить сейчас" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  pulse> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            pulse_once()
        else:
            print(C["re"] + "  нет такого" + C["r"])


# --- SNAPSHOT: снимок конфига -------------------------------------------------

def _collect_config(r):
    from .gate import get_ssid_config
    from .netinfo import get_lan_cfg
    from .panic import get_mac_rules
    from .locker import dns_hosts, get_filter_global, get_url_rules

    info = {}
    xml = r.get_data("statusMgr", "devmgr_statusmgr_lua.lua")
    from .router import parse_xml_instances
    dev = (parse_xml_instances(xml, "OBJ_DEVINFO_ID") or [{}])[0]
    info = {
        "manufacturer": dev.get("ManuFacturer", ""), "model": dev.get("ModelName", ""),
        "software": dev.get("SoftwareVer", ""), "software_ext": dev.get("SoftwareVerExtent", ""),
        "hardware": dev.get("HardwareVer", ""), "serial": dev.get("SerialNumber", ""),
        "ver_date": dev.get("VerDate", ""),
    }
    ssids = []
    for a in (get_ssid_config(r) or []):
        raw = a.get("raw") or {}
        ssids.append({
            "inst_id": a["inst_id"], "enable": a["enable"], "essid": a["essid"],
            "band": a.get("band", ""), "hidden": a.get("hidden", False),
            "isolation": raw.get("VapIsolationEnable", "0"),
            "max_users": raw.get("MaxUserNum", ""), "beacon": raw.get("BeaconType", ""),
            "psk_set": bool(a.get("psk")), "psk_len": len(a.get("psk") or ""),
        })
    wps = []
    for d in (parse_xml_instances(r.get_data("wps", "wlan_wps_lua.lua"), "OBJ_WPS_ID") or []):
        wps.append({"inst": d.get("_InstID", ""), "enable": d.get("Enable", "0"),
                    "mode": d.get("WPSMode", "")})
    return {
        "gw": r.gw,
        "ts": int(time.time()),
        "info": info,
        "lan": get_lan_cfg(r) or {},
        "filter_global": get_filter_global(r) or {},
        "url_rules": [{"name": x["name"], "url": x["url"]} for x in (get_url_rules(r) or [])],
        "mac_rules": [{"name": x["name"], "src": x["src"], "type": x["type"],
                       "protocol": x["protocol"], "dst": x["dst"]} for x in (get_mac_rules(r) or [])],
        "dns_hosts": [{"host": h.get("HostName", ""), "ip": h.get("IPAddress", "")}
                      for h in (dns_hosts(r) or [])],
        "ssids": ssids,
        "wps": wps,
    }


def _list_snapshots():
    if not os.path.isdir(SNAPSHOT_DIR):
        return []
    files = sorted(f for f in os.listdir(SNAPSHOT_DIR) if f.endswith(".json"))
    return [os.path.join(SNAPSHOT_DIR, f) for f in files]


def snapshot_make(r):
    os.makedirs(SNAPSHOT_DIR, exist_ok=True)
    cfg = _collect_config(r)
    name = time.strftime("snapshot_%Y%m%d_%H%M%S.json")
    path = os.path.join(SNAPSHOT_DIR, name)
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    print(C["gr"] + f"  снапшот сохранён: {path}" + C["r"])
    print(C["dim"] + f"    SSID {len(cfg['ssids'])}, URL-правил {len(cfg['url_rules'])}, "
          f"MAC-правил {len(cfg['mac_rules'])}, DNS {len(cfg['dns_hosts'])}  (пароли не сохраняются)" + C["r"])
    return path


def _diff(a, b, prefix=""):
    out = []
    keys = sorted(set(a) | set(b))
    for k in keys:
        va, vb = a.get(k), b.get(k)
        if isinstance(va, dict) and isinstance(vb, dict):
            out += _diff(va, vb, prefix + k + ".")
        elif va != vb:
            out.append(f"{prefix}{k}: {va} -> {vb}")
    return out


def snapshot_show():
    files = _list_snapshots()
    if not files:
        print(C["dim"] + "  снапшотов ещё нет" + C["r"])
        return
    print(C["dim"] + f"  снапшотов: {len(files)} (последние 10):" + C["r"])
    for p in files[-10:]:
        try:
            d = json.load(open(p))
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(d.get("ts", 0)))
            extra = "  изменён" if os.path.getmtime(p) > d.get("ts", 0) + 5 else ""
            print(C["gr"] + f"  {os.path.basename(p):<32}" + C["r"] + C["dim"] + f"{when}  gw {d.get('gw', '?')}{extra}" + C["r"])
        except (OSError, json.JSONDecodeError):
            print(C["re"] + f"  {os.path.basename(p)} — битый" + C["r"])
    if len(files) >= 2:
        try:
            a = json.load(open(files[-2]))
            b = json.load(open(files[-1]))
            diffs = [x for x in _diff(a, b) if not x.startswith(("ts:", "gw:"))]
            print()
            if diffs:
                print(C["ye"] + "  изменения между двумя последними снимками:" + C["r"])
                for x in diffs[:24]:
                    print(C["dim"] + "    " + x + C["r"])
            else:
                print(C["gr"] + "  между двумя последними снимками изменений нет" + C["r"])
        except (OSError, json.JSONDecodeError):
            pass


def snapshot_menu():
    from .router import find_router
    while True:
        print()
        print(C["cy"] + "  ┌─ SNAPSHOT ─ снимок конфига роутера ─────────────────┐" + C["r"])
        print(C["dim"] + "  фильтры, DNS, Wi-Fi (без паролей) — чтобы видеть, что изменилось" + C["r"])
        print(C["gr"] + "   1) сделать снапшот сейчас" + C["r"])
        print(C["gr"] + "   2) список снапшотов и разница двух последних" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  snapshot> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            r = find_router(None, log=print)
            if not r:
                print(C["ye"] + "  роутер не найден" + C["r"])
                continue
            print(C["dim"] + "  собираю конфиг..." + C["r"])
            snapshot_make(r)
        elif choice == "2":
            snapshot_show()
        else:
            print(C["re"] + "  нет такого" + C["r"])


# --- IDEAS: остальные идеи ----------------------------------------------------

IDEAS = [
    ("AdShield", "в разработке",
     "DNS-блок рекламы/трекеров для всех устройств: готовые списки + свои, "
     "через ту же DNS-таблицу и URL-фильтр (лимит 50/50)."),
    ("Focus", "в разработке",
     "режим фокуса: на время сессии режет соцсети/игры выбранным устройствам, "
     "таймер и автовозврат — как у PANIC/GATE."),
    ("Lock", "в разработке",
     "профиль «родительский контроль»: расписание блока по устройствам "
     "(вечер/ночь/учёба) через MAC-фильтр и DNS."),
    ("LoG", "в разработке",
     "журнал событий роутера: кто подключался, какие правила менялись, "
     "сравнение со снапшотами."),
]


def ideas_menu():
    while True:
        print()
        print(C["cy"] + "  ┌─ IDEAS ─ остальные идеи ─────────────────────────────┐" + C["r"])
        for i, (name, status, _) in enumerate(IDEAS, 1):
            tag = C["ye"] + f"[{status}]" + C["r"] if status != "готово" else C["gr"] + "[ok]" + C["r"]
            print(C["gr"] + f"   {i}) {name:<10}" + C["r"] + " " + tag)
        print(C["gr"] + "   v) подробнее" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  ideas> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "v" or choice == "V":
            for name, status, desc in IDEAS:
                print()
                print(C["cy"] + f"  {name}" + C["r"] + C["dim"] + f"  [{status}]" + C["r"])
                print(C["gr"] + "    " + desc + C["r"])
        elif choice.isdigit() and 1 <= int(choice) <= len(IDEAS):
            name, status, desc = IDEAS[int(choice) - 1]
            print()
            print(C["cy"] + f"  {name} " + C["r"] + C["ye"] + f"— {status}" + C["r"])
            print(C["gr"] + "  " + desc + C["r"])
        else:
            print(C["re"] + "  нет такого" + C["r"])
