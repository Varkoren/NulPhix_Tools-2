# recon.py — аудит сети: устройства, открытые порты, слабые места Wi-Fi/админки/прошивки
import concurrent.futures
import datetime
import socket
import time

from .config import C, MAX_DNS_HOSTS, MAX_URL_RULES
from .gate import get_ssid_config
from .locker import dns_hosts, get_filter_global, get_url_rules
from .netinfo import collect_devices, get_lan_cfg
from .router import default_gateway, parse_xml_instances, tcp_open
from .util import ask

PORTS_ROUTER = [
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (53, "dns"), (80, "http"),
    (443, "https"), (445, "smb"), (554, "rtsp"), (1900, "upnp"), (3389, "rdp"),
    (5000, "http/upnp"), (5555, "adb"), (7547, "tr-069"), (8000, "http-alt"),
    (8080, "http-alt"), (8291, "mikrotik"),
]
PORTS_DEVICE = [
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (80, "http"), (443, "https"),
    (445, "smb"), (3389, "rdp"), (5555, "adb"), (5900, "vnc"),
    (7547, "tr-069"), (8080, "http-alt"),
]
ROUTER_HINT_WORDS = ("tenda", "extender", "repeater", "router", "mesh",
                     "tp-link", "tplink", "keenetic", "asus", "xiaomi",
                     "netgear", "d-link", "dlink", "mikrotik", "ubiquiti",
                     "openwrt", "wifi", "wi-fi", "ax", "n300", "ac1200")
COMMON_PASSWORDS = {
    "12345678", "123456789", "1234567890", "87654321", "11111111", "00000000",
    "password", "qwerty123", "admin123", "wifi1234", "!@#$%12345",
}
SEVERITY = {
    "high": (C["re"] + "!! HIGH  ", lambda: C["re"]),
    "med": (C["ye"] + " ! MED   ", lambda: C["ye"]),
    "low": (C["bl"] + " · LOW   ", lambda: C["bl"]),
    "ok": (C["gr"] + " ✓ OK    ", lambda: C["gr"]),
    "info": (C["dim"] + "   INFO  ", lambda: C["dim"]),
}


# --- данные ------------------------------------------------------------------

def get_device_info(r):
    xml = r.get_data("statusMgr", "devmgr_statusmgr_lua.lua")
    dev = (parse_xml_instances(xml, "OBJ_DEVINFO_ID") or [{}])[0]
    usage = (parse_xml_instances(xml, "OBJ_CPUMEMUSAGE_ID") or [{}])[0]
    uptime = (parse_xml_instances(xml, "OBJ_POWERONTIME_ID") or [{}])[0]
    return {
        "manufacturer": dev.get("ManuFacturer", ""),
        "model": dev.get("ModelName", ""),
        "software": dev.get("SoftwareVer", ""),
        "software_ext": dev.get("SoftwareVerExtent", ""),
        "hardware": dev.get("HardwareVer", ""),
        "boot": dev.get("BootVer", ""),
        "serial": dev.get("SerialNumber", ""),
        "ver_date": dev.get("VerDate", ""),
        "cpu": usage.get("CpuUsage2") or usage.get("CpuUsage1") or "",
        "mem": usage.get("MemUsage", ""),
        "uptime": uptime.get("PowerOnTime", ""),
    }


def get_wan_info(r):
    xml = r.get_data("ethWanStatus", "wan_internetstatus_lua.lua",
                     extra="&TypeUplink=2&pageType=1")
    d = (parse_xml_instances(xml, "ID_WAN_COMFIG") or [{}])[0]
    return {
        "status": d.get("ConnStatus", ""),
        "ip": d.get("IPAddress", ""),
        "gw": d.get("GateWay", ""),
        "dns": [x for x in (d.get("DNS1", ""), d.get("DNS2", ""), d.get("DNS3", ""))
                if x and x != "0.0.0.0"],
        "uptime": d.get("UpTime", ""),
        "error": d.get("ConnError", ""),
    }


def get_wps_info(r):
    insts = parse_xml_instances(r.get_data("wps", "wlan_wps_lua.lua"), "OBJ_WPS_ID") or []
    return [{"inst": d.get("_InstID", ""), "enable": d.get("Enable", "0") == "1",
             "mode": d.get("WPSMode", "")} for d in insts]


def get_second_ip(r):
    xml = r.get_data("lanMgrIpv4", "Localnet_LanMgrIpv4_SecondIP_lua.lua")
    d = (parse_xml_instances(xml, "OBJ_BRGRP2ndIP_ID") or [{}])[0]
    return {"enable": d.get("SecEnable", "0") == "1"}


def scan_ports(ip, ports, timeout=0.35, workers=12):
    found = []

    def probe(item):
        port, name = item
        return (port, name) if tcp_open(ip, port, timeout) else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(probe, ports):
            if res:
                found.append(res)
    return sorted(found)


# --- анализ ------------------------------------------------------------------

def fmt_uptime(sec):
    try:
        sec = int(sec)
    except (TypeError, ValueError):
        return "?"
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f"{d} д {h} ч {m} мин" if d else f"{h} ч {m} мин"


def psk_weakness(psk, enabled):
    """Возвращает (уровень, текст) для PSK или None."""
    if not psk:
        return None
    if psk in COMMON_PASSWORDS:
        return "high", "пароль из словаря/дефолтный"
    if psk.isdigit():
        if len(psk) <= 8:
            return "high", f"только цифры, {len(psk)} знаков — перебором за минуты/часы"
        if len(psk) <= 10:
            return "med", f"только цифры, {len(psk)} знаков — перебором реально"
        return "low", f"только цифры, {len(psk)} знаков — лучше буквы+цифры"
    if len(psk) < 10:
        return "med", f"короткий пароль ({len(psk)} знаков)"
    if any(w in psk.lower() for w in ("wifi", "password", "admin", "qwerty", "nullphyx")):
        return "med", "словарное слово в пароле"
    if not enabled:
        return "low", "дефолтный пароль выключенной сети"
    return None


def vendor_hint(name):
    low = (name or "").lower()
    for w in ("tenda", "tp-link", "tplink", "keenetic", "asus", "xiaomi", "netgear",
              "d-link", "dlink", "mikrotik", "extender", "repeater", "mesh"):
        if w in low:
            return w
    return ""


def analyze(r, report):
    """Собирает список находок: [{level, title, detail}] + список устройств/портов."""
    findings = []

    def add(level, title, detail=""):
        findings.append({"level": level, "title": title, "detail": detail})

    info = report["info"]
    ssids = report["ssids"] or []
    wps = report["wps"] or []
    dg = report["default_gw"]
    devs = report["devices"]
    lan = report["lan"] or {}
    mac_self = report.get("mac_self", "")

    # админка
    add("high", "админка роутера: admin / admin",
        "вход выполнен дефолтной парой — любой в этой сети может управлять роутером, "
        "менять DNS/фильтры и перехватывать сессию. Смени пароль в Administration → User Management")

    # прошивка
    vd = info.get("ver_date", "")
    years = None
    try:
        dt = datetime.datetime.strptime(vd.strip(), "%Y-%m-%d %H:%M:%S")
        years = (datetime.datetime.now() - dt).days / 365.25
    except ValueError:
        pass
    if years is not None and years >= 2.0:
        add("high" if years >= 3 else "med", f"прошивка {info.get('software', '?')} от {vd[:10]}",
            f"ей {years:.1f} лет — вероятны известные уязвимости ONT/TR-069. "
            "Проверь обновление у провайдера, не выставляй панель в интернет")
    elif info.get("software"):
        add("low", f"прошивка {info.get('software')} от {vd[:10]}",
            "свежесть проверить у провайдера")

    # Wi-Fi
    enabled_aps = [a for a in ssids if a["enable"]]
    bands = {a["band"] for a in enabled_aps}
    for a in ssids:
        raw = a.get("raw") or {}
        psk = a.get("psk", "")
        weak = psk_weakness(psk, a["enable"])
        enc = raw.get("11iEncryptType", "") + "/" + raw.get("WPAEncryptType", "")
        beacon = raw.get("BeaconType", "")
        name = f"{a['essid'] or a['inst_id']} ({a['inst_id']}, {a.get('band') or '?'})"
        if a["enable"]:
            if weak and weak[0] in ("high", "med"):
                add(weak[0], f"слабый Wi-Fi пароль: {name}", weak[1] + " — смени на 14+ символов")
            elif weak:
                add("low", f"Wi-Fi пароль: {name}", weak[1])
            if "WEP" in beacon or "TKIP" in raw.get("WPAEncryptType", "") and "AES" not in raw.get("11iEncryptType", ""):
                add("high", f"устаревшее шифрование: {name}", f"{beacon} {enc}")
            elif raw.get("11iEncryptType") == "AESEncryption" and raw.get("WPAAuthMode") == "PSKAuthentication":
                pass
            else:
                add("low", f"проверь шифрование: {name}", f"BeaconType={beacon} {enc}")
            if a.get("hidden"):
                add("info", f"скрытый SSID: {name}", "скрытие SSID не защита, но уменьшает шум")
            if raw.get("VapIsolationEnable", "0") != "1":
                add("low", f"нет изоляции клиентов: {name}",
                    "устройства в Wi-Fi видят друг друга — включи VapIsolationEnable (изоляция AP)")
        else:
            if weak and weak[0] == "high":
                add("info", f"выключенный AP с дефолтным паролем: {name}",
                    "если включить как есть — пароль мгновенно подберут; лучше задать свой при включении")
    if len(bands) >= 2 and all(b in bands for b in ("2.4GHz", "5GHz")):
        add("ok", "двухдиапазонный Wi-Fi", "2.4 ГГц + 5 ГГц включены")
    # WPS
    wps_on = [w for w in wps if w["enable"]]
    if wps_on:
        add("med", "WPS включён: " + ", ".join(w["inst"] for w in wps_on),
            "WPS (PIN/PBC) позволяет подобрать ключ или подключиться без пароля — "
            "выключи в WLAN → WPS, если не пользуешься кнопкой")
    # WAN
    wan = report.get("wan") or {}
    if wan.get("status"):
        add("info", f"WAN: {wan.get('status')}  IP {wan.get('ip') or '?'}  gw {wan.get('gw') or '?'}",
            f"DNS {', '.join(wan.get('dns') or [])}; uptime {fmt_uptime(wan.get('uptime'))}")
        if wan.get("ip", "").startswith(("10.", "100.6", "100.7", "192.168.", "172.")):
            pass
    # фильтры
    fg = report.get("filter_global") or {}
    mac_rules = report.get("mac_rules") or []
    url_rules = report.get("url_rules") or []
    if fg.get("UrlFilterEnable") == "1":
        foreign = [x for x in url_rules if not (x.get("name") or "").upper().startswith("NX_")]
        msg = f"правил {len(url_rules)}, чужих {len(foreign)}, режим {'White List' if fg.get('UrlFilterTarget') != '0' else 'Black List'}"
        if foreign:
            add("med", "URL-фильтр включён с чужими правилами", msg + ": " + ", ".join(
                f"{x['name']}={x['url']}" for x in foreign[:8]))
        else:
            add("info", "URL-фильтр включён (правила NULPHYX)", msg)
    if fg.get("MacFilterEnable") == "1":
        add("med" if mac_rules else "low", "MAC-фильтр включён",
            f"правил {len(mac_rules)}, режим {fg.get('MacFilterTarget')}: " +
            ", ".join(f"{x['name']}={x['src']}" for x in mac_rules[:8]))
    # DNS
    hosts = report.get("dns_hosts")
    if hosts is not None:
        add("info", f"DNS-таблица: {len(hosts)}/{MAX_DNS_HOSTS} записей, "
                     f"URL-фильтр: {len(url_rules)}/{MAX_URL_RULES} правил",
            "чужие DNS-записи на LAN-адреса могут быть чужим блоком или перехватом")
    # второй роутер / вложенная сеть
    if dg and dg != r.gw:
        add("med", f"ты не в основной сети: шлюз {dg}, а панель ONT на {r.gw}",
            "трафик идёт через второй роутер (двойной NAT). Устройства из-за него "
            "не видны в основной LAN; блокировки и MAC-фильтр применяй к ONT")
    else:
        add("ok", f"основная сеть: шлюз {r.gw} (панель ONT)")
    router_like = [d for d in devs
                   if not d["is_router"] and not d["is_self"]
                   and vendor_hint(d.get("hostname") or d.get("name") or "")]
    if router_like:
        add("med", "в LAN найден второй роутер/репитер",
            ", ".join(f"{d['hostname'] or d['name']} {d['ip']} ({d['port'] or '?'}) {d['mac']}"
                      for d in router_like[:4]) + " — он раздаёт свою подсеть и прячет свои устройства")
    if report.get("second_ip"):
        add("low", "включён Second IP на LAN", "вторая подсеть на LAN-порту — проверь, нужна ли")
    # устройства
    online = [d for d in devs if d["online"]]
    unknown = [d for d in online if not d["hostname"] and d["is_self"] is False
               and not d["is_router"]]
    add("info", f"устройств в сети: {len(online)} онлайн, всего в аренде/ARP {len(devs)}",
        ("без имени: " + ", ".join(d["mac"] for d in unknown[:6])) if unknown else "")
    weak_rssi = [d for d in online if d.get("rssi") and int_or(d["rssi"], 0) < -78]
    if weak_rssi:
        add("low", f"слабый Wi-Fi сигнал у {len(weak_rssi)} устр.",
            ", ".join(f"{d['name']} {d['rssi']} dBm" for d in weak_rssi[:5]))
    # порты
    router_ports = report.get("router_ports") or []
    risky = [p for p in router_ports if p[0] in (21, 22, 23, 7547, 5555, 8291)]
    if risky:
        add("med", "на роутере открыты служебные порты: " +
            ", ".join(f"{p}/{n}" for p, n in risky),
            "telnet/ftp/tr-069 на LAN — путь для взлома; закрой в Administration/Security, если не нужно")
    elif router_ports:
        add("ok", "на роутере открыты только обычные порты: " +
            ", ".join(f"{p}/{n}" for p, n in router_ports))
    for d in devs:
        dports = (d.get("open_ports") or [])
        bad = [p for p in dports if p[0] in (21, 22, 23, 3389, 5555, 5900)]
        if bad and not d["is_self"]:
            add("med", f"открытые порты на устройстве {d['name']} ({d['ip'] or d['mac']}): " +
                ", ".join(f"{p}/{n}" for p, n in bad),
                "удалённый доступ/отладка — лучше закрыть, если не используешь")
    return findings


def int_or(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


# --- сборка отчёта ------------------------------------------------------------

def gather(r, scan_device_ports=True, log=print):
    report = {}
    report["gw"] = r.gw
    report["default_gw"] = default_gateway()
    report["info"] = get_device_info(r)
    report["wan"] = get_wan_info(r)
    report["lan"] = get_lan_cfg(r) or {}
    report["ssids"] = get_ssid_config(r) or []
    report["wps"] = get_wps_info(r)
    report["second_ip"] = get_second_ip(r).get("enable", False)
    report["filter_global"] = get_filter_global(r) or {}
    report["url_rules"] = get_url_rules(r) or []
    report["dns_hosts"] = dns_hosts(r)
    from .router import local_mac
    report["mac_self"] = local_mac(r.gw)
    if log:
        log(C["dim"] + "  читаю устройства (DHCP/ARP/Wi-Fi)..." + C["r"])
    devs = collect_devices(r)
    report["devices"] = devs
    if log:
        log(C["dim"] + f"  сканирую порты роутера {r.gw}..." + C["r"])
    report["router_ports"] = scan_ports(r.gw, PORTS_ROUTER)
    if scan_device_ports:
        targets = [d for d in devs if d["online"] and d["ip"] and not d["is_router"]]
        if log:
            log(C["dim"] + f"  сканирую порты устройств ({len(targets)})..." + C["r"])
        for d in targets:
            d["open_ports"] = scan_ports(d["ip"], PORTS_DEVICE, timeout=0.22, workers=8)
        report["devices"] = devs
    return report


# --- печать ------------------------------------------------------------------

def _line(level, title, detail=""):
    prefix, color = SEVERITY[level]
    col = color()
    print(col + "  " + prefix + C["r"] + C["gr"] + title + C["r"])
    if detail:
        for i in range(0, len(detail), 78):
            print(C["dim"] + "           " + detail[i:i + 78] + C["r"])


def print_devices(devs):
    print()
    print(C["cy"] + "  УСТРОЙСТВА" + C["r"])
    for d in devs:
        if d["is_router"]:
            continue
        marks = []
        if d.get("is_self"):
            marks.append("этот мак")
        if not d["online"]:
            marks.append("не в сети")
        if d.get("wifi"):
            marks.append((d.get("essid") or "wi-fi") + (f" {d['rssi']} dBm" if d.get("rssi") else ""))
        if d.get("open_ports"):
            marks.append("порты: " + ", ".join(f"{p}" for p, _ in d["open_ports"]))
        name = (d["name"] or d["mac"])[:22]
        print(C["gr"] + f"  {name:<22}" + C["r"] + C["dim"] + f" {d['ip'] or '-':<15} {d['mac']}" + C["r"]
              + (C["dim"] + f" {d['port']}" + C["r"] if d.get("port") else "")
              + (C["ye"] + "  [" + "; ".join(marks) + "]" + C["r"] if marks else ""))


def print_report(report, findings, full=True):
    info = report["info"]
    print()
    print(C["cy"] + "  ╔═ WIFI RECON ══ аудит сети ─════════════════════════════════════" + C["r"])
    print(C["gr"] + f"  Роутер: {info.get('manufacturer', '?')} {info.get('model', '?')} "
          f"· {report['gw']}" + C["r"])
    print(C["dim"] + f"  Прошивка: {info.get('software', '?')} ({info.get('ver_date', '?')})  "
          f"HW {info.get('hardware', '?')}  boot {info.get('boot', '?')}  S/N {info.get('serial', '?')}" + C["r"])
    print(C["dim"] + f"  Аптайм {fmt_uptime(info.get('uptime'))}  CPU {info.get('cpu', '?')}%  "
          f"MEM {info.get('mem', '?')}%" + C["r"])
    if full:
        wan = report.get("wan") or {}
        print(C["dim"] + f"  WAN: {wan.get('status', '?')}  IP {wan.get('ip', '?')}  gw {wan.get('gw', '?')}"
              + C["r"])
        lan = report.get("lan") or {}
        print(C["dim"] + f"  LAN: {lan.get('ip', '?')}/{lan.get('mask', '?')}  DHCP "
              f"{lan.get('min', '?')}–{lan.get('max', '?')}  DNS {lan.get('dns1', '?')}" + C["r"])
        print()
        print(C["cy"] + "  WI-FI И ПРАВИЛА" + C["r"])
        wps = {w["inst"].rsplit(".WPS", 1)[0]: w["enable"] for w in (report.get("wps") or [])}
        for a in report.get("ssids") or []:
            state = C["gr"] + "on " + C["r"] if a["enable"] else C["dim"] + "off" + C["r"]
            psk = a.get("psk") or ""
            psk_txt = (psk[:2] + "•" * max(0, len(psk) - 2)) if psk else "—"
            print(C["dim"] + f"  {a['inst_id']:<13}" + C["r"] + state
                  + C["gr"] + f" {a['essid'] or '-':<18}" + C["r"]
                  + C["dim"] + f"{a.get('band') or '?':<7} psk {psk_txt:<16} "
                  + f"WPS {'on' if wps.get(a['inst_id']) else 'off':<3} hidden {int(a.get('hidden', False))}" + C["r"])
        fg = report.get("filter_global") or {}
        print(C["dim"] + f"  URL-фильтр: {'on' if fg.get('UrlFilterEnable') == '1' else 'off'} "
              f"({len(report.get('url_rules') or [])} правил)   MAC-фильтр: "
              f"{'on' if fg.get('MacFilterEnable') == '1' else 'off'} ({len(report.get('mac_rules') or [])} правил)" + C["r"])
        print_devices(report.get("devices") or [])
        rp = report.get("router_ports") or []
        print()
        print(C["cy"] + "  ПОРТЫ" + C["r"] + C["dim"] + f"  роутер {report['gw']}: " + C["r"]
              + (C["gr"] + ", ".join(f"{p}/{n}" for p, n in rp) + C["r"] if rp else C["dim"] + "нет открытых" + C["r"]))
    print()
    print(C["cy"] + "  НАХОДКИ" + C["r"])
    order = {"high": 0, "med": 1, "low": 2, "info": 3, "ok": 4}
    for f in sorted(findings, key=lambda x: order.get(x["level"], 9)):
        _line(f["level"], f["title"], f["detail"])
    highs = sum(1 for f in findings if f["level"] == "high")
    meds = sum(1 for f in findings if f["level"] == "med")
    if highs:
        verdict = C["re"] + f"  ВЕРДИКТ: {highs} критичных, {meds} средних — чини в первую очередь HIGH" + C["r"]
    elif meds:
        verdict = C["ye"] + f"  ВЕРДИКТ: {meds} средних находок — есть что закрыть" + C["r"]
    else:
        verdict = C["gr"] + "  ВЕРДИКТ: явных дыр не видно" + C["r"]
    print()
    print(verdict)


# --- меню --------------------------------------------------------------------

def enrich_findings(report):
    return analyze(report, report)


def recon_full(ports=True):
    from .config import PANIC_FILE, GATE_FILE
    from .router import find_router
    from .state import load_json
    r = find_router(None, log=print)
    if not r:
        print(C["ye"] + "  LuQUID-роутер не найден (admin/admin не принят?)" + C["r"])
        return None
    if getattr(r, "preempted", None):
        print(C["dim"] + f"  админ-сессия была занята ({r.preempted}) — перехватил" + C["r"])
    report = gather(r, scan_device_ports=ports, log=print)
    # служебные поля для analyze
    report["mac_rules"] = _mac_rules(r)
    findings = analyze(r, report)
    # активные модули NULPHYX — не считать чужими
    from .panic import load_panic
    from .gate import load_gate
    if load_panic():
        findings.insert(0, {"level": "info", "title": "PANIC активен (NULPHYX)",
                            "detail": "MAC-фильтр режет интернет выбранным устройствам"})
    if load_gate():
        findings.insert(0, {"level": "info", "title": "GATE активен (NULPHYX)",
                            "detail": "гостевой SSID включён на AP2"})
    print_report(report, findings, full=True)
    return report


def _mac_rules(r):
    from .panic import get_mac_rules
    return get_mac_rules(r) or []


def recon_menu():
    while True:
        print()
        print(C["cy"] + "  ┌─ WIFI RECON ─ аудит сети ────────────────────────────┐" + C["r"])
        print(C["dim"] + "  устройства · открытые порты · слабый Wi-Fi/пароль/прошивка · чужие правила" + C["r"])
        print(C["gr"] + "   1) полный аудит (устройства + порты + безопасность)" + C["r"])
        print(C["gr"] + "   2) только устройства в сети" + C["r"])
        print(C["gr"] + "   3) только порты (роутер + устройства)" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  recon> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            recon_full(ports=True)
        elif choice == "2":
            from .router import find_router
            r = find_router(None, log=print)
            if not r:
                print(C["ye"] + "  роутер не найден" + C["r"])
                continue
            devs = collect_devices(r)
            print_devices(devs)
        elif choice == "3":
            from .router import find_router
            r = find_router(None, log=print)
            if not r:
                print(C["ye"] + "  роутер не найден" + C["r"])
                continue
            print(C["dim"] + f"  сканирую порты роутера {r.gw}..." + C["r"])
            rp = scan_ports(r.gw, PORTS_ROUTER)
            print(C["gr"] + f"  {r.gw}: " + C["r"]
                  + (C["gr"] + ", ".join(f"{p}/{n}" for p, n in rp) + C["r"] if rp else C["dim"] + "нет открытых" + C["r"]))
            devs = [d for d in collect_devices(r) if d["online"] and d["ip"] and not d["is_router"]]
            for d in devs:
                ports = scan_ports(d["ip"], PORTS_DEVICE, timeout=0.22, workers=8)
                if ports:
                    print(C["gr"] + f"  {d['name'][:20]:<20}" + C["r"] + C["dim"] + f" {d['ip']:<15} " + C["r"]
                          + C["gr"] + ", ".join(f"{p}/{n}" for p, n in ports) + C["r"])
                else:
                    print(C["dim"] + f"  {d['name'][:20]:<20} {d['ip']:<15} нет открытых" + C["r"])
        else:
            print(C["re"] + "  нет такого" + C["r"])
