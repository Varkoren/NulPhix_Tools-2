# panic.py — аварийный рубильник: блок интернета устройствам через MAC-фильтр роутера
import os
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from urllib.parse import quote

from .config import BASE_DIR, C, PANIC_FILE
from .locker import (FILTER_VIEW, MAC_RULES, get_filter_global, set_filter_global)
from .netinfo import collect_devices
from .router import find_router, parse_xml_instances, xml_status
from .state import load_json, remove_file, save_json
from .util import ask, fmt_clock, fmt_duration, parse_duration

PANIC_LOG = os.path.join(BASE_DIR, "panic_daemon.log")


# --- MAC-фильтр --------------------------------------------------------------

def _norm_rule(d):
    return {
        "inst_id": d.get("_InstID", ""),
        "name": d.get("Name", ""),
        "type": d.get("Type", "Route") or "Route",
        "protocol": d.get("Protocol", "ALL") or "ALL",
        "src": (d.get("SrcMacAddr", "") or "").lower(),
        "dst": (d.get("DstMacAddr", "") or "00:00:00:00:00:00").lower(),
    }


def get_mac_rules(r):
    insts = parse_xml_instances(r.get_data(FILTER_VIEW, MAC_RULES), "OBJ_MACFILTER_ID")
    if insts is None:
        return None
    return [_norm_rule(d) for d in insts]


def add_mac_rule(r, name, mac, type_="Route", protocol="ALL", dst="00:00:00:00:00:00"):
    fields = ("IF_ACTION=Apply&_InstID=-1"
              f"&Name={quote(name, safe='')}&Type={quote(type_, safe='')}"
              f"&Protocol={quote(protocol, safe='')}"
              f"&SrcMacAddr={quote(mac, safe='')}&DstMacAddr={quote(dst, safe='')}")
    text = r.post(FILTER_VIEW, MAC_RULES, fields)
    ok, err, eid, _ = xml_status(text)
    iid = ""
    try:
        root = ET.fromstring((text or "").strip())
        iid = (root.findtext("INSTIDENTITY") or root.findtext("_InstID") or "").strip()
    except ET.ParseError:
        pass
    if ok:
        time.sleep(0.1)
    return ok, iid, f"{err}/{eid}"


def delete_mac_rule(r, rule):
    fields = ("IF_ACTION=Delete"
              f"&_InstID={quote(rule.get('inst_id', ''), safe='')}"
              f"&Name={quote(rule.get('name', ''), safe='')}"
              f"&Type={quote(rule.get('type', 'Route'), safe='')}"
              f"&Protocol={quote(rule.get('protocol', 'ALL'), safe='')}"
              f"&SrcMacAddr={quote(rule.get('src', ''), safe='')}"
              f"&DstMacAddr={quote(rule.get('dst', '00:00:00:00:00:00'), safe='')}")
    ok, err, eid, _ = xml_status(r.post(FILTER_VIEW, MAC_RULES, fields))
    if ok:
        time.sleep(0.1)
    return ok, f"{err}/{eid}"


def _panic_rule_name(index, taken):
    taken = {n.upper() for n in taken}
    n = index
    while n < 100:
        name = f"NX_p{n:02d}"
        if name.upper() not in taken:
            return name
        n += 1
    return f"NX_p{index % 100:02d}"


# --- состояние ---------------------------------------------------------------

def load_panic():
    st = load_json(PANIC_FILE)
    if not st:
        return None
    if not (st.get("created") or st.get("stashed_before") or st.get("global_before")):
        return None
    return st


def _say(log):
    """Единый вывод: в интерактиве print, в демоне — лог с временем."""
    if log is print:
        return lambda s: print(s)
    return lambda s: log(time.strftime("[%H:%M:%S] ") + s)


# --- включение ---------------------------------------------------------------

def start_panic(r, targets, until=None):
    """Включает MAC-фильтр Discard для targets: [{'mac':..,'ip':..,'name':..}].
    Возвращает (ok, текст_ошибки)."""
    st = load_json(PANIC_FILE) or {}
    cfg = get_filter_global(r)
    rules = get_mac_rules(r)
    if cfg is None or rules is None:
        return False, "не удалось прочитать настройки MAC-фильтра"
    fresh = not (st.get("global_before") or st.get("created"))

    if fresh:
        if cfg["MacFilterEnable"] == "1" and cfg["MacFilterTarget"] != "Discard":
            return False, "MAC-фильтр уже включён в режиме белого списка — не трогаю"
        st = {
            "gw": r.gw,
            "global_before": dict(cfg),
            "stashed_before": [],
            "created": [],
            "created_ts": int(time.time()),
        }
        save_json(PANIC_FILE, st)
        if cfg["MacFilterEnable"] == "0" and rules:
            print(C["dim"] + f"  старые правила MAC-фильтра временно убираю: {len(rules)}" + C["r"])
            for rule in rules:
                ok, msg = delete_mac_rule(r, rule)
                if not ok:
                    return False, f"не удалил старое правило {rule['name']}: {msg}"
                st["stashed_before"].append(rule)
                save_json(PANIC_FILE, st)
                print(C["dim"] + f"    - {rule['name']} ({rule['src']})" + C["r"])

    current = get_mac_rules(r)
    if current is None:
        return False, "не удалось перечитать MAC-правила"
    have_macs = {x["src"] for x in current}
    taken_names = {x["name"] for x in current}
    total = len(targets)
    for i, t in enumerate(targets, 1):
        mac = t["mac"].lower()
        label = t.get("name") or mac
        prefix = (C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{label[:22]:<22}"
                  + C["dim"] + f" {mac}" + C["r"])
        if mac in have_macs:
            print(prefix + C["ye"] + "  уже в MAC-фильтре" + C["r"])
            continue
        name = _panic_rule_name(i, taken_names)
        ok, iid, msg = add_mac_rule(r, name, mac)
        if ok:
            st["created"].append({"name": name, "mac": mac, "inst_id": iid,
                                  "ip": t.get("ip", ""), "label": label})
            save_json(PANIC_FILE, st)
            have_macs.add(mac)
            taken_names.add(name)
            print(prefix + C["gr"] + f"  [ok] {name}" + C["r"])
        else:
            print(prefix + C["re"] + f"  [fail] {msg}" + C["r"])

    if not st.get("created"):
        # ничего нового не добавили — возвращаем отложенные правила и отменяем
        if _restore_stashed(r, st, print):
            return False, "нужен повторный откат исходных правил"
        remove_file(PANIC_FILE)
        return False, "не удалось добавить ни одного устройства в MAC-фильтр"

    want = dict(get_filter_global(r) or cfg)
    want["MacFilterEnable"] = "1"
    want["MacFilterTarget"] = "Discard"
    ok, msg = set_filter_global(r, want)
    if not ok:
        return False, f"не удалось включить MAC-фильтр: {msg}"
    check = get_filter_global(r)
    if (not check or check.get("MacFilterEnable") != "1"
            or check.get("MacFilterTarget") != "Discard"):
        return False, "MAC-фильтр не подтвердил включение"

    # контрольное чтение
    time.sleep(0.25)
    after = get_mac_rules(r)
    if after is not None:
        alive = {x["inst_id"] for x in after}
        alive_names = {(x["name"], x["src"]) for x in after}
        kept = []
        for rec in st["created"]:
            if (rec.get("inst_id") and rec["inst_id"] in alive) or \
                    (rec["name"], rec["mac"].lower()) in alive_names:
                kept.append(rec)
            else:
                print(C["dim"] + f"  [!] {rec['label']}: не подтверждён в таблице" + C["r"])
        st["created"] = kept

    st["until"] = int(until) if until else None
    st["token"] = uuid.uuid4().hex
    st["gw"] = r.gw
    st["ts"] = int(time.time())
    save_json(PANIC_FILE, st)
    return True, ""


# --- откат -------------------------------------------------------------------

def _restore_stashed(r, st, log):
    errors = []
    stashed = list(st.get("stashed_before") or [])
    if stashed:
        log(C["dim"] + f"  возвращаю старые правила MAC-фильтра: {len(stashed)}" + C["r"])
        for i, rule in enumerate(stashed, 1):
            prefix = C["dim"] + f"  [{i:>2}/{len(stashed)}] " + C["r"] + f"{rule.get('name', '?')[:24]:<24}"
            ok, iid, msg = add_mac_rule(r, rule.get("name", ""), rule.get("src", ""),
                                        rule.get("type", "Route"), rule.get("protocol", "ALL"),
                                        rule.get("dst", "00:00:00:00:00:00"))
            if ok:
                log(prefix + C["gr"] + "[возвращено]" + C["r"])
                st["stashed_before"].remove(rule)
                save_json(PANIC_FILE, st)
            else:
                log(prefix + C["re"] + f"[fail] {msg}" + C["r"])
                errors.append(f"вернуть {rule.get('name', '?')}: {msg}")
        if not st.get("stashed_before"):
            st.pop("stashed_before", None)
    return errors


def rollback_panic(r, state=None, log=print):
    """Снимает панику: удаляет правила NX_p*, возвращает старые правила и MAC-фильтр."""
    say = _say(log)
    st = state or load_json(PANIC_FILE)
    if not st:
        remove_file(PANIC_FILE)
        return True
    errors = []
    rules = get_mac_rules(r)
    if rules is None or st.get("gw", r.gw) != r.gw:
        say("  Откат приостановлен. Проверь панель и доступность таблицы правил.")
        return False
    current = {x["inst_id"]: x for x in rules}
    ours = list(st.get("created") or [])
    total = len(ours)
    for i, rec in enumerate(ours, 1):
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{(rec.get('label') or rec.get('mac', '?'))[:24]:<24}"
        rule = current.get(rec.get("inst_id", ""))
        if rule is None or (rule["name"], rule["src"]) != (rec.get("name"), rec.get("mac", "").lower()):
            rule = next((x for x in (rules or [])
                         if x["name"] == rec.get("name") and x["src"] == rec.get("mac", "").lower()), None)
        if rule is None:
            say(prefix + C["ye"] + "уже удалено" + C["r"])
            st["created"].remove(rec)
            save_json(PANIC_FILE, st)
            continue
        ok, msg = delete_mac_rule(r, rule)
        if ok:
            say(prefix + C["gr"] + "[снято]" + C["r"])
            st["created"].remove(rec)
            current.pop(rule["inst_id"], None)
        else:
            say(prefix + C["re"] + f"[fail] {msg}" + C["r"])
            errors.append(f"{rec.get('label', '?')}: {msg}")
        save_json(PANIC_FILE, st)
    if not st.get("created"):
        st.pop("created", None)

    errors += _restore_stashed(r, st, log)

    snap = st.get("global_before")
    if snap:
        current_cfg = get_filter_global(r)
        if not current_cfg:
            return False
        restored = dict(current_cfg, MacFilterEnable=snap["MacFilterEnable"],
                        MacFilterTarget=snap["MacFilterTarget"])
        ok, msg = set_filter_global(r, restored)
        if ok:
            check = get_filter_global(r)
            if (check and check.get("MacFilterEnable") == snap.get("MacFilterEnable")
                    and check.get("MacFilterTarget") == snap.get("MacFilterTarget")):
                say(C["dim"] + "  настройки MAC-фильтра возвращены" + C["r"])
                st.pop("global_before", None)
                save_json(PANIC_FILE, st)
            else:
                errors.append("MAC-фильтр не подтвердил возврат настроек")
        else:
            errors.append(f"не удалось вернуть настройки MAC-фильтра: {msg}")

    left = bool(st.get("created") or st.get("stashed_before") or st.get("global_before"))
    if errors or left:
        save_json(PANIC_FILE, st)
        if errors:
            say(C["ye"] + "  " + "; ".join(errors[:3]) + C["r"])
        return False
    remove_file(PANIC_FILE)
    return True


# --- фоновый сторож (автовозврат) --------------------------------------------

def spawn_restore_daemon(token):
    try:
        with open(PANIC_LOG, "a") as lf:
            subprocess.Popen([sys.executable, "-m", "nullphyx.panic", "--daemon", token],
                             cwd=BASE_DIR, stdout=lf, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        return True
    except Exception:
        return False


def daemon_main(token):
    def log(s):
        print(time.strftime("[%H:%M:%S] ") + s, flush=True)

    log("сторож паники запущен")
    while True:
        st = load_json(PANIC_FILE)
        if not st or st.get("token") != token:
            log("состояние паники снято — выхожу")
            return
        until = st.get("until")
        if not until:
            log("таймер не задан — выхожу")
            return
        now = time.time()
        if now < until:
            time.sleep(min(2.0, max(0.2, until - now)))
            continue
        log("таймер истёк — возвращаю интернет")
        r = find_router(st.get("gw"), log=log)
        if not r:
            log("роутер недоступен, повтор через 10 с")
            time.sleep(10)
            continue
        if rollback_panic(r, st, log=log):
            log("паника снята, интернет возвращён")
            return
        log("не всё снялось, повтор через 10 с")
        time.sleep(10)


# --- интерфейс ---------------------------------------------------------------

def status_line():
    st = load_panic()
    if not st:
        return None
    until = st.get("until")
    if until:
        left = int(until - time.time())
        tail = f"автовозврат в {fmt_clock(until)}" + (f" (через {fmt_duration(left)})" if left > 0 else " (сейчас)")
    else:
        tail = "вручную"
    return f"PANIC: {len(st.get('created') or [])} устр. в MAC-фильтре, {tail}"


def _print_devices(devs):
    for i, d in enumerate(devs, 1):
        marks = []
        if d["is_self"]:
            marks.append("этот мак")
        if not d["online"]:
            marks.append("не в сети")
        if d["wifi"]:
            marks.append(d["essid"] or "wi-fi")
        tail = ("  [" + ", ".join(marks) + "]") if marks else ""
        name = (d["name"] or d["mac"])[:24]
        print(C["gr"] + f"  {i:>2}) " + C["r"] + C["gr"] + f"{name:<24}" + C["r"]
              + C["dim"] + f" {d['ip'] or '-':<15} {d['mac']}" + C["r"]
              + (C["dim"] + f" {d['port']}" + C["r"] if d["port"] else "")
              + (C["ye"] + tail + C["r"] if tail else ""))


def _resolve_targets(tokens, devs):
    picked = []
    seen = set()

    def add(d):
        if d["mac"] not in seen:
            seen.add(d["mac"])
            picked.append(d)

    for tok in tokens:
        t = tok.strip().lower()
        if not t:
            continue
        if t in ("all", "все", "всё"):
            for d in devs:
                if not d["is_self"]:
                    add(d)
            continue
        if t in ("all+self", "all+me", "все+я", "все+себя"):
            for d in devs:
                add(d)
            continue
        if t.isdigit():
            i = int(t)
            if 1 <= i <= len(devs):
                add(devs[i - 1])
            else:
                print(C["re"] + f"  нет устройства №{i}" + C["r"])
            continue
        matches = [d for d in devs if t in d["name"].lower() or t == d["ip"] or t in d["mac"]]
        if len(matches) == 1:
            add(matches[0])
        elif not matches:
            print(C["re"] + f"  не понял: {tok}" + C["r"])
        else:
            print(C["ye"] + f"  неоднозначно: {tok} ({', '.join(d['name'] for d in matches[:4])})" + C["r"])
    return picked


def panic_menu():
    while True:
        st = load_panic()
        print()
        print(C["cy"] + "  ┌─ PANIC ─ аварийный рубильник интернета ─────────────┐" + C["r"])
        if st:
            until = st.get("until")
            print(C["ye"] + "  ● ПАНИКА АКТИВНА" + C["r"]
                  + f": {len(st.get('created') or [])} устройств(а) отрезаны от интернета"
                  + (f", автовозврат в {fmt_clock(until)}" if until else ", снятие вручную"))
        else:
            print(C["dim"] + "  ○ паника выключена — интернет у всех работает" + C["r"])
        print(C["dim"] + "  MAC-фильтр роутера (Discard): режет интернет по MAC, LAN-панель остаётся" + C["r"])
        print(C["gr"] + "   1) включить панику (выбрать устройства и таймер)" + C["r"])
        print(C["gr"] + "   2) снять панику — вернуть интернет" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  panic> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            _panic_start_flow()
        elif choice == "2":
            r = find_router((st or {}).get("gw"), log=print)
            if not r:
                print(C["ye"] + "  роутер не найден — снять панику не могу" + C["r"])
                continue
            if not st:
                print(C["dim"] + "  активной паники в state нет — проверяю роутер" + C["r"])
                ok = rollback_panic(r, {}, log=print)
                print(C["gr"] + "  роутер чист" + C["r"] if ok else C["ye"] + "  проверь роутер вручную" + C["r"])
                continue
            print(C["dim"] + "  снимаю панику..." + C["r"])
            ok = rollback_panic(r, st, log=print)
            if ok:
                print(C["gr"] + "  паника снята: интернет вернулся на все устройства" + C["r"])
            else:
                print(C["ye"] + "  снято не полностью — повтори или проверь панель роутера" + C["r"])
        else:
            print(C["re"] + "  нет такого" + C["r"])


def _panic_start_flow():
    st = load_panic()
    r = find_router((st or {}).get("gw"), log=print)
    if not r:
        print(C["ye"] + "  роутер не найден — паника недоступна" + C["r"])
        return
    print(C["dim"] + "  читаю устройства из DHCP/ARP/Wi-Fi..." + C["r"])
    devs = [d for d in collect_devices(r) if not d["is_router"]]
    if not devs:
        print(C["ye"] + "  устройства не найдены" + C["r"])
        return
    print(C["dim"] + f"  устройства в сети/аренде ({len(devs)}):" + C["r"])
    _print_devices(devs)
    print(C["dim"] + "  кого режем: all (все, кроме этого мака), all+self (все, включая этот),"
          " или номера/имена (например: 2 5 или mac iphone)" + C["r"])
    sel = ask(C["gr"] + "  цель> " + C["r"])
    if not sel:
        return
    tokens = sel.replace(",", " ").split()
    if any(t.lower() in ("all", "все", "всё") for t in tokens) and not any(d["is_self"] for d in devs):
        print("  Этот компьютер не опознан. За вторым роутером можно отключить всю подсеть. Выбери устройства по отдельности.")
        return
    targets = _resolve_targets(tokens, devs)
    if not targets:
        print(C["re"] + "  никого не выбрал" + C["r"])
        return
    includes_self = any(t["is_self"] for t in targets)
    print(C["gr"] + "  под нож: " + ", ".join((t["name"] or t["mac"]) for t in targets) + C["r"])
    print(C["dim"] + f"  всего {len(targets)} устр."
          + ("; СРЕДИ НИХ ЭТОТ МАК — его интернет тоже отключится" if includes_self else "") + C["r"])
    tval = ask(C["gr"] + "  таймер автовозврата (10, 30, 1h; 0 = вручную)" + C["r"], "10")
    if tval is None:
        return
    if tval.strip() in ("0", "off", "нет", "no"):
        seconds = 0
    else:
        seconds = parse_duration(tval, "m")
        if seconds is None:
            print(C["re"] + "  не понял время — отмена" + C["r"])
            return
    if includes_self and not seconds:
        extra = ask(C["ye"] + "  без таймера этот мак может потерять интернет — точно? (y/n)" + C["r"], "n")
        if (extra or "").lower() not in ("y", "yes", "д", "да"):
            return
    conf = ask(C["gr"] + f"  включить панику на {len(targets)} устр."
               + (f" с автовозвратом через {fmt_duration(seconds)}" if seconds else " без таймера")
               + "? (y/n)" + C["r"], "n")
    if (conf or "").lower() not in ("y", "yes", "д", "да"):
        return
    until = int(time.time()) + seconds if seconds else None
    print(C["dim"] + "  применяю MAC-фильтр..." + C["r"])
    ok, err = start_panic(r, targets, until)
    if not ok:
        print(C["re"] + f"  паника не включена: {err}" + C["r"])
        return
    st = load_panic() or {}
    print(C["gr"] + f"  ПАНИКА ВКЛЮЧЕНА: {len(st.get('created') or [])} устр. без интернета" + C["r"])
    if until:
        if spawn_restore_daemon(st.get("token", "")):
            print(C["dim"] + f"  автовозврат сработает в {fmt_clock(until)} (через {fmt_duration(seconds)})" + C["r"])
        else:
            print(C["ye"] + "  фоновый таймер не запустился — сними панику вручную (п. 2)" + C["r"])
    else:
        print(C["dim"] + "  таймера нет — снимай вручную (п. 2)" + C["r"])


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--daemon":
        daemon_main(sys.argv[2])
