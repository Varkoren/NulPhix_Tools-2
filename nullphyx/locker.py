# locker.py — обратимый блок приложений: URL-фильтр роутера + DNS-таблица
import ipaddress
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from urllib.parse import quote

from .apps import APPS, filter_keywords, rule_name
from .config import C, MAX_DNS_HOSTS, MAX_URL_RULES, STATE_FILE
from .netinfo import (find_self_ip, get_dhcp_hosts, get_lan_cfg, ip_in_lan)
from .router import find_router, local_ip, local_mac, parse_xml_instances, xml_status
from .state import (clear_state, load_state, save_state, state_active)

# --- адреса menuData/меню ----------------------------------------------------
FILTER_VIEW = "filterCriteria"
URL_GLOBAL = "firewall_filterglobal_lua.lua"
URL_RULES = "firewall_urlfilter_m.lua"
DNS_VIEW = "dns"
DNS_DATA = "dns_hostname_lua.lua"
MAC_RULES = "firewall_macfilterv3_lua.lua"


# --- глобальные настройки фильтра (общие для URL и MAC) ----------------------

def get_filter_global(r):
    insts = parse_xml_instances(r.get_data(FILTER_VIEW, URL_GLOBAL), "OBJ_FWBASE_ID")
    if not insts:
        return None
    d = insts[0]
    return {
        "_InstID": d.get("_InstID", "IGD"),
        "MacFilterEnable": d.get("MacFilterEnable", "0"),
        "MacFilterTarget": d.get("MacFilterTarget", "Discard"),
        "UrlFilterEnable": d.get("UrlFilterEnable", "0"),
        "UrlFilterTarget": d.get("UrlFilterTarget", "0"),
    }


def set_filter_global(r, cfg):
    fields = "IF_ACTION=Apply&_InstID=" + quote(str(cfg.get("_InstID", "IGD")), safe="")
    for key in ("MacFilterEnable", "MacFilterTarget", "UrlFilterEnable", "UrlFilterTarget"):
        fields += f"&{key}=" + quote(str(cfg.get(key, "")), safe="")
    ok, err, eid, _ = xml_status(r.post(FILTER_VIEW, URL_GLOBAL, fields))
    return ok, f"{err}/{eid}"


# --- URL-фильтр --------------------------------------------------------------

def get_url_global(r):
    return get_filter_global(r)


def set_url_global(r, cfg):
    return set_filter_global(r, cfg)


def get_url_rules(r):
    insts = parse_xml_instances(r.get_data(FILTER_VIEW, URL_RULES), "OBJ_FWURL_ID")
    if insts is None:
        return None
    out = []
    for d in insts:
        out.append({
            "name": d.get("OBJ_FWURL_ID.Name", ""),
            "url": d.get("OBJ_FWURL_ID.Url", ""),
            "inst_id": d.get("OBJ_FWURL_ID._OBJ_InstID", ""),
        })
    return out


def add_url_rule(r, name, url):
    fields = ("IF_ACTION=Apply&OBJ_FWURL_ID._OBJ_InstID=-1"
              f"&OBJ_FWURL_ID.Name={quote(name, safe='')}"
              f"&OBJ_FWURL_ID.Url={quote(url, safe='')}")
    text = r.post(FILTER_VIEW, URL_RULES, fields)
    ok, err, eid, _ = xml_status(text)
    iid = ""
    try:
        root = ET.fromstring((text or "").strip())
        iid = (root.findtext("INSTIDENTITY")
               or root.findtext("OBJ_FWURL_ID._OBJ_InstID") or "").strip()
    except ET.ParseError:
        pass
    if ok:
        time.sleep(0.1)
    return ok, iid, f"{err}/{eid}"


def delete_url_rule(r, inst_id, name="", url=""):
    fields = ("IF_ACTION=Delete"
              f"&OBJ_FWURL_ID._OBJ_InstID={quote(inst_id, safe='')}"
              f"&OBJ_FWURL_ID.Name={quote(name, safe='')}"
              f"&OBJ_FWURL_ID.Url={quote(url, safe='')}")
    ok, err, eid, _ = xml_status(r.post(FILTER_VIEW, URL_RULES, fields))
    if ok:
        time.sleep(0.1)
    return ok, f"{err}/{eid}"


def apply_url_filter(r, app, domains, state):
    """Добавляет правила URL-фильтра, временно убирает старые, включает фильтр."""
    result = {"created": [], "skipped": [], "failed": [], "enabled": False, "error": ""}
    keywords = filter_keywords(domains)
    if not keywords:
        result["error"] = "нет доменов, подходящих для URL-фильтра"
        return result

    cfg = get_url_global(r)
    rules = get_url_rules(r)
    if cfg is None or rules is None:
        result["error"] = "не удалось прочитать настройки URL-фильтра"
        return result

    if "url_global_before" not in state:
        if cfg["UrlFilterEnable"] == "1" and cfg["UrlFilterTarget"] != "0":
            result["error"] = "URL-фильтр уже включён в режиме White List — не трогаю"
            return result
        state["url_global_before"] = dict(cfg)
        state["url_was_enabled"] = cfg["UrlFilterEnable"] == "1"
        state["url_rules"] = state.get("url_rules") or []
        state["url_stashed_before"] = state.get("url_stashed_before") or []
        save_state(state)

        if cfg["UrlFilterEnable"] == "0" and rules:
            print(C["dim"] + f"  старые правила URL-фильтра временно убираю: {len(rules)}" + C["r"])
            stashed = state.setdefault("url_stashed_before", [])
            for rule in rules:
                ok, msg = delete_url_rule(r, rule["inst_id"], rule["name"], rule["url"])
                if not ok:
                    result["error"] = f"не удалил старое правило {rule['name']}: {msg}"
                    return result
                stashed.append(rule)
                save_state(state)
                print(C["dim"] + f"    - {rule['name']} ({rule['url']})" + C["r"])

    current = get_url_rules(r)
    if current is None:
        result["error"] = "не удалось перечитать URL-правила"
        return result
    existing = {x["url"].lower() for x in current}
    taken_names = {x["name"] for x in current}
    total = len(keywords)
    for i, kw in enumerate(keywords, 1):
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{kw:<34}"
        if kw.lower() in existing:
            result["skipped"].append(kw)
            print(prefix + C["ye"] + "уже в URL-фильтре" + C["r"])
            continue
        name = rule_name(app, i, taken_names)
        ok, iid, msg = add_url_rule(r, name, kw)
        if ok:
            rule = {"name": name, "url": kw, "inst_id": iid}
            state.setdefault("url_rules", []).append(rule)
            result["created"].append(rule)
            existing.add(kw.lower())
            taken_names.add(name)
            save_state(state)
            print(prefix + C["gr"] + f"[ok] {name}" + C["r"])
        else:
            result["failed"].append((kw, msg))
            print(prefix + C["re"] + f"[fail] {msg}" + C["r"])

    want = dict(state["url_global_before"])
    want["UrlFilterEnable"] = "1"
    want["UrlFilterTarget"] = "0"
    ok, msg = set_url_global(r, want)
    if not ok:
        result["error"] = f"не удалось включить URL-фильтр: {msg}"
        return result
    check = get_url_global(r)
    if (not check or check.get("UrlFilterEnable") != "1"
            or check.get("UrlFilterTarget") != "0"):
        result["error"] = "URL-фильтр не подтвердил включение"
        return result
    result["enabled"] = True

    # контрольное чтение созданных правил
    time.sleep(0.25)
    after = get_url_rules(r)
    if after is not None:
        alive = {x["inst_id"] for x in after}
        kept = []
        for rule in result["created"]:
            if rule["inst_id"] and rule["inst_id"] in alive:
                kept.append(rule)
            else:
                result["failed"].append((rule["url"], "не подтверждён в таблице"))
                if rule in state.get("url_rules", []):
                    state["url_rules"].remove(rule)
        result["created"] = kept
        save_state(state)
    return result


def undo_url_filter(r, state):
    """Удаляет правила NULPHYX, возвращает старые правила и настройки фильтра."""
    if not any(k in state for k in ("url_rules", "url_stashed_before", "url_global_before")):
        return True, ""

    rules = get_url_rules(r)
    if rules is None:
        return False, "не удалось прочитать URL-правила"
    current = {x["inst_id"]: x for x in rules}
    errors = []

    ours = list(state.get("url_rules") or [])
    total = len(ours)
    for i, rule in enumerate(ours, 1):
        dom = rule.get("url", "?")
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{dom:<34}"
        iid = rule.get("inst_id", "")
        if not iid or iid not in current:
            print(prefix + C["ye"] + "уже удалено" + C["r"])
            state["url_rules"].remove(rule)
            save_state(state)
            continue
        ok, msg = delete_url_rule(r, iid, rule.get("name", ""), dom)
        if ok:
            print(prefix + C["gr"] + "[снято]" + C["r"])
            state["url_rules"].remove(rule)
            current.pop(iid, None)
        else:
            print(prefix + C["re"] + f"[fail] {msg}" + C["r"])
            errors.append(f"{dom}: {msg}")
        save_state(state)
    if not state.get("url_rules"):
        state.pop("url_rules", None)

    stashed = list(state.get("url_stashed_before") or [])
    if stashed:
        print(C["dim"] + f"  возвращаю старые правила URL-фильтра: {len(stashed)}" + C["r"])
        for i, rule in enumerate(stashed, 1):
            dom = rule.get("url", "?")
            prefix = C["dim"] + f"  [{i:>2}/{len(stashed)}] " + C["r"] + f"{dom:<34}"
            ok, iid, msg = add_url_rule(r, rule.get("name", ""), dom)
            if ok:
                print(prefix + C["gr"] + "[возвращено]" + C["r"])
                state["url_stashed_before"].remove(rule)
                save_state(state)
            else:
                print(prefix + C["re"] + f"[fail] {msg}" + C["r"])
                errors.append(f"вернуть {rule.get('name', '?')}: {msg}")
        if not state.get("url_stashed_before"):
            state.pop("url_stashed_before", None)

    snap = state.get("url_global_before")
    if snap:
        ok, msg = set_url_global(r, snap)
        if ok:
            check = get_url_global(r)
            if (check
                    and check.get("UrlFilterEnable") == snap.get("UrlFilterEnable")
                    and check.get("UrlFilterTarget") == snap.get("UrlFilterTarget")):
                print(C["dim"] + "  настройки URL-фильтра возвращены" + C["r"])
                state.pop("url_global_before", None)
                state.pop("url_was_enabled", None)
                save_state(state)
            else:
                errors.append("URL-фильтр не подтвердил возврат настроек")
        else:
            errors.append(f"не удалось вернуть настройки URL-фильтра: {msg}")

    left = bool(state.get("url_rules") or state.get("url_stashed_before")
                or state.get("url_global_before"))
    if errors or left:
        return False, "; ".join(errors[:3]) or "остались изменения URL-фильтра"
    return True, ""


# --- DNS-таблица --------------------------------------------------------------

def parse_hosts(xml_text):
    insts = parse_xml_instances(xml_text, "ALLDNSHOST")
    if insts is None:
        return None
    return [i for i in insts if i]


def dns_hosts(r):
    return parse_hosts(r.get_data(DNS_VIEW, DNS_DATA))


def dns_add(r, domain, ip):
    fields = ("IF_ACTION=Apply&_InstID=-1&OBJID=DNS&LeaseTime=isDNSHOSTInst"
              f"&HostName={quote(domain, safe='')}&IPAddress={quote(ip, safe='')}")
    return xml_status(r.post(DNS_VIEW, DNS_DATA, fields))


def dns_delete(r, inst_id):
    fields = ("IF_ACTION=Delete"
              f"&_InstID={quote(inst_id, safe='')}"
              "&OBJID=DNS&LeaseTime=isDNSHOSTInst")
    return xml_status(r.post(DNS_VIEW, DNS_DATA, fields))


def pick_sink_ip(r, state=None, lan=None, hosts=None):
    """Выбирает IP-«чёрную дыру» в основной LAN роутера.

    Раньше брался local_ip(gw); из-под Tenda (Home 1) это адрес 192.168.0.x,
    недоступный из основной сети. Теперь: прошлый sink_ip -> IP мака в основной
    LAN (по DHCP) -> свободный адрес из пула роутера.
    """
    lan = lan if lan is not None else (get_lan_cfg(r) or {})
    state_ip = (state or {}).get("sink_ip")
    if state_ip and ip_in_lan(state_ip, lan):
        return state_ip
    hosts = hosts if hosts is not None else get_dhcp_hosts(r)
    mac = local_mac(r.gw).lower()
    for h in hosts:
        if mac and h["mac"].lower() == mac and ip_in_lan(h["ip"], lan):
            return h["ip"]
    if lan.get("min") and lan.get("max"):
        try:
            lo = int(ipaddress.ip_address(lan["min"]))
            hi = int(ipaddress.ip_address(lan["max"]))
            used = {h["ip"] for h in hosts if h["ip"]}
            used.add(lan.get("ip", ""))
            for cand in range(hi, lo - 1, -1):
                ip = str(ipaddress.ip_address(cand))
                if ip not in used:
                    return ip
        except ValueError:
            pass
    lip = local_ip(r.gw)
    if ip_in_lan(lip, lan):
        return lip
    if lan.get("ip"):
        return lan["ip"].rsplit(".", 1)[0] + ".250"
    return lip


def adapter_apply(r, domains, sink_ip):
    """Добавляет DNS-записи domain -> sink_ip. Возвращает (created, failed, skipped)."""
    if not sink_ip:
        print(C["re"] + "  не удалось определить sink IP в основной сети" + C["r"])
        return None
    hosts = dns_hosts(r)
    if hosts is None:
        print(C["re"] + "  не удалось прочитать DNS-таблицу роутера" + C["r"])
        return None
    existing = {h.get("HostName", ""): h.get("_InstID", "") for h in hosts}

    created, failed, skipped = [], [], []
    total = len(domains)
    for i, dom in enumerate(domains, 1):
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{dom:<34}"
        if dom in existing:
            skipped.append(dom)
            print(prefix + C["ye"] + "уже в таблице — не трогаю" + C["r"])
            continue
        ok, err, eid, iid = dns_add(r, dom, sink_ip)
        if ok:
            created.append({"domain": dom, "inst_id": iid, "ip": sink_ip})
            print(prefix + C["gr"] + f"[ok] -> {sink_ip}" + C["r"]
                  + (C["dim"] + f"  {iid}" + C["r"] if iid else ""))
        else:
            failed.append((dom, f"{err}/{eid}"))
            print(prefix + C["re"] + f"[fail] {err}/{eid}" + C["r"])

    # контрольное чтение: что реально лежит в таблице
    if created:
        hosts2 = dns_hosts(r)
        if hosts2 is not None:
            alive = {h.get("_InstID", "") for h in hosts2}
            by_name = {h.get("HostName", ""): h.get("_InstID", "") for h in hosts2}
            verified = []
            for c in created:
                if not c["inst_id"]:
                    c["inst_id"] = by_name.get(c["domain"], "")
                if c["inst_id"] and c["inst_id"] in alive:
                    verified.append(c)
                else:
                    failed.append((c["domain"], "не подтверждён в таблице"))
                    print(C["dim"] + f"  [!] {c['domain']}: не подтверждён в таблице" + C["r"])
            created = verified
    return created, failed, skipped


def adapter_undo(r, state):
    """Удаляет только те DNS-записи, что создал NULPHYX (по inst_id)."""
    created = list(state.get("created") or [])
    if not created:
        state.pop("created", None)
        return True
    hosts = dns_hosts(r)
    alive = {h.get("_InstID", "") for h in hosts} if hosts is not None else None

    total = len(created)
    for i, c in enumerate(created, 1):
        dom, iid = c.get("domain", "?"), c.get("inst_id", "")
        prefix = C["dim"] + f"  [{i:>2}/{total}] " + C["r"] + f"{dom:<34}"
        if not iid:
            print(prefix + C["ye"] + "нет inst_id — пропуск" + C["r"])
            continue
        if alive is not None and iid not in alive:
            print(prefix + C["ye"] + "уже удалено" + C["r"])
            continue
        ok, err, eid, _ = dns_delete(r, iid)
        if ok:
            print(prefix + C["gr"] + "[снято]" + C["r"])
        else:
            print(prefix + C["ye"] + f"[{err}/{eid}] проверю итог" + C["r"])

    hosts2 = dns_hosts(r)
    if hosts2 is None:
        print(C["re"] + "  не удалось перечитать таблицу для проверки" + C["r"])
        return False
    alive2 = {h.get("_InstID", "") for h in hosts2}
    left = [c for c in created if c.get("inst_id") and c.get("inst_id") in alive2]
    state["created"] = left
    if not left:
        state.pop("created", None)
    save_state(state)
    if left:
        print(C["re"] + f"  в таблице ещё осталось записей: {len(left)}" + C["r"])
        for c in left:
            print(C["dim"] + f"    {c.get('domain')}  {c.get('inst_id')}" + C["r"])
        return False
    return True


def flush_dns():
    try:
        if sys.platform == "darwin":
            subprocess.run(["dscacheutil", "-flushcache"], capture_output=True, timeout=8)
            subprocess.run(["killall", "-HUP", "mDNSResponder"], capture_output=True, timeout=8)
        elif sys.platform.startswith("linux"):
            subprocess.run(["resolvectl", "flush-caches"], capture_output=True, timeout=8)
    except Exception:
        pass


# --- проверка лимитов ---------------------------------------------------------

def preflight_block(r, domains, state):
    """Проверяет, хватит ли места в URL-фильтре и DNS-таблице (лимит 50/50)."""
    cfg = get_url_global(r)
    rules = get_url_rules(r)
    if cfg is None or rules is None:
        return "не удалось прочитать настройки URL-фильтра"
    errors = []
    if "url_global_before" not in state:
        if cfg["UrlFilterEnable"] == "1" and cfg["UrlFilterTarget"] != "0":
            return "URL-фильтр уже включён в режиме White List — не трогаю"
        relevant = [] if cfg["UrlFilterEnable"] == "0" else rules
        existing_urls = {x["url"].lower() for x in relevant}
    else:
        relevant = rules
        existing_urls = {x["url"].lower() for x in rules}
    keywords = [k for k in filter_keywords(domains) if k.lower() not in existing_urls]
    free_url = MAX_URL_RULES - len(relevant)
    if len(keywords) > free_url:
        errors.append(f"URL-фильтр: нужно {len(keywords)} правил, свободно {free_url} из {MAX_URL_RULES}")
    hosts = dns_hosts(r)
    if hosts is None:
        errors.append("не удалось прочитать DNS-таблицу")
    else:
        have = {h.get("HostName", "") for h in hosts}
        new_dns = [d for d in domains if d not in have]
        free_dns = MAX_DNS_HOSTS - len(hosts)
        if len(new_dns) > free_dns:
            errors.append(f"DNS-таблица: нужно {len(new_dns)} записей, свободно {free_dns} из {MAX_DNS_HOSTS}")
    return "; ".join(errors) if errors else None


# --- блок ---------------------------------------------------------------------

def push_block(app, domains):
    state0 = load_state() or {}
    # если блок уже активен — работаем с тем же роутером (state.gw);
    # иначе ищем панель в сети автоматически
    preferred = state0.get("gw") if state_active(state0) else None
    r = find_router(preferred, log=print)
    if not r:
        print(C["ye"] + "  панель LuQUID не найдена или admin/admin не подошёл" + C["r"])
        return False
    print(C["dim"] + f"  gateway: {r.gw}" + C["r"])
    print(C["gr"] + "  вход выполнен" + C["r"])

    state = state0
    pre = preflight_block(r, domains, state)
    if pre:
        print(C["re"] + f"  блок не применён: {pre}" + C["r"])
        print(C["dim"] + "  сними текущий блок (откат) или выбери меньше приложений" + C["r"])
        return False

    sink_ip = pick_sink_ip(r, state)
    url_res = apply_url_filter(r, app, domains, state)
    created_dns, failed_dns, skipped_dns = [], [("dns", "таблица недоступна")], []
    res = adapter_apply(r, domains, sink_ip)
    if res is not None:
        created_dns, failed_dns, skipped_dns = res

    if created_dns or url_res["created"]:
        apps = state.get("apps") or ([state["app"]] if state.get("app") else [])
        if app not in apps:
            apps.append(app)
        state["apps"] = apps
        state["app"] = "+".join(apps)
        state["domains"] = sorted(set(state.get("domains", [])) | set(domains))
        old = state.get("created") or []
        known = {c.get("inst_id") for c in old}
        old.extend(c for c in created_dns if c.get("inst_id") not in known)
        state["created"] = old
        state["sink_ip"] = sink_ip
        state["gw"] = r.gw
        state["ts"] = int(time.time())
        save_state(state)
        flush_dns()
    elif state_active(state):
        state["ts"] = int(time.time())
        save_state(state)

    print()
    if url_res["error"]:
        print(C["ye"] + f"  URL-фильтр: {url_res['error']}" + C["r"])
    else:
        print(C["gr"] + f"  URL-фильтр: создано {len(url_res['created'])}, "
              f"уже было {len(url_res['skipped'])}, ошибок {len(url_res['failed'])}" + C["r"])
    if url_res["failed"]:
        for dom, why in url_res["failed"][:8]:
            print(C["dim"] + f"    {dom}  ({why})" + C["r"])
    print(C["gr"] + f"  DNS-таблица: создано {len(created_dns)}, "
          f"уже было {len(skipped_dns)}, ошибок {len(failed_dns)}  (sink {sink_ip})" + C["r"])
    if failed_dns:
        for dom, why in failed_dns[:8]:
            print(C["dim"] + f"    {dom}  ({why})" + C["r"])

    strong = url_res["enabled"]
    anything = bool(created_dns or url_res["created"] or skipped_dns or url_res["skipped"])
    if strong:
        print(C["gr"] + f"  блок применён: {app} (URL-фильтр + DNS)" + C["r"])
    elif anything:
        print(C["ye"] + f"  блок применён частично: {app} (только DNS)" + C["r"])
        print(C["dim"] + "  совет: включи URL-фильтр вручную в Security -> Filter Criteria" + C["r"])
    else:
        print(C["re"] + "  блок не применён" + C["r"])
        return False

    if state_active(state):
        print(C["dim"] + f"  снапшот для отката: {STATE_FILE}" + C["r"])
    return True


# --- откат --------------------------------------------------------------------

def force_cleanup(r, state=None):
    """Чистит остатки NULPHYX, даже если state.json потерян.
    Возвращает (что-то_найдено, всё_успешно_снято)."""
    cleaned = False
    ok = True

    rules = get_url_rules(r)
    if rules is None:
        print(C["re"] + "  не удалось прочитать URL-правила" + C["r"])
        ok = False
    else:
        ours = [x for x in rules if (x.get("name") or "").upper().startswith("NX_")]
        if ours:
            print(C["dim"] + f"  найдены правила NULPHYX без state.json ({len(ours)}) — снимаю" + C["r"])
            for x in ours:
                okd, msg = delete_url_rule(r, x["inst_id"], x["name"], x["url"])
                if not okd:
                    print(C["ye"] + f"    не снято {x['name']}: {msg}" + C["r"])
                    ok = False
            rules2 = get_url_rules(r) or []
            have = {(x["name"], x["url"].lower()) for x in rules2}
            for name, url in (("SPOT1", "spotify"), ("SPOT2", "scdn.co")):
                if (name, url) not in have:
                    oka, _, msg = add_url_rule(r, name, url)
                    if oka:
                        print(C["dim"] + f"  возвращено старое правило {name} ({url})" + C["r"])
                    else:
                        print(C["ye"] + f"  не вернул {name}: {msg}" + C["r"])
                        ok = False
            cfg = get_url_global(r)
            if cfg and cfg.get("UrlFilterEnable") == "1":
                off = dict(cfg)
                off["UrlFilterEnable"] = "0"
                oks, msg = set_url_global(r, off)
                if oks:
                    print(C["dim"] + "  URL-фильтр выключен" + C["r"])
                else:
                    print(C["ye"] + f"  не выключил URL-фильтр: {msg}" + C["r"])
                    ok = False
            cleaned = True

    # DNS-записи NX: домены из каталога на sink-адреса в основной LAN
    known = {d.lower() for doms in APPS.values() for d in doms}
    if state:
        known |= {d.lower() for d in (state.get("domains") or [])}
    lan = get_lan_cfg(r) or {}
    hosts = dns_hosts(r)
    if hosts is None:
        print(C["ye"] + "  DNS-таблицу прочитать не удалось" + C["r"])
        return cleaned, False
    dhcp_hosts = get_dhcp_hosts(r)
    dhcp_ips = {h["ip"] for h in dhcp_hosts if h["ip"]}
    cand = {local_ip(r.gw)}
    if state and state.get("sink_ip"):
        cand.add(state["sink_ip"])
    mac = local_mac(r.gw).lower()
    cand |= {h["ip"] for h in dhcp_hosts if mac and h["mac"].lower() == mac and h["ip"]}
    candidates = {ip for ip in cand if ip_in_lan(ip, lan)}
    leftovers = []
    for h in hosts:
        hn = (h.get("HostName") or "").lower()
        ip = h.get("IPAddress", "")
        if hn not in known or not ip_in_lan(ip, lan):
            continue
        if ip in candidates or (candidates and ip not in dhcp_ips):
            leftovers.append(h)
    if leftovers:
        print(C["dim"] + f"  найдены DNS-записи NULPHYX без state.json ({len(leftovers)}) — снимаю" + C["r"])
        for h in leftovers:
            dom = h.get("HostName", "")
            iid = h.get("_InstID", "")
            okd, err, eid, _ = dns_delete(r, iid)
            if okd:
                print(C["dim"] + f"    снято {dom}" + C["r"])
            else:
                print(C["ye"] + f"    не снято {dom}: {err}/{eid}" + C["r"])
                ok = False
        cleaned = True
    return cleaned, ok


def rollback(router=None):
    state = load_state()
    preferred = (state or {}).get("gw") if state else None
    r = router or find_router(preferred, log=print)
    if not state_active(state):
        if state is not None:
            clear_state()
        print(C["ye"] + "  активного блока нет (state.json пуст) — проверяю роутер на остатки" + C["r"])
        if not r:
            print(C["ye"] + "  вход не прошёл — открой панель вручную" + C["r"])
            return False
        cleaned, okc = force_cleanup(r, state)
        flush_dns()
        if cleaned and okc:
            print(C["gr"] + "  остатки блока сняты, роутер чист" + C["r"])
        elif cleaned:
            print(C["ye"] + "  часть остатков снять не удалось — проверь панель роутера" + C["r"])
        elif okc:
            print(C["gr"] + "  роутер чист, блокировок нет" + C["r"])
        else:
            print(C["ye"] + "  не удалось проверить роутер полностью" + C["r"])
        return okc

    app = state.get("app", "?")
    parts = []
    if state.get("url_rules") or state.get("url_stashed_before") or state.get("url_global_before"):
        parts.append("URL-фильтр")
    if state.get("created"):
        parts.append(f"{len(state['created'])} DNS-записей")
    print(C["dim"] + f"  откат блока: {app} ({', '.join(parts)})" + C["r"])
    if not r:
        print(C["ye"] + "  вход не прошёл — открой панель вручную" + C["r"])
        return False
    print(C["dim"] + f"  роутер: {r.gw}" + C["r"])
    if getattr(r, "preempted", None):
        print(C["dim"] + f"  админ-сессия была занята ({r.preempted}) — перехватил управление" + C["r"])

    ok_url, err_url = undo_url_filter(r, state)
    ok_dns = adapter_undo(r, state)
    cleaned, ok_force = False, True
    if not state_active(state):
        cleaned, ok_force = force_cleanup(r, state)

    if ok_url and ok_dns and not state_active(state) and ok_force:
        clear_state()
        flush_dns()
        print(C["gr"] + "  блок снят полностью: URL-фильтр и DNS восстановлены" + C["r"])
        return True
    if state_active(state):
        save_state(state)
    else:
        clear_state()
    if err_url:
        print(C["ye"] + f"  URL-фильтр: {err_url}" + C["r"])
    if not ok_dns:
        print(C["ye"] + "  DNS: часть записей не удалось снять" + C["r"])
    if not ok_force:
        print(C["ye"] + "  после отката остались следы NULPHYX — проверь панель роутера" + C["r"])
    if state_active(state):
        print(C["ye"] + "  откат не подтверждён — state сохранён, можно повторить откат" + C["r"])
    elif ok_force:
        print(C["ye"] + "  откат выполнен с замечаниями" + C["r"])
    return False
