# gate.py — гостевой Wi-Fi на свободном SSID (AP2): QR, авторотация пароля, таймер
import base64
import hashlib
import io
import os
import secrets
import subprocess
import sys
import time
import uuid
from urllib.parse import quote

from .config import BASE_DIR, C, GATE_FILE
from .router import Router, check_header, find_router, parse_xml_instances, rsa_encrypt
from .state import load_json, remove_file, save_json
from .util import ask, fmt_clock, fmt_duration, parse_duration

WLAN_VIEW = "wlanBasic"
SSID_TAG = "wlan_wlansssidconf_lua.lua"
GATE_AP = "DEV.WIFI.AP2"  # 2.4 ГГц, отдельный SSID; AP1/AP5 — основные, их не трогаем
GATE_LOG = os.path.join(BASE_DIR, "gate_daemon.log")
PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


# --- чтение/запись SSID ------------------------------------------------------

def _decode_psk(value, token):
    if not value or not token:
        return ""
    try:
        key = hashlib.sha256(token.encode()).hexdigest()
        iv = hashlib.sha256(token[::-1].encode()).hexdigest()[:32]
        p = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-d",
                            "-K", key, "-iv", iv, "-nopad"],
                           input=base64.b64decode(value), capture_output=True, timeout=5)
        if p.returncode == 0:
            return p.stdout.rstrip(b"\x00").decode("utf-8", errors="replace")
    except Exception:
        pass
    return ""


def get_ssid_config(r):
    xml, token = r.get_data(WLAN_VIEW, SSID_TAG, want_token=True)
    if not xml:
        return None
    aps = parse_xml_instances(xml, "OBJ_WLANAP_ID") or []
    psks = parse_xml_instances(xml, "OBJ_WLANPSK_ID") or []
    bands = {b.get("_InstID", ""): b.get("Band", "")
             for b in (parse_xml_instances(xml, "OBJ_WLANSETTING_ID") or [])}
    psk_by_ap = {}
    for p in psks:
        iid = p.get("_InstID", "")
        ap_id = iid.rsplit(".PSK", 1)[0]
        psk_by_ap[ap_id] = _decode_psk(p.get("KeyPassphrase", ""), token)
    out = []
    for a in aps:
        iid = a.get("_InstID", "")
        out.append({
            "inst_id": iid,
            "enable": a.get("Enable", "0") == "1",
            "essid": a.get("ESSID", ""),
            "hidden": a.get("ESSIDHideEnable", "0") == "1",
            "view": a.get("WLANViewName", ""),
            "band": bands.get(a.get("WLANViewName", ""), ""),
            "psk": psk_by_ap.get(iid, ""),
            "raw": a,
        })
    return out


def _ap_fields(raw, enable, essid, psk, hidden=False, isolation=None, max_users=None):
    inst = raw.get("_InstID", "")
    wep = [f"{inst}.WEP{i}" for i in range(1, 5)]
    iso = raw.get("VapIsolationEnable", "0") if isolation is None else ("1" if isolation else "0")
    maxu = raw.get("MaxUserNum", "8") if max_users is None else str(max_users)
    parts = [
        "IF_ACTION=Apply", f"_InstID={inst}", f"Enable={'1' if enable else '0'}",
        "_WEPCONIG=N", "_PSKCONIG=Y",
        "BeaconType=" + quote(raw.get("BeaconType", "11i"), safe=""),
        "WEPAuthMode=" + quote(raw.get("WEPAuthMode", "None"), safe=""),
        "WPAAuthMode=" + quote(raw.get("WPAAuthMode", "PSKAuthentication"), safe=""),
        "11iAuthMode=" + quote(raw.get("11iAuthMode", "PSKAuthentication"), safe=""),
        "WPAEncryptType=" + quote(raw.get("WPAEncryptType", "TKIPandAESEncryption"), safe=""),
        "11iEncryptType=" + quote(raw.get("11iEncryptType", "AESEncryption"), safe=""),
        f"_InstID_WEP0={wep[0]}", f"_InstID_WEP1={wep[1]}",
        f"_InstID_WEP2={wep[2]}", f"_InstID_WEP3={wep[3]}",
        f"_InstID_PSK={inst}.PSK1",
        f"MasterAuthServerIp={raw.get('MasterAuthServerIp', '192.168.1.1')}",
        "_InstID_GUEST=", "_GUEST=N", "GuestWifi=",
        f"ESSID={quote(essid, safe='')}",
        f"ESSIDHideEnable={'1' if hidden else '0'}",
        "EncryptionType=WPA2-PSK-AES",
        "KeyPassphrase=__PSK__",
        f"WEPKeyIndex={raw.get('WEPKeyIndex', '1')}",
        f"VapIsolationEnable={iso}",
        f"MaxUserNum={maxu}",
        f"MasterAuthServerPort={raw.get('MasterAuthServerPort', '1812')}",
        "MasterAuthServerSecret=" + quote(raw.get("MasterAuthServerSecret", "12345678"), safe=""),
    ]
    return "&".join(parts)


def _encode_para(src, key, iv):
    """AES-256-CBC zero padding, key=SHA256(key), iv=SHA256(iv)[:16] — как encodeParaValue в JS."""
    key_hex = hashlib.sha256(key.encode()).hexdigest()
    iv_hex = hashlib.sha256(iv.encode()).hexdigest()[:32]
    data = src.encode("utf-8")
    pad = (-len(data)) % 16
    if pad:
        data += b"\x00" * pad
    p = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-e", "-K", key_hex,
                        "-iv", iv_hex, "-nopad"], input=data, capture_output=True, timeout=8)
    if p.returncode != 0:
        raise RuntimeError("openssl: " + p.stderr.decode(errors="ignore")[:200])
    return base64.b64encode(p.stdout).decode()


def _post_ssid(r, fields, psk):
    """POST SSID с шифрованием KeyPassphrase (encode=1: AES + RSA-ключ в поле encode).

    Прошивка отвечает 404, но применяет настройки — поэтому без retry и без доверия ответу.
    """
    for attempt in range(2):
        if not r.ensure():
            return False
        try:
            key = "".join(secrets.choice("0123456789") for _ in range(16))
            iv = "".join(secrets.choice("0123456789") for _ in range(16))
            enc_psk = _encode_para(psk, key, iv) if psk else ""
            encoded_key = rsa_encrypt(key + "+" + iv)
            body_fields = fields.replace("KeyPassphrase=__PSK__",
                                         "KeyPassphrase=" + quote(enc_psk, safe=""))
            tok = r._open_view(WLAN_VIEW)
            if not tok:
                raise RuntimeError("no token")
            body = (body_fields + "&encode=" + quote(encoded_key, safe="")
                    + "&_sessionTOKEN=" + tok)
            hdr = {
                "Check": check_header(body),
                "X-Requested-With": "XMLHttpRequest",
                "Referer": r.base + f"/?_type=menuView&_tag={WLAN_VIEW}",
                "Origin": r.base,
                "Accept": "*/*",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            }
            r.s.post(r.base + f"/?_type=menuData&_tag={SSID_TAG}",
                     data=body.encode("utf-8"), headers=hdr, timeout=8)
            return True
        except Exception:
            r.relogin()
    return False


def set_ap(r, ap_inst, enable, essid, psk, hidden=False, isolation=None, max_users=None):
    cfg = get_ssid_config(r)
    if cfg is None:
        return False, "не удалось прочитать настройки Wi-Fi", None
    ap = next((x for x in cfg if x["inst_id"] == ap_inst), None)
    if not ap:
        return False, f"{ap_inst} не найден", None
    fields = _ap_fields(ap["raw"], enable, essid, psk, hidden, isolation, max_users)
    _post_ssid(r, fields, psk)
    time.sleep(0.45)
    after_cfg = get_ssid_config(r)
    if after_cfg is None:
        return False, "не удалось перечитать Wi-Fi после записи", None
    after = next((x for x in after_cfg if x["inst_id"] == ap_inst), None)
    if not after:
        return False, f"{ap_inst} пропал после записи", None
    ok = (after["enable"] == enable and after["essid"] == essid
          and after["psk"] == psk and after["hidden"] == hidden
          and (isolation is None or after["raw"].get("VapIsolationEnable") == str(int(isolation))))
    if not ok:
        return False, (f"роутер не подтвердил: enable={int(after['enable'])} "
                       f"ssid={after['essid']!r}"), after
    return True, "", after


# --- пароль и QR -------------------------------------------------------------

def gen_password():
    groups = ["".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(4)) for _ in range(3)]
    return "-".join(groups)


def wifi_qr_payload(ssid, password):
    def esc(s):
        return (s.replace("\\", "\\\\").replace(";", "\\;")
                .replace(",", "\\,").replace(":", "\\:").replace('"', '\\"'))
    return f"WIFI:T:WPA;S:{esc(ssid)};P:{esc(password)};;"


def qr_ascii(payload):
    try:
        import qrcode
    except ImportError:
        return ""
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L,
                       box_size=1, border=2)
    qr.add_data(payload)
    qr.make(fit=True)
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    return buf.getvalue()


def print_qr(ssid, password):
    art = qr_ascii(wifi_qr_payload(ssid, password))
    if not art:
        print(C["ye"] + "  QR-библиотека недоступна (pip install qrcode)" + C["r"])
        return
    for line in art.rstrip("\n").splitlines():
        print("  " + line)


# --- состояние ---------------------------------------------------------------

def load_gate():
    st = load_json(GATE_FILE)
    if not st or not st.get("ssid") or not st.get("password"):
        return None
    return st


def start_gate(r, ssid, password, duration, rotate_every=0):
    if load_gate():
        return None, "гостевой Wi-Fi уже запущен — сначала останови текущий"
    cfg = get_ssid_config(r)
    if cfg is None:
        return None, "не удалось прочитать настройки Wi-Fi"
    ap = next((x for x in cfg if x["inst_id"] == GATE_AP), None)
    if not ap:
        return None, f"{GATE_AP} не найден"
    if ap["enable"]:
        return None, f"{GATE_AP} уже включён (SSID {ap['essid']!r}) — не трогаю"
    orig = {
        "enable": ap["enable"], "essid": ap["essid"], "psk": ap["psk"],
        "hidden": ap["hidden"],
        "isolation": ap["raw"].get("VapIsolationEnable", "0"),
        "max_users": ap["raw"].get("MaxUserNum", "8"),
    }
    if not ap["psk"] or "VapIsolationEnable" not in ap["raw"]:
        return None, "не удалось сохранить исходный ключ или изоляцию AP2 для отката"
    now = int(time.time())
    st = {
        "token": uuid.uuid4().hex, "ap": GATE_AP, "ssid": ssid,
        "password": password, "gw": r.gw, "orig": orig,
        "started_at": now, "expires_at": now + duration,
        "rotate_every": int(rotate_every or 0),
        "next_rotate": (now + int(rotate_every)) if rotate_every else 0,
        "rotations": 0,
    }
    st["pending"] = True
    save_json(GATE_FILE, st, private=True)
    ok, msg, _ = set_ap(r, GATE_AP, True, ssid, password, hidden=False,
                        isolation=True, max_users=16)
    if not ok:
        if not stop_gate(r, st):
            return None, msg + ". Откат не подтверждён, повтори остановку Gate"
        return None, msg
    st.pop("pending")
    save_json(GATE_FILE, st, private=True)
    return st, ""


def rotate_gate_password(r, st=None):
    st = st or load_gate()
    if not st:
        return None, "гостевой Wi-Fi не запущен"
    if st.get("pending") or st.get("gw") != r.gw:
        return None, "проверь исходную панель и заверши откат"
    pw = gen_password()
    ok, msg, _ = set_ap(r, st.get("ap", GATE_AP), True, st["ssid"], pw)
    if not ok:
        return None, msg
    now = int(time.time())
    st["password"] = pw
    st["rotations"] = int(st.get("rotations", 0)) + 1
    st["last_rotate"] = now
    st["next_rotate"] = (now + int(st["rotate_every"])) if st.get("rotate_every") else 0
    save_json(GATE_FILE, st, private=True)
    return pw, ""


def stop_gate(r, st=None, log=print):
    st = st or load_gate()
    if not st:
        remove_file(GATE_FILE)
        return True
    orig = st.get("orig") or {}
    if st.get("gw") != r.gw or not orig.get("psk") or "essid" not in orig:
        log("  Проверь исходную панель и сохранённые настройки AP2.")
        return False
    ok, msg, _ = set_ap(r, st.get("ap", GATE_AP), bool(orig.get("enable", False)),
                        orig["essid"], orig["psk"],
                        hidden=bool(orig.get("hidden", False)),
                        isolation=(orig.get("isolation") == "1"),
                        max_users=orig.get("max_users", "8"))
    if not ok:
        log(C["ye"] + f"  не удалось вернуть AP2: {msg}" + C["r"])
        return False
    remove_file(GATE_FILE)
    log(C["gr"] + "  гостевой Wi-Fi выключен, настройки AP2 восстановлены" + C["r"])
    return True


# --- фоновый сторож: ротация и автоотключение --------------------------------

def spawn_gate_daemon(token):
    try:
        with open(GATE_LOG, "a") as lf:
            subprocess.Popen([sys.executable, "-m", "nullphyx.gate", "--daemon", token],
                             cwd=BASE_DIR, stdout=lf, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        return True
    except Exception:
        return False


def daemon_main(token):
    def log(s):
        print(time.strftime("[%H:%M:%S] ") + s, flush=True)

    log("сторож гостевого Wi-Fi запущен")
    while True:
        st = load_json(GATE_FILE)
        if not st or st.get("token") != token:
            log("состояние gate снято — выхожу")
            return
        now = time.time()
        expires = st.get("expires_at") or 0
        if expires and now >= expires:
            log("время доступа истекло — отключаю гостевой Wi-Fi")
            r = find_router(st.get("gw"), log=log)
            if r and stop_gate(r, st, log):
                log("готово")
                return
            log("не получилось, повтор через 10 с")
            time.sleep(10)
            continue
        nxt = st.get("next_rotate") or 0
        if nxt and st.get("rotate_every") and now >= nxt:
            log("ротация пароля гостевого Wi-Fi")
            r = find_router(st.get("gw"), log=log)
            if not r:
                log("роутер недоступен, повтор через 10 с")
                time.sleep(10)
                continue
            pw, err = rotate_gate_password(r, st)
            if pw:
                log("пароль гостевой сети обновлён")
            else:
                log(f"не удалось: {err}; повтор через 30 с")
                time.sleep(30)
            continue
        waits = [2.0]
        if expires:
            waits.append(max(0.2, expires - now))
        if nxt:
            waits.append(max(0.2, nxt - now))
        time.sleep(min(waits))


# --- интерфейс ---------------------------------------------------------------

def _gate_brief(st):
    if st.get("pending"):
        return "Запись не подтверждена. Выполни откат через пункт 4."
    left = int(st.get("expires_at", 0) - time.time())
    rot = st.get("rotate_every") or 0
    tail = f"доступ до {fmt_clock(st['expires_at'])}"
    if left <= 0:
        tail = "время истекло — закрой вручную"
    if rot:
        nr = st.get("next_rotate") or 0
        tail += f", ротация через {fmt_duration(max(0, nr - time.time()))}"
    return tail


def gate_menu():
    while True:
        st = load_gate()
        print()
        print(C["cy"] + "  ┌─ GATE ─ гостевой Wi-Fi с QR и таймером ─────────────┐" + C["r"])
        if st:
            print(C["gr"] + f"  ● SSID: {st['ssid']}   пароль: {st['password']}" + C["r"])
            print(C["dim"] + f"    {_gate_brief(st)}" + C["r"])
        else:
            print(C["dim"] + "  ○ гостевой Wi-Fi выключен" + C["r"])
        print(C["dim"] + "  отдельный SSID на 2.4G (AP2), основные сети не трогаются" + C["r"])
        print(C["gr"] + "   1) запустить гостевой доступ" + C["r"])
        print(C["gr"] + "   2) показать QR и статус" + C["r"])
        print(C["gr"] + "   3) сменить пароль сейчас" + C["r"])
        print(C["gr"] + "   4) остановить и вернуть AP2 как было" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  gate> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            _gate_start_flow()
        elif choice == "2":
            if st and st.get("pending"):
                print(_gate_brief(st))
                continue
            if not st:
                print(C["dim"] + "  гостевой доступ не запущен" + C["r"])
                continue
            print(C["gr"] + f"\n  SSID: {st['ssid']}\n  пароль: {st['password']}" + C["r"])
            print(C["dim"] + f"  {_gate_brief(st)}" + C["r"])
            print_qr(st["ssid"], st["password"])
        elif choice == "3":
            if not st:
                print(C["dim"] + "  гостевой доступ не запущен" + C["r"])
                continue
            r = find_router(st.get("gw"), log=print)
            if not r:
                print(C["ye"] + "  роутер не найден" + C["r"])
                continue
            pw, err = rotate_gate_password(r, st)
            if pw:
                print(C["gr"] + f"  новый пароль: {pw}" + C["r"])
                print_qr(st["ssid"], pw)
            else:
                print(C["re"] + f"  не удалось: {err}" + C["r"])
        elif choice == "4":
            if not st:
                print(C["dim"] + "  гостевой доступ не запущен" + C["r"])
                continue
            r = find_router(st.get("gw"), log=print)
            if not r:
                print(C["ye"] + "  роутер не найден" + C["r"])
                continue
            stop_gate(r, st, log=print)
        else:
            print(C["re"] + "  нет такого" + C["r"])


def _gate_start_flow():
    r = find_router(None, log=print)
    if not r:
        print(C["ye"] + "  роутер не найден" + C["r"])
        return
    if load_gate():
        print(C["ye"] + "  гостевой Wi-Fi уже запущен — сначала останови (п. 4)" + C["r"])
        return
    ssid = ask(C["gr"] + "  имя гостевой сети" + C["r"], "NULPHYX-Guest")
    if not ssid:
        return
    dval = ask(C["gr"] + "  на сколько открыть (30m, 2h, 1h30m)" + C["r"], "2h")
    if dval is None:
        return
    duration = parse_duration(dval, "m")
    if not duration:
        print(C["re"] + "  не понял время" + C["r"])
        return
    if duration < 60:
        print(C["ye"] + "  минимум 1 минута" + C["r"])
        return
    default_rot = "15m" if duration > 1800 else max(1, duration // 180)
    rval = ask(C["gr"] + "  ротация пароля каждые (0 = без ротации)" + C["r"], str(default_rot))
    if rval is None:
        return
    if rval.strip() in ("0", "off", "нет", "no"):
        rotate_every = 0
    else:
        rotate_every = parse_duration(rval, "m") or 0
        if rotate_every and rotate_every >= duration:
            print(C["dim"] + "  ротация не чаще, чем раз в срок доступа — отключаю" + C["r"])
            rotate_every = 0
        elif rotate_every and rotate_every < 10:
            print(C["re"] + "  слишком частая ротация (минимум 10 с)" + C["r"])
            return
    pw = gen_password()
    print(C["dim"] + f"  создаю SSID {ssid!r} на AP2 (2.4G), пароль {pw}" + C["r"])
    print(C["dim"] + "  применяю настройки Wi-Fi..." + C["r"])
    st, err = start_gate(r, ssid, pw, duration, rotate_every)
    if not st:
        print(C["re"] + f"  не удалось: {err}" + C["r"])
        return
    print(C["gr"] + "  ГОСТЕВОЙ WI-FI ВКЛЮЧЁН" + C["r"])
    print(C["gr"] + f"  SSID: {st['ssid']}\n  пароль: {st['password']}" + C["r"])
    print(C["dim"] + f"  доступ до {fmt_clock(st['expires_at'])} (через {fmt_duration(duration)})"
          + (f", ротация каждые {fmt_duration(rotate_every)}" if rotate_every else "") + C["r"])
    if spawn_gate_daemon(st["token"]):
        print(C["dim"] + "  фоновый таймер: сам сменит пароль и выключит сеть" + C["r"])
    else:
        print(C["ye"] + "  фоновый таймер не запустился — следи вручную" + C["r"])
    print_qr(st["ssid"], st["password"])


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--daemon":
        daemon_main(sys.argv[2])
