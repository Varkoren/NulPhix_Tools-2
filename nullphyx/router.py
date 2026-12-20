import base64
import getpass
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

import requests

from .config import ADMIN_PASS, ADMIN_USER, BASE_DIR, DEFAULT_GW, PANEL_IP

requests.packages.urllib3.disable_warnings()

CREDS_FILE = os.path.join(BASE_DIR, "credentials.json")

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
      "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36")

COMMON_PANELS = ("192.168.1.1", "192.168.0.1", "192.168.8.1",
                 "192.168.100.1", "10.0.0.1")

PUBKEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV
7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb
1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9
hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc
fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb
GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w
nwIDAQAB
-----END PUBLIC KEY-----"""

OSSL_PUB = os.path.join(tempfile.gettempdir(), "nulphyx_luq_pub.pem")
TOKEN_RE = re.compile(r'_sessionTmpToken\s*=\s*"((?:\\x[0-9a-fA-F]{2})+)"')


def page_token(html):
    toks = []
    for m in TOKEN_RE.finditer(html or ""):
        toks.append("".join(chr(int(h, 16))
                            for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))))
    return toks[-1] if toks else None


def rsa_encrypt(text):
    if not os.path.exists(OSSL_PUB):
        with open(OSSL_PUB, "w") as f:
            f.write(PUBKEY)
    p = subprocess.run(
        ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", OSSL_PUB,
         "-pkeyopt", "rsa_padding_mode:pkcs1"],
        input=text.encode("utf-8"), capture_output=True, timeout=10)
    if p.returncode != 0:
        raise RuntimeError("openssl: " + p.stderr.decode(errors="ignore")[:200])
    return base64.b64encode(p.stdout).decode()


def check_header(post_body):
    digest_hex = hashlib.sha256(post_body.encode("utf-8")).hexdigest()
    return rsa_encrypt(digest_hex)


def parse_xml_instances(xml_text, container):
    try:
        root = ET.fromstring((xml_text or "").strip())
    except ET.ParseError:
        return None
    out = []
    for box in root.findall(container):
        for inst in box.findall("Instance"):
            d = {}
            for pn, pv in zip(inst.findall("ParaName"), inst.findall("ParaValue")):
                d[(pn.text or "").strip()] = (pv.text or "").strip()
            if d:
                out.append(d)
    return out


def xml_ptr(xml_text):
    return ET.fromstring((xml_text or "").strip())


def xml_status(xml_text):
    try:
        root = ET.fromstring((xml_text or "").strip())
    except ET.ParseError:
        return False, "bad-xml", "", ""
    err = (root.findtext("IF_ERRORSTR") or "").strip()
    eid = (root.findtext("IF_ERRORID") or "").strip()
    iid = (root.findtext("_InstID") or root.findtext("INSTIDENTITY") or "").strip()
    ok = (err == "SUCC" and eid in ("0", ""))
    return ok, (err or "?"), eid, iid


def default_gateway():
    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["route", "-n", "get", "default"],
                                          text=True, timeout=5, stderr=subprocess.DEVNULL)
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        elif sys.platform.startswith("linux"):
            out = subprocess.check_output(["ip", "route"], text=True, timeout=5)
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return DEFAULT_GW


def local_ip(gw):
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sk.connect((gw, 80))
            ip = sk.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            sk.close()
    except Exception:
        pass
    return "192.168.1.250"


def local_mac(gw=None):
    gw = gw or default_gateway()
    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["route", "-n", "get", gw], text=True,
                                          timeout=5, stderr=subprocess.DEVNULL)
            m = re.search(r"interface:\s*(\S+)", out)
            if m:
                out2 = subprocess.check_output(["ifconfig", m.group(1)], text=True, timeout=5)
                m2 = re.search(r"\bether\s+([0-9a-f:]{17})", out2, re.I)
                if m2:
                    return m2.group(1).lower()
        else:
            out = subprocess.check_output(["ip", "route", "get", gw], text=True, timeout=5)
            m = re.search(r"dev\s+(\S+)", out)
            if m:
                with open(f"/sys/class/net/{m.group(1)}/address") as f:
                    return f.read().strip().lower()
    except Exception:
        pass
    return ""


def tcp_open(ip, port=80, timeout=1.2):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


class Router:

    def __init__(self, gw, user=ADMIN_USER, password=ADMIN_PASS):
        self.gw = gw
        self.base = f"http://{gw}"
        self.user = user
        self.password = password
        self.s = None


    def _post_creds(self, s, sess):
        r = s.get(self.base + "/?_type=loginData&_tag=login_token", timeout=8)
        tok = re.sub(r"<[^>]+>", "", r.text).strip()
        pwd = hashlib.sha256((self.password + tok).encode()).hexdigest()
        r = s.post(self.base + "/?_type=loginData&_tag=login_entry", timeout=8,
                   data={"action": "login", "Password": pwd,
                         "Username": self.user, "_sessionTOKEN": sess})
        j = r.json()
        return bool(j.get("login_need_refresh"))

    def _login_once(self):
        s = requests.Session()
        s.verify = False
        s.headers["User-Agent"] = UA
        try:
            r = s.get(self.base + "/?_type=loginData&_tag=login_entry", timeout=8)
            try:
                j = r.json()
            except ValueError:
                return "not_luq", None
            sess = j.get("sess_token", "")
            if not sess or not self._post_creds(s, sess):
                return "retry", None
            home = s.get(self.base + "/", timeout=10).text
            if "loginWrapper" in home:
                return "busy", None
            self.s = s
            return "ok", None
        except requests.RequestException:
            return "retry", None
        except (ValueError, KeyError):
            return "not_luq", None

    def login(self, retries=3):
        self.last_status = None
        for attempt in range(retries):
            status, _ = self._login_once()
            self.last_status = status
            if status == "ok":
                return True
            if status in ("not_luq", "busy"):
                return False
            time.sleep(0.35 + attempt * 0.3)
        return False

    def ensure(self):
        if self.s is None:
            return self.login()
        return True

    def relogin(self):
        self.s = None
        return self.login()


    @staticmethod
    def _bad(text):
        if not text:
            return True
        if "SessionTimeout" in text:
            return True
        return "<ajax_response_xml_root" not in text

    def _open_view(self, view):
        r = self.s.get(self.base + f"/?_type=menuView&_tag={view}", timeout=10)
        return page_token(r.text)

    def get_data(self, view, tag, extra="", retries=4, want_token=False):
        last = ""
        for attempt in range(retries):
            if not self.ensure():
                time.sleep(0.4)
                continue
            try:
                tok = self._open_view(view)
                r = self.s.get(self.base + f"/?_type=menuData&_tag={tag}{extra}", timeout=10)
                text = r.text
                last = text
                if tok and not self._bad(text):
                    return (text, tok) if want_token else text
            except requests.RequestException:
                pass
            time.sleep(0.2 + attempt * 0.15)
            self.relogin()
        return ("", "") if want_token else ""

    def post(self, view, tag, fields, retries=4):
        last = ""
        for attempt in range(retries):
            if not self.ensure():
                time.sleep(0.3)
                continue
            try:
                tok = self._open_view(view)
                if not tok:
                    raise requests.RequestException("no token")
                body = fields + "&_sessionTOKEN=" + tok
                hdr = {
                    "Check": check_header(body),
                    "X-Requested-With": "XMLHttpRequest",
                    "Referer": self.base + f"/?_type=menuView&_tag={view}",
                    "Origin": self.base,
                    "Accept": "*/*",
                    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                }
                r = self.s.post(self.base + f"/?_type=menuData&_tag={tag}",
                                data=body.encode("utf-8"), headers=hdr, timeout=8)
                text = r.text
                last = text
                low = (text or "").lower()
                if (text and "sessiontimeout" not in low and "<html" not in low
                        and "if_errorid>-1452<" not in low):
                    return text
            except requests.RequestException:
                pass
            except RuntimeError:
                pass
            time.sleep(0.25 + attempt * 0.15)
            if attempt >= 0:
                self.relogin()
        return last if (last and "<html" not in last.lower()) else ""


def router_candidates(preferred=None):
    """Адреса, где искать панель LuQUID.

    Приоритет: адрес из state (preferred) → NULPHYX_ROUTER → PANEL_IP →
    шлюз по умолчанию → типовые адреса домашних роутеров.
    preferred и NULPHYX_ROUTER — жёсткая привязка (только этот адрес).
    """
    import ipaddress

    def clean(value):
        if not value:
            return None
        try:
            ip = str(ipaddress.IPv4Address(str(value).strip()))
        except (ipaddress.AddressValueError, ValueError):
            return None
        return None if ip.startswith("127.") else ip

    if preferred:
        ip = clean(preferred)
        return [ip] if ip else []
    if "NULPHYX_ROUTER" in os.environ:
        ip = clean(os.environ.get("NULPHYX_ROUTER"))
        return [ip] if ip else []
    out = []

    def add(value):
        ip = clean(value)
        if ip and ip not in out:
            out.append(ip)

    add(PANEL_IP)
    add(default_gateway())
    for ip in COMMON_PANELS:
        add(ip)
    return out


def probe_luq(ip, timeout=1.2):
    try:
        r = requests.get(f"http://{ip}/?_type=loginData&_tag=login_entry",
                         timeout=timeout, verify=False, headers={"User-Agent": UA})
        j = r.json()
        return isinstance(j, dict) and "sess_token" in j
    except Exception:
        return False


def load_credentials():
    try:
        with open(CREDS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        user = str(data.get("user") or "").strip()
        password = str(data.get("password") or "")
        return {"user": user, "password": password} if user and password else None
    except (OSError, ValueError):
        return None


def save_credentials(user, password):
    tmp = CREDS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"user": user, "password": password}, f, indent=2)
        os.replace(tmp, CREDS_FILE)
        os.chmod(CREDS_FILE, 0o600)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def credential_pairs():
    pairs = []

    def add(user, password):
        if user and password and (user, password) not in pairs:
            pairs.append((user, password))

    add(os.environ.get("NULPHYX_USER", ""), os.environ.get("NULPHYX_PASS", ""))
    saved = load_credentials()
    if saved:
        add(saved["user"], saved["password"])
    add(ADMIN_USER, ADMIN_PASS)
    return pairs


def _can_prompt():
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, OSError):
        return False


def _prompt_credentials():
    print("  admin/admin и сохранённые данные не подошли.")
    print("  Введи логин и пароль от веб-панели роутера.")
    user = input("  логин: ").strip() or ADMIN_USER
    password = getpass.getpass("  пароль: ")
    return user, password


def find_router(preferred=None, log=None):
    candidates = router_candidates(preferred)
    if not candidates:
        if log:
            log("  Некорректный IPv4 в NULPHYX_ROUTER. Укажи адрес панели или очисти переменную.")
        return None
    pairs = credential_pairs()
    reachable = [gw for gw in candidates if tcp_open(gw, 80, timeout=0.6)]
    for gw in candidates:
        if gw not in reachable and log:
            log(f"  {gw}: порт 80 закрыт — пропускаю")
    any_busy = False
    for gw in reachable:
        busy = False
        for user, password in pairs:
            r = Router(gw, user, password)
            if r.login(retries=1):
                if log:
                    log(f"  панель LuQUID: {gw} — вход {user}/{'*' * len(password)} выполнен")
                return r
            if getattr(r, "last_status", None) == "busy":
                busy = True
        if busy:
            any_busy = True
            if log:
                log(f"  {gw}: панель занята другой активной сессией — закрой её в браузере")
        elif log:
            log(f"  {gw}: логин/пароль не подошёл (пробовал {len(pairs)} вариант(а))")
    if reachable and not any_busy and _can_prompt():
        user, password = _prompt_credentials()
        if password:
            for gw in reachable:
                r = Router(gw, user, password)
                if r.login(retries=1):
                    if log:
                        log(f"  панель LuQUID: {gw} — вход {user}/{'*' * len(password)} выполнен")
                    if (user, password) != (ADMIN_USER, ADMIN_PASS):
                        answer = input("  запомнить логин/пароль в credentials.json? (да/нет): ")
                        if answer.strip().lower() in ("да", "yes", "y", "д"):
                            save_credentials(user, password)
                            if log:
                                log(f"  сохранено: {CREDS_FILE}")
                    return r
            if log:
                log("  введённые логин/пароль тоже не подошли")
    if log:
        log("  панель LuQUID не найдена (пробовал: " + ", ".join(candidates) + ")")
    return None
