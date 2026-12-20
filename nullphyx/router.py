# router.py — клиент панели LuQUID (Huawei/ZTE ONT): логин, перехват сессии, menuView/menuData
import base64
import hashlib
import html as html_lib
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

import requests

from .config import ADMIN_PASS, ADMIN_USER, DEFAULT_GW

requests.packages.urllib3.disable_warnings()

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
      "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36")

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
PREEMPT_RE = re.compile(r'name=["\']?preempt_sessid["\']?\s+value=["\']?([0-9a-fA-F]+)')


# --- вспомогательные разборы -------------------------------------------------

def page_token(html):
    """Последний _sessionTmpToken на странице (он же актуальный)."""
    toks = []
    for m in TOKEN_RE.finditer(html or ""):
        toks.append("".join(chr(int(h, 16))
                            for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))))
    return toks[-1] if toks else None


def rsa_encrypt(text):
    """RSA PKCS1v1.5 (base64) — как asyEncode() в JS (ключ панели)."""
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
    """Check = RSA(PKCS1v1.5, sha256_hex(body)) — как asyEncode()+sha256() в JS."""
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


# --- сеть -------------------------------------------------------------------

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
    """IP мака в направлении gw (за Tenda это адрес в подсети Tenda, не LAN ONT)."""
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
    """MAC-адрес интерфейса, через который идёт трафик к gw (en0 на macOS)."""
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


# --- клиент роутера ----------------------------------------------------------

class Router:
    """Одна сессия админки LuQUID с автоперелогином.

    Особенность прошивки: одновременно разрешена только одна админ-сессия.
    Если зайти с другого адреса (например, из-под Tenda / Wi-Fi Home 1),
    роутер показывает страницу «Another user is configuring the device!»
    и не пускает, пока не перехватить (preempt) чужую сессию.
    Router.login() делает это автоматически.
    """

    def __init__(self, gw, user=ADMIN_USER, password=ADMIN_PASS):
        self.gw = gw
        self.base = f"http://{gw}"
        self.user = user
        self.password = password
        self.s = None
        self.preempted = None  # кто был выбит из админки (если был)

    # --- вход ---

    def _post_creds(self, s, sess):
        r = s.get(self.base + "/?_type=loginData&_tag=login_token", timeout=8)
        tok = re.sub(r"<[^>]+>", "", r.text).strip()
        pwd = hashlib.sha256((self.password + tok).encode()).hexdigest()
        r = s.post(self.base + "/?_type=loginData&_tag=login_entry", timeout=8,
                   data={"action": "login", "Password": pwd,
                         "Username": self.user, "_sessionTOKEN": sess})
        j = r.json()
        return bool(j.get("login_need_refresh"))

    @staticmethod
    def _preempt_label(home):
        m = re.search(r'<label for="radio\d+">(.*?)</label>', home or "", re.S)
        if not m:
            return None
        return html_lib.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip()

    def _login_once(self):
        s = requests.Session()
        s.verify = False
        s.headers["User-Agent"] = UA
        try:
            r = s.get(self.base + "/?_type=loginData&_tag=login_entry", timeout=8)
            try:
                j = r.json()
            except ValueError:
                return "not_luq", None  # это не LuQUID (например, Tenda)
            sess = j.get("sess_token", "")
            if not sess or not self._post_creds(s, sess):
                return "retry", None
            home = s.get(self.base + "/", timeout=10).text
            label = None
            if "loginWrapper" in home:
                if "preempt_sessid" not in home:
                    return "retry", None
                sids = list(dict.fromkeys(PREEMPT_RE.findall(home)))
                if not sids:
                    return "retry", None
                label = self._preempt_label(home)
                for sid in sids:
                    s.post(self.base + "/?_type=loginData&_tag=login_preempt", timeout=8,
                           data={"action": "preempt", "preempt_sessid": sid})
                home = s.get(self.base + "/", timeout=10).text
                if "loginWrapper" in home:
                    if "preempt_sessid" in home:
                        return "retry", None
                    j2 = s.get(self.base + "/?_type=loginData&_tag=login_entry", timeout=8).json()
                    if not j2.get("sess_token") or not self._post_creds(s, j2["sess_token"]):
                        return "retry", None
                    home = s.get(self.base + "/", timeout=10).text
            if "loginWrapper" in home:
                return "retry", None
            self.s = s
            return "ok", label
        except requests.RequestException:
            return "retry", None
        except (ValueError, KeyError):
            return "not_luq", None

    def login(self, retries=3):
        for attempt in range(retries):
            status, label = self._login_once()
            if status == "ok":
                self.preempted = label
                return True
            if status == "not_luq":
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

    # --- запросы к панели ---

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
        """GET menuData с автоперелогином. Возвращает xml-текст (или (xml, token))."""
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
        """POST в menuData с подписью Check (tag — имя lua-обработчика)."""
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
    dg = default_gateway()
    out = []
    for gw in (preferred, dg, DEFAULT_GW):
        if gw and gw not in out:
            out.append(gw)
    if dg:
        guess = ".".join(dg.split(".")[:3] + ["1"])
        if guess not in out:
            out.append(guess)
    return out


def find_router(preferred=None, log=None):
    """Ищет основной LuQUID-роутер: state['gw'], текущий шлюз, 192.168.1.1, x.y.z.1.

    Нужно для работы из-под второго роутера (Tenda / Home 1): там default gateway
    равен 192.168.0.1, а панель ONT живёт на 192.168.1.1.
    """
    dg = default_gateway()
    for gw in router_candidates(preferred):
        if not tcp_open(gw, 80, 1.2):
            if log and gw != dg:
                log(f"  {gw}: порт 80 закрыт — пропускаю")
            continue
        r = Router(gw)
        if r.login():
            if log and gw != dg:
                log(f"  основной роутер найден: {gw} (шлюз по умолчанию {dg})")
            if r.preempted:
                log(f"  админ-сессия была занята ({r.preempted}) — перехватил управление")
            return r
        if log:
            log(f"  {gw}: LuQUID не отвечает — пропускаю")
    return None
