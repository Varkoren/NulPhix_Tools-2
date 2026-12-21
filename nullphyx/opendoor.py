import concurrent.futures
import ipaddress
import itertools
import os
import re
import socket
import struct
import subprocess
import time
from urllib.parse import urlsplit

import requests

from .config import BASE_DIR, C
from .router import UA, default_gateway, find_router, tcp_open
from .state import load_json, save_json
from .util import ask

requests.packages.urllib3.disable_warnings()

OPEN_FILE = os.path.join(BASE_DIR, "open_doors.json")
LINK_FILE = os.path.join(BASE_DIR, "open_door_link.json")
AUDIT_FILE = os.path.join(BASE_DIR, "web_audit.json")

# порт → ожидаемая схема; для остальных портов _fetch пробует обе
WEB_PORTS = [
    (80, "http"), (81, "http"), (443, "https"), (631, "http"),
    (3000, "http"), (5000, "http"), (5001, "https"), (8000, "http"),
    (8008, "http"), (8080, "http"), (8081, "http"), (8088, "http"),
    (8090, "http"), (8123, "http"), (8443, "https"), (8888, "http"),
    (9000, "http"), (9090, "http"), (10000, "https"), (32400, "http"),
]
SWEEP_PORTS = (80, 443, 22, 445, 8080, 8443, 554, 631, 3389, 9100)
SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_MSG = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n')
MDNS_ADDR = ("224.0.0.251", 5353)
MDNS_TYPES = ("_services._dns-sd._udp.local", "_http._tcp.local")
HTTP_TIMEOUT = (2.0, 4.0)
MAX_BODY_BYTES = 512 * 1024

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
PASSWORD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']?password\b", re.I)
ARP_RE = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]{17})", re.I)
ARP_WIN_RE = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s", re.I)

# производители по первым трём октетам MAC
OUI = {
    "00:03:93": "Apple", "00:1b:63": "Apple", "3c:07:54": "Apple", "3c:22:fb": "Apple",
    "a4:83:e7": "Apple", "d0:81:7a": "Apple", "f0:18:98": "Apple", "dc:a9:04": "Apple",
    "8c:77:12": "Samsung", "e8:50:8b": "Samsung", "34:23:ba": "Samsung",
    "64:09:80": "Xiaomi", "78:11:dc": "Xiaomi", "f0:b4:29": "Xiaomi",
    "00:e0:fc": "Huawei", "48:46:fb": "Huawei", "70:72:3c": "Huawei", "00:46:4b": "Huawei",
    "50:c7:bf": "TP-Link", "98:da:c4": "TP-Link", "a4:2b:b0": "TP-Link",
    "c8:3a:35": "Tenda", "50:2b:73": "Tenda", "c4:6e:1f": "Tenda",
    "00:1b:11": "D-Link", "14:d6:4d": "D-Link", "00:1e:58": "D-Link",
    "00:14:6c": "Netgear", "2c:30:33": "Netgear", "a0:40:a0": "Netgear",
    "00:1f:c6": "ASUS", "2c:56:dc": "ASUS", "04:d4:c4": "ASUS",
    "4c:5e:0c": "MikroTik", "6c:3b:6b": "MikroTik", "74:4d:28": "MikroTik",
    "24:a4:3c": "Ubiquiti", "78:8a:20": "Ubiquiti", "f0:9f:c2": "Ubiquiti",
    "00:1b:21": "Intel", "3c:97:0e": "Intel", "00:1e:67": "Intel",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "00:11:32": "Synology", "00:1c:c0": "Synology",
    "44:19:b6": "Hikvision", "4c:bd:8f": "Hikvision", "c0:56:e3": "Hikvision",
    "3c:ef:8c": "Dahua", "90:02:a9": "Dahua", "e0:50:8b": "Dahua",
    "24:0a:c4": "Espressif", "84:f3:eb": "Espressif", "a4:cf:12": "Espressif",
    "3c:5a:b4": "Google", "f4:f5:d8": "Google", "54:60:09": "Google",
    "44:65:0d": "Amazon", "68:37:e9": "Amazon", "f0:27:2d": "Amazon",
    "00:13:a9": "Sony", "fc:0f:e6": "Sony", "00:1c:62": "LG", "2c:54:cf": "LG",
    "00:e0:4c": "Realtek", "00:01:6c": "Hon Hai", "00:15:eb": "ZTE",
    "34:4b:50": "ZTE", "00:15:a0": "Nokia", "00:17:88": "Philips",
    "10:d5:61": "Tuya", "00:0e:58": "Sonos", "18:b4:30": "Nest",
    "00:26:ab": "Epson", "00:1f:29": "HP", "3c:d9:2b": "HP",
    "00:1e:8f": "Canon", "00:80:77": "Brother",
    "00:09:bf": "Nintendo", "98:b6:e9": "Nintendo", "98:5f:d3": "Xbox",
}

DEVICE_HINTS = (
    (("hikvision", "dahua", "ipcam", "ip camera", "network camera", "nvr", "dvr",
      "onvif", "webcam", "rtsp"), "камера"),
    (("synology", "diskstation", "qnap", "openmediavault", "truenas", "nas"), "NAS"),
    (("cups", "printer", "ipp", "laserjet", "officejet", "epson", "brother", "canon"),
     "принтер"),
    (("luquid", "router", "gateway", "tenda", "tp-link", "keenetic", "mikrotik",
      "openwrt", "d-link", "netgear", "zyxel", "huawei", "zte"), "роутер"),
    (("plex", "jellyfin", "emby"), "медиасервер"),
    (("home assistant", "homeassistant", "smart home", "homekit"), "умный дом"),
    (("portainer", "webmin", "jenkins", "grafana", "prometheus", "kubernetes",
      "docker", "proxmox"), "сервер/панель"),
    (("unifi", "ubiquiti", "airport"), "сеть"),
    (("asterisk", "freepbx", "sip"), "телефония"),
)

PORT_HINTS = {5000: "NAS", 5001: "NAS", 631: "принтер", 32400: "медиасервер",
              8123: "умный дом", 10000: "панель", 9090: "панель"}

VENDOR_HINTS = (
    (("hikvision", "dahua", "axis", "reolink"), "камера"),
    (("synology", "qnap"), "NAS"),
    (("hp", "canon", "brother", "epson", "xerox"), "принтер"),
    (("tp-link", "tenda", "mikrotik", "ubiquiti", "netgear", "d-link", "asus", "zyxel"),
     "роутер"),
)

SERVICE_HINTS = (
    ("_ipp", "принтер"), ("_printer", "принтер"), ("_pdl-datastream", "принтер"),
    ("_rtsp", "камера"), ("_airplay", "медиа"), ("_raop", "медиа"),
    ("_googlecast", "медиа"), ("_smb", "NAS"), ("_afpovertcp", "NAS"),
    ("_nfs", "NAS"), ("_homekit", "умный дом"), ("_hap", "умный дом"),
    ("_ssh", "сервер"), ("_http", "веб"),
)


def _private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _ip_key(ip):
    try:
        return tuple(int(x) for x in ip.split("."))
    except (AttributeError, ValueError):
        return (999, 999, 999, 999)


def _arp_entries():
    out = []
    try:
        text = subprocess.check_output(["arp", "-a"], text=True, timeout=8)
    except Exception:
        return out
    for line in text.splitlines():
        if "incomplete" in line.lower():
            continue
        m = ARP_RE.search(line) or ARP_WIN_RE.search(line)
        if m:
            mac = m.group(2).lower().replace("-", ":")
            out.append((m.group(1), mac))
    return out


def _title(text):
    m = TITLE_RE.search(text or "")
    if not m:
        return ""
    value = re.sub(r"\s+", " ", m.group(1)).strip()
    return value[:70]


def _vendor(mac):
    mac = (mac or "").lower().replace("-", ":")
    parts = mac.split(":")
    if len(parts) < 3:
        return ""
    try:
        first = int(parts[0], 16)
    except ValueError:
        return ""
    name = OUI.get(":".join(parts[:3]), "")
    if not name and first & 0x02:
        return "локальный MAC"
    return name


def _has_word(text, words):
    for word in words:
        if len(word) <= 4:
            if re.search(rf"\b{re.escape(word)}\b", text):
                return True
        elif word in text:
            return True
    return False


def _device_type(door):
    text = " ".join((door.get("title") or "", door.get("server") or "",
                     door.get("final") or "")).lower()
    for words, label in DEVICE_HINTS:
        if _has_word(text, words):
            return label
    if door.get("port") in PORT_HINTS:
        return PORT_HINTS[door["port"]]
    vendor = (door.get("vendor") or "").lower()
    for words, label in VENDOR_HINTS:
        if _has_word(vendor, words):
            return label
    return ""


def _kind(door):
    if door.get("error"):
        return "no-http"
    if door.get("auth") or door.get("status") in (401, 403):
        return "auth"
    if door.get("status") and door["status"] < 400:
        return "open"
    return "denied"


def _normalize_url(value):
    """Return a safe HTTP(S) URL or raise ValueError for malformed input."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("пустая ссылка")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("разрешены только http и https")
    if not parts.hostname or parts.username or parts.password:
        raise ValueError("ссылка должна содержать только hostname без логина и пароля")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("некорректный порт") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("некорректный порт")
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host
    if parts.port:
        netloc += f":{parts.port}"
    return parts._replace(scheme=parts.scheme.lower(), netloc=netloc,
                          fragment="").geturl()


def _link_kind(item):
    if item.get("error"):
        return "no-http"
    if item.get("auth") or item.get("status") in (401, 403):
        return "auth"
    if item.get("status") and item["status"] < 400:
        return "open"
    return "denied"


def probe_link(value):
    """Inspect one explicitly supplied URL without crawling or brute forcing."""
    url = _normalize_url(value)
    started = time.monotonic()
    item = {"url": url, "final": "", "status": None, "title": "", "server": "",
            "content_type": "", "auth": False, "redirects": [], "missing_headers": [],
            "directory_listing": False, "tls": urlsplit(url).scheme == "https",
            "error": "", "elapsed_ms": 0, "password_form": False,
            "security_headers": {}}
    try:
        resp = requests.get(url, timeout=HTTP_TIMEOUT, verify=False, allow_redirects=True,
                            stream=True, headers={"User-Agent": UA})
        chunks, size = [], 0
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            take = min(len(chunk), MAX_BODY_BYTES - size)
            chunks.append(chunk[:take])
            size += take
            if size >= MAX_BODY_BYTES:
                break
        body = b"".join(chunks).decode(resp.encoding or "utf-8", "replace")
        headers = {k.lower(): v for k, v in resp.headers.items()}
        item.update(final=resp.url, status=resp.status_code, title=_title(body),
                    server=(resp.headers.get("Server") or "")[:80],
                    content_type=(resp.headers.get("Content-Type") or "")[:80],
                    auth=bool(PASSWORD_RE.search(body)) or resp.status_code in (401, 403)
                         or "www-authenticate" in headers,
                    password_form=bool(PASSWORD_RE.search(body)),
                    redirects=[r.url for r in resp.history] + ([resp.url] if resp.history else []),
                    directory_listing=bool(re.search(r"<title>Index of /|Directory listing for /",
                                                     body, re.I)))
        final_scheme = urlsplit(resp.url).scheme.lower()
        item["tls"] = final_scheme == "https"
        required = ("strict-transport-security", "content-security-policy",
                    "x-content-type-options", "x-frame-options", "referrer-policy")
        item["security_headers"] = {header: headers.get(header, "") for header in required}
        item["missing_headers"] = [header for header in required
                                    if header not in headers and final_scheme == "https"]
    except Exception as exc:
        item["error"] = exc.__class__.__name__
    flags = []
    if item.get("status") and not item.get("tls"):
        flags.append("без HTTPS")
    if item.get("missing_headers"):
        flags.append(f"нет security headers: {len(item['missing_headers'])}")
    if item.get("directory_listing"):
        flags.append("directory listing")
    item["risk_flags"] = flags
    item["security_score"] = max(
        0,
        100 - (25 if not item.get("tls") and item.get("status") else 0)
        - 12 * len(item.get("missing_headers") or [])
        - (30 if item.get("directory_listing") else 0),
    )
    item["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    item["kind"] = _link_kind(item)
    item["audit"] = {
        "https": bool(item.get("tls")),
        "hsts": bool(item.get("security_headers", {}).get("strict-transport-security")),
        "csp": bool(item.get("security_headers", {}).get("content-security-policy")),
        "clickjacking": bool(item.get("security_headers", {}).get("x-frame-options"))
        or "frame-ancestors" in item.get("security_headers", {}).get("content-security-policy", "").lower(),
        "nosniff": bool(item.get("security_headers", {}).get("x-content-type-options")),
        "referrer_policy": bool(item.get("security_headers", {}).get("referrer-policy")),
        "password_form_tls": not item.get("password_form") or bool(item.get("tls")),
        "redirect_chain": len(item.get("redirects") or []) <= 3,
    }
    return item


def _try_fetch(ep, scheme):
    url = f"{scheme}://{ep['ip']}:{ep['port']}{ep.get('path') or '/'}"
    door = dict(ep, scheme=scheme, url=url, status=None, final="", title="",
                server="", auth=False, error="", vendor=_vendor(ep.get("mac", "")))
    try:
        resp = requests.get(url, timeout=HTTP_TIMEOUT, verify=False, allow_redirects=True,
                            stream=True,
                            headers={"User-Agent": UA})
        chunks, size = [], 0
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            take = min(len(chunk), MAX_BODY_BYTES - size)
            chunks.append(chunk[:take])
            size += take
            if size >= MAX_BODY_BYTES:
                break
        body = b"".join(chunks).decode(resp.encoding or "utf-8", "replace")
        headers = {k.lower() for k in resp.headers}
        door.update(status=resp.status_code, final=resp.url,
                    title=_title(body), server=(resp.headers.get("Server") or "")[:60],
                    auth=bool(PASSWORD_RE.search(body)) or resp.status_code in (401, 403)
                         or "www-authenticate" in headers)
    except Exception as exc:
        door["error"] = exc.__class__.__name__
    return door


def _fetch(ep):
    door = _try_fetch(ep, ep["scheme"])
    # порт нестандартный и не ответил — пробуем другую схему
    if door["status"] is None and ep["port"] not in (80, 443):
        alt = "https" if ep["scheme"] == "http" else "http"
        alt_door = _try_fetch(ep, alt)
        if alt_door["status"] is not None:
            door = alt_door
    door["device"] = _device_type(door)
    return door


def _parse_ssdp(text):
    if not text.upper().startswith("HTTP/1.1 200"):
        return None
    headers = {}
    for line in text.splitlines()[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    if "st" not in headers and "usn" not in headers:
        return None
    return {"server": headers.get("server", "")[:60],
            "location": headers.get("location", ""),
            "st": headers.get("st", ""),
            "usn": headers.get("usn", "")}


def ssdp_discover(timeout=2.0):
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.3)
        sock.sendto(SSDP_MSG.encode(), SSDP_ADDR)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            item = _parse_ssdp(data.decode("utf-8", "ignore"))
            if not item:
                continue
            entry = found.setdefault(addr[0], {"ip": addr[0], "server": "",
                                               "location": "", "st": set()})
            if item["server"] and not entry["server"]:
                entry["server"] = item["server"]
            if item["location"] and not entry["location"]:
                entry["location"] = item["location"]
            if item["st"]:
                entry["st"].add(item["st"])
    finally:
        sock.close()
    for entry in found.values():
        entry["st"] = sorted(entry["st"])[:4]
    return sorted(found.values(), key=lambda x: _ip_key(x["ip"]))


def _ssdp_endpoints(ssdp, known):
    """Адреса из SSDP LOCATION, которые не попали в обычный скан портов."""
    extra = []
    for item in ssdp:
        loc = item.get("location") or ""
        if not loc.startswith(("http://", "https://")):
            continue
        try:
            parts = urlsplit(loc)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            continue
        if not parts.hostname or (parts.hostname, port) in known:
            continue
        known.add((parts.hostname, port))
        extra.append({"ip": parts.hostname, "port": port, "scheme": parts.scheme,
                      "name": "UPnP", "mac": "", "path": parts.path or "/"})
    return extra


def _dns_name(buf, off, depth=0):
    labels = []
    if depth > 16:
        raise ValueError("dns loop")
    while True:
        if off >= len(buf):
            raise ValueError("dns truncated")
        size = buf[off]
        if size == 0:
            off += 1
            break
        if size & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                raise ValueError("dns pointer")
            ptr = ((size & 0x3F) << 8) | buf[off + 1]
            tail, _ = _dns_name(buf, ptr, depth + 1)
            if tail:
                labels.append(tail)
            off += 2
            break
        labels.append(buf[off + 1:off + 1 + size].decode("utf-8", "replace"))
        off += 1 + size
    return ".".join(labels), off


def _mdns_query(name, qtype=12):
    parts = [p for p in name.split(".") if p]
    qname = b"".join(bytes([len(p.encode())]) + p.encode() for p in parts) + b"\x00"
    return struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)


def _mdns_parse(buf, out):
    if len(buf) < 12:
        return
    _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", buf[:12])
    off = 12
    for _ in range(qd):
        _, off = _dns_name(buf, off)
        off += 4
    for _ in range(an + ns + ar):
        _, off = _dns_name(buf, off)
        if off + 10 > len(buf):
            return
        rtype, _, _, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        end = off + rdlen
        if end > len(buf):
            return
        if rtype in (12, 33):  # PTR / SRV
            target, _ = _dns_name(buf, off + (6 if rtype == 33 else 0))
            if target:
                out.add(target.rstrip("."))
        off = end


def mdns_discover(timeout=2.0):
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.bind(("", MDNS_ADDR[1]))
        mreq = socket.inet_aton(MDNS_ADDR[0]) + socket.inet_aton("0.0.0.0")
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.settimeout(0.25)
        for name in MDNS_TYPES:
            sock.sendto(_mdns_query(name), MDNS_ADDR)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            services = set()
            try:
                _mdns_parse(data, services)
            except (ValueError, struct.error, IndexError):
                continue
            if services:
                entry = found.setdefault(addr[0], {"ip": addr[0], "services": set()})
                entry["services"] |= services
    except OSError:
        return []
    finally:
        sock.close()
    for entry in found.values():
        entry["services"] = sorted(entry["services"])[:6]
    return sorted(found.values(), key=lambda x: _ip_key(x["ip"]))


def _service_label(services):
    text = " ".join(services).lower()
    for key, label in SERVICE_HINTS:
        if key in text:
            return label
    return ""


def _rtsp_server(ip, port=554, timeout=1.5):
    req = (f"OPTIONS rtsp://{ip}/ RTSP/1.0\r\nCSeq: 1\r\n"
           f"User-Agent: {UA}\r\n\r\n").encode()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.sendall(req)
            data = sock.recv(2048).decode("utf-8", "ignore")
    except OSError:
        return ""
    if not data.startswith("RTSP/"):
        return ""
    for line in data.splitlines():
        if line.lower().startswith("server:"):
            return line.split(":", 1)[1].strip()[:60]
    return "RTSP"


def _lan_hosts(lan, limit=512):
    try:
        net = ipaddress.ip_network(f"{lan['ip']}/{lan['mask']}", strict=False)
    except (KeyError, TypeError, ValueError):
        return []
    return [str(ip) for ip in itertools.islice(net.hosts(), limit)]


def _probe_host(ip):
    for port in SWEEP_PORTS:
        if tcp_open(ip, port, timeout=0.22):
            return True
    return False


def _sweep(hosts):
    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futures = {ex.submit(_probe_host, ip): ip for ip in hosts}
        for fut in concurrent.futures.as_completed(futures):
            try:
                if fut.result():
                    alive.append(futures[fut])
            except Exception:
                pass
    return sorted(alive, key=_ip_key)


def _targets(deep, log):
    targets = []
    lan = {}
    gw = ""
    r = None
    try:
        r = find_router(None, log=lambda _: None)
    except Exception:
        r = None
    if r:
        gw = r.gw
        try:
            from .netinfo import collect_devices, get_lan_cfg
            lan = get_lan_cfg(r) or {}
            for d in collect_devices(r):
                if not d.get("online") or not d.get("ip") or d.get("is_self"):
                    continue
                targets.append({"ip": d["ip"], "name": d.get("name") or d["ip"],
                                "mac": d.get("mac") or ""})
        except Exception as exc:
            log(C["ye"] + f"  список устройств не получен: {exc}" + C["r"])
        if gw and not any(t["ip"] == gw for t in targets):
            targets.insert(0, {"ip": gw, "name": "роутер", "mac": ""})
    else:
        gw = default_gateway()
        if gw:
            targets.append({"ip": gw, "name": "шлюз", "mac": ""})
        for ip, mac in _arp_entries():
            if _private(ip):
                targets.append({"ip": ip, "name": mac, "mac": mac})
    if deep:
        hosts = _lan_hosts(lan or {"ip": gw, "mask": "255.255.255.0"})
        if hosts:
            log(C["dim"] + f"  ищу активные адреса: {len(hosts)} (до минуты)..." + C["r"])
            alive = _sweep(hosts)
            known = {t["ip"] for t in targets}
            arp = dict(_arp_entries())
            for ip in alive:
                if ip not in known:
                    targets.append({"ip": ip, "name": ip, "mac": arp.get(ip, "")})
            log(C["dim"] + f"  активных адресов: {len(alive)}" + C["r"])
    seen = set()
    targets = [t for t in targets if not (t["ip"] in seen or seen.add(t["ip"]))]
    return targets, gw, lan


def _scan_web(targets, log):
    tasks = [(t, port, scheme) for t in targets for port, scheme in WEB_PORTS]
    log(C["dim"] + f"  проверяю {len(WEB_PORTS)} портов на {len(targets)} адресах..." + C["r"])
    endpoints = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futures = {ex.submit(tcp_open, t["ip"], port, 0.3): (t, port, scheme)
                   for t, port, scheme in tasks}
        for fut in concurrent.futures.as_completed(futures):
            t, port, scheme = futures[fut]
            try:
                if fut.result():
                    endpoints.append({"ip": t["ip"], "port": port, "scheme": scheme,
                                      "name": t["name"], "mac": t["mac"]})
            except Exception:
                pass
    unique = {(e["ip"], e["port"]): e for e in endpoints}
    return sorted(unique.values(), key=lambda e: (_ip_key(e["ip"]), e["port"]))


def _fetch_all(endpoints):
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        return list(ex.map(_fetch, endpoints))


def _rtsp_scan(targets):
    def probe(t):
        if tcp_open(t["ip"], 554, timeout=0.3):
            return {"ip": t["ip"], "port": 554, "proto": "rtsp",
                    "server": _rtsp_server(t["ip"])}
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        return [x for x in ex.map(probe, targets) if x]


def _diff_doors(prev, cur):
    if not prev or not prev.get("ts"):
        return None
    old = {f"{d['ip']}:{d['port']}": d for d in (prev.get("doors") or [])}
    new = {f"{d['ip']}:{d['port']}": d for d in (cur.get("doors") or [])}
    added = [new[k] for k in new if k not in old]
    gone = [old[k] for k in old if k not in new]
    fields = ("title", "server", "status", "device", "vendor", "scheme", "final")
    changed = [new[k] for k in new if k in old and
               any(new[k].get(field) != old[k].get(field) for field in fields)]
    return {"new": added, "gone": gone, "changed": changed}


def scan_open_doors(deep=False, log=print):
    started = time.monotonic()
    prev = load_json(OPEN_FILE) or {}
    targets, gw, lan = _targets(deep, log)
    endpoints = _scan_web(targets, log)
    doors = _fetch_all(endpoints)
    services, ssdp, mdns = [], [], []
    if deep:
        services = _rtsp_scan(targets)
        ssdp = ssdp_discover()
        mdns = mdns_discover()
        known = {(e["ip"], e["port"]) for e in endpoints}
        extra = _ssdp_endpoints(ssdp, known)
        if extra:
            doors += _fetch_all(extra)
    doors = list({(d.get("ip"), d.get("port"), d.get("scheme")): d for d in doors}.values())
    doors.sort(key=lambda d: (_ip_key(d["ip"]), d["port"]))
    result = {"ts": int(time.time()), "gw": gw, "deep": bool(deep),
              "targets": len(targets), "lan": lan, "doors": doors,
              "services": services, "ssdp": ssdp, "mdns": mdns}
    result["changes"] = _diff_doors(prev, result)
    save_json(OPEN_FILE, result)
    print_doors(result)
    _print_changes(result["changes"])
    print(C["dim"] + f"  время: {time.monotonic() - started:.1f} с" + C["r"])
    return result


def _meta(door):
    parts = []
    if door.get("device"):
        parts.append(door["device"])
    if door.get("vendor"):
        parts.append(door["vendor"])
    if door.get("status"):
        parts.append(f"HTTP {door['status']}")
    if door.get("title"):
        parts.append(f"«{door['title']}»")
    if door.get("server"):
        parts.append(f"[{door['server']}]")
    return "  ·  ".join(parts)


def print_doors(result):
    doors = result.get("doors") or []
    print()
    print(C["cy"] + "  ┌─ OPEN DOOR ─ открытые панели и сайты ───────────────┐" + C["r"])
    if not doors:
        print(C["ye"] + "  открытых веб-интерфейсов не найдено" + C["r"])
    else:
        opened = [d for d in doors if _kind(d) == "open"]
        auth = [d for d in doors if _kind(d) == "auth"]
        other = [d for d in doors if _kind(d) == "denied"]
        for d in opened:
            print(C["re"] + f"  !! ОТКРЫТО  {d['url']}" + C["r"])
            print(C["dim"] + "     " + _meta(d) + C["r"])
        for d in auth:
            print(C["gr"] + f"   вход      {d['url']}" + C["r"])
            print(C["dim"] + "     " + _meta(d) + C["r"])
        for d in other:
            print(C["dim"] + f"   закрыто    {d['url']}  "
                  f"{d.get('error') or 'HTTP ' + str(d.get('status'))}" + C["r"])
        print()
        print(C["gr"] + f"  всего: {len(doors)}  без входа: {len(opened)}  "
              f"с входом: {len(auth)}" + C["r"])
    services = result.get("services") or []
    if services:
        print(C["dim"] + f"  сервисы: {len(services)}" + C["r"])
        for s in services:
            extra = f"  [{s['server']}]" if s.get("server") else ""
            print(C["dim"] + f"    {s['ip']}:{s['port']}  "
                  f"{s.get('proto', '').upper()}{extra}" + C["r"])
    ssdp = result.get("ssdp") or []
    if ssdp:
        print(C["dim"] + f"  UPnP/SSDP: {len(ssdp)} устройств" + C["r"])
        for s in ssdp:
            print(C["dim"] + f"    {s['ip']:<15} {s.get('server', '')[:40]:<40} "
                  f"{', '.join(s.get('st') or [])[:28]}" + C["r"])
    mdns = result.get("mdns") or []
    if mdns:
        print(C["dim"] + f"  mDNS: {len(mdns)} устройств" + C["r"])
        for m in mdns:
            svc = ", ".join(m.get("services") or [])[:70]
            print(C["dim"] + f"    {m['ip']:<15} {svc}" + C["r"])


def _print_changes(changes):
    if changes is None:
        return
    added = changes.get("new") or []
    gone = changes.get("gone") or []
    changed = changes.get("changed") or []
    if not (added or gone or changed):
        print(C["dim"] + "  с прошлого скана без изменений" + C["r"])
        return
    print()
    if added:
        print(C["re"] + f"  новые двери с прошлого скана: {len(added)}" + C["r"])
        for d in added:
            print(C["re"] + f"    + {d['url']}  {(d.get('title') or '')[:40]}" + C["r"])
    if changed:
        print(C["ye"] + f"  изменились: {len(changed)}" + C["r"])
        for d in changed:
            print(C["ye"] + f"    ~ {d['url']}  {(d.get('title') or '')[:40]}" + C["r"])
    if gone:
        print(C["dim"] + f"  закрылось: {len(gone)}" + C["r"])
        for d in gone:
            print(C["dim"] + f"    - {d['url']}" + C["r"])


def show_last():
    result = load_json(OPEN_FILE)
    if not result:
        print(C["ye"] + "  сканов ещё не было" + C["r"])
        return
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(result.get("ts", 0)))
    kind = "глубокий" if result.get("deep") else "быстрый"
    print(C["dim"] + f"  последний скан: {stamp}  ({kind})  адресов: "
          f"{result.get('targets', 0)}  дверей: {len(result.get('doors') or [])}" + C["r"])
    print_doors(result)
    _print_changes(result.get("changes"))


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
        mark = {"open": "БЕЗ ВХОДА", "auth": "вход"}.get(_kind(d), "закрыто")
        extra = f"  {d['device']}" if d.get("device") else ""
        print(C["gr"] + f"  {d['url']:<34}" + C["r"] + C["dim"]
              + f" {mark}  {(d.get('title') or '')[:40]}{extra}" + C["r"])


def show_changes():
    result = load_json(OPEN_FILE)
    if not result:
        print(C["ye"] + "  сканов ещё не было" + C["r"])
        return
    if result.get("changes") is None:
        print(C["dim"] + "  это был первый скан — сравнивать не с чем" + C["r"])
        return
    _print_changes(result["changes"])


def _print_link(item):
    if not item:
        print(C["ye"] + "  ссылок ещё не проверяли" + C["r"])
        return
    labels = {"open": "ДОСТУПЕН", "auth": "ТРЕБУЕТ ВХОД", "denied": "ЗАКРЫТ",
              "no-http": "НЕТ ОТВЕТА"}
    kind = item.get("kind") or _link_kind(item)
    print()
    print(C["cy"] + "  ┌─ LINK CHECK ─ проверка сайта по ссылке ──────────────┐" + C["r"])
    print(C["gr"] + f"  {labels.get(kind, kind.upper())}  {item.get('url', '')}" + C["r"])
    if item.get("error"):
        print(C["re"] + f"  ошибка: {item['error']}" + C["r"])
        return
    print(C["dim"] + f"  итог: {item.get('final') or item.get('url')}" + C["r"])
    print(C["dim"] + f"  HTTP {item.get('status')} · {item.get('content_type') or 'тип не указан'}"
          f" · {item.get('elapsed_ms', 0)} мс · security-score "
          f"{item.get('security_score', 0)}/100" + C["r"])
    if item.get("title"):
        print(C["dim"] + f"  title: {item['title']}" + C["r"])
    if item.get("server"):
        print(C["dim"] + f"  server: {item['server']}" + C["r"])
    redirects = item.get("redirects") or []
    if redirects:
        print(C["ye"] + f"  redirect-chain: {len(redirects)}" + C["r"])
        for target in redirects:
            print(C["dim"] + f"    → {target}" + C["r"])
    missing = item.get("missing_headers") or []
    if missing:
        print(C["ye"] + "  отсутствуют security headers: " + ", ".join(missing) + C["r"])
    if item.get("directory_listing"):
        print(C["re"] + "  обнаружен признак directory listing" + C["r"])
    if item.get("risk_flags"):
        print(C["ye"] + "  risk-flags: " + ", ".join(item["risk_flags"]) + C["r"])


def check_link():
    value = ask(C["gr"] + "  url> " + C["r"])
    if value is None:
        return
    try:
        item = probe_link(value)
    except ValueError as exc:
        print(C["re"] + f"  некорректная ссылка: {exc}" + C["r"])
        return
    save_json(LINK_FILE, item)
    _print_link(item)


def show_last_link():
    _print_link(load_json(LINK_FILE))


def _print_audit(item):
    if not item:
        print(C["ye"] + "  web-аудитов ещё не было" + C["r"])
        return
    print()
    print(C["cy"] + "  ┌─ WEB AUDIT ─ defensive security check ────────────────┐" + C["r"])
    print(C["gr"] + f"  {item.get('url', '')}  ·  score {item.get('security_score', 0)}/100"
          + C["r"])
    labels = {
        "https": "HTTPS",
        "hsts": "HSTS",
        "csp": "Content-Security-Policy",
        "clickjacking": "clickjacking protection",
        "nosniff": "X-Content-Type-Options",
        "referrer_policy": "Referrer-Policy",
        "password_form_tls": "password form over TLS",
        "redirect_chain": "redirect chain",
    }
    audit = item.get("audit") or {}
    for key, label in labels.items():
        passed = bool(audit.get(key))
        mark = "PASS" if passed else "FAIL"
        color = C["gr"] if passed else C["re"]
        print(color + f"  {mark:<4} {label}" + C["r"])
    if item.get("error"):
        print(C["re"] + f"  ошибка запроса: {item['error']}" + C["r"])


def web_audit_menu():
    while True:
        print()
        print(C["cy"] + "  ┌─ WEB AUDIT ─ проверка разрешённых сайтов ────────────┐" + C["r"])
        print(C["dim"] + "  пассивная проверка. Нет brute force, обхода входа и exploit-кода." + C["r"])
        print(C["gr"] + "   1) полный аудит сайта по ссылке" + C["r"])
        print(C["gr"] + "   2) показать последний аудит" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  audit> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            value = ask(C["gr"] + "  url> " + C["r"])
            if value is None:
                continue
            try:
                item = probe_link(value)
            except ValueError as exc:
                print(C["re"] + f"  некорректная ссылка: {exc}" + C["r"])
                continue
            save_json(AUDIT_FILE, item)
            _print_audit(item)
        elif choice == "2":
            _print_audit(load_json(AUDIT_FILE))
        else:
            print(C["re"] + "  нет такого" + C["r"])


def export_report():
    result = load_json(OPEN_FILE)
    if not result:
        print(C["ye"] + "  сканов ещё не было" + C["r"])
        return
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(result.get("ts", 0)))
    lines = [f"# Open Door — {stamp}", "",
             f"- шлюз: {result.get('gw') or '?'}",
             f"- режим: {'глубокий' if result.get('deep') else 'быстрый'}",
             f"- адресов проверено: {result.get('targets', 0)}",
             f"- найдено дверей: {len(result.get('doors') or [])}", ""]
    doors = result.get("doors") or []
    if doors:
        def cell(value):
            return str(value or "").replace("|", r"\|").replace("\n", " ").replace("\r", " ")

        lines += ["| Статус | URL | Тип | Вендор | Заголовок | Сервер |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for d in doors:
            status = {"open": "ОТКРЫТО", "auth": "вход"}.get(_kind(d), "закрыто")
            values = (status, d["url"], d.get("device", ""), d.get("vendor", ""),
                      d.get("title", ""), d.get("server", ""))
            lines.append("| " + " | ".join(cell(value) for value in values) + " |")
    for title, key in (("Сервисы", "services"), ("UPnP/SSDP", "ssdp"),
                       ("mDNS", "mdns")):
        items = result.get(key) or []
        if not items:
            continue
        lines += ["", f"## {title}", ""]
        for item in items:
            detail = item.get("server") or ""
            if not detail:
                st = item.get("st")
                detail = ", ".join(st) if isinstance(st, list) else (st or "")
            if not detail:
                detail = ", ".join(item.get("services") or [])
            where = f"{item.get('ip', '')}:{item.get('port', '')}".rstrip(":")
            lines.append(f"- {where} — {detail}".rstrip(" —"))
    link = load_json(LINK_FILE)
    if link:
        lines += ["", "## Последняя проверка ссылки", "",
                  f"- verdict: {link.get('kind', 'unknown')}",
                  f"- URL: {link.get('url', '')}",
                  f"- итоговый URL: {link.get('final') or link.get('url', '')}",
                  f"- HTTP: {link.get('status') or 'нет ответа'}",
                  f"- redirect-chain: {len(link.get('redirects') or [])}",
                  f"- security-score: {link.get('security_score', 0)}/100"]
        if link.get("missing_headers"):
            lines.append("- отсутствующие security headers: " +
                         ", ".join(link["missing_headers"]))
        if link.get("risk_flags"):
            lines.append("- risk-flags: " + ", ".join(link["risk_flags"]))
    audit = load_json(AUDIT_FILE)
    if audit:
        lines += ["", "## Web Audit", "",
                  f"- URL: {audit.get('url', '')}",
                  f"- security-score: {audit.get('security_score', 0)}/100"]
        for key, passed in (audit.get("audit") or {}).items():
            lines.append(f"- {key}: {'PASS' if passed else 'FAIL'}")
    path = os.path.join(BASE_DIR, time.strftime("open_doors_%Y%m%d_%H%M%S.md"))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(C["gr"] + f"  отчёт сохранён: {path}" + C["r"])


def opendoor_menu():
    while True:
        print()
        print(C["cy"] + "  ┌─ OPEN DOOR ─ открытые панели сети ───────────────────┐" + C["r"])
        print(C["dim"] + "  веб-интерфейсы устройств: роутеры, камеры, принтеры, NAS" + C["r"])
        last = load_json(OPEN_FILE)
        if last:
            stamp = time.strftime("%H:%M", time.localtime(last.get("ts", 0)))
            print(C["dim"] + f"  последний скан: {stamp}, дверей "
                  f"{len(last.get('doors') or [])}, адресов {last.get('targets', 0)}"
                  + C["r"])
        print(C["gr"] + "   1) быстрый скан (DHCP/ARP)" + C["r"])
        print(C["gr"] + "   2) глубокая проверка (+sweep, SSDP/mDNS, RTSP)" + C["r"])
        print(C["gr"] + "   3) показать последний результат" + C["r"])
        print(C["gr"] + "   4) только ссылки (сайты)" + C["r"])
        print(C["gr"] + "   5) что изменилось с прошлого скана" + C["r"])
        print(C["gr"] + "   6) экспорт отчёта (Markdown)" + C["r"])
        print(C["gr"] + "   7) проверить сайт по ссылке" + C["r"])
        print(C["gr"] + "   8) показать последнюю проверку ссылки" + C["r"])
        print(C["gr"] + "   9) web audit — пассивная проверка сайта" + C["r"])
        print(C["gr"] + "   0) назад" + C["r"])
        choice = ask(C["gr"] + "  door> " + C["r"])
        if choice is None or choice == "0":
            return
        if choice == "1":
            scan_open_doors(log=print)
        elif choice == "2":
            scan_open_doors(deep=True, log=print)
        elif choice == "3":
            show_last()
        elif choice == "4":
            show_sites()
        elif choice == "5":
            show_changes()
        elif choice == "6":
            export_report()
        elif choice == "7":
            check_link()
        elif choice == "8":
            show_last_link()
        elif choice == "9":
            web_audit_menu()
        else:
            print(C["re"] + "  нет такого" + C["r"])
