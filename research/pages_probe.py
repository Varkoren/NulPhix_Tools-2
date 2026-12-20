# pages_probe.py - найти страницы панели перебором
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = "Mozilla/5.0 Chrome/120"

j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("login:", j.get("login_need_refresh"))
s.get(GW + "/", timeout=10)

CANDIDATES = [
    "firewall", "security", "network", "wlan", "lan", "wan", "accessdev",
    "accountMgr", "application", "management", "admin", "filter",
    "urlfilter", "url_filter", "parental", "acl", "macfilter", "ipfilter",
    "portfilter", "dmz", "upnp", "ddns", "route", "nat", "system", "tools",
    "status", "home", "internet", "access_ctrl", "accesscontrol",
    "filter_conf", "security_conf", "firewall_conf", "firewall_config",
    "firewall_dos", "device", "devices", "host", "hosts", "client",
    "clients", "qos", "bandwidth", "time", "sntp", "log", "logs",
    "diagnostic", "backup", "update", "firmware", "voice", "voip", "usb",
]

print("\n=== live pages (len != 1486) ===")
found = []
for tag in CANDIDATES:
    try:
        p = s.get(GW + f"/?_type=menuView&_tag={tag}", timeout=6)
        if p.status_code == 200 and len(p.text) != 1486:
            found.append((tag, len(p.text)))
            print(f"  {tag:22} len={len(p.text):6}")
    except Exception:
        pass

# _MenuInfo из главной
app = open("app.html").read()
print("\n=== _MenuInfo ctx ===")
for m in re.finditer(r"_MenuInfo", app):
    print("-", " ".join(app[max(0, m.start() - 150):m.start() + 300].split())[:400])

print("\n=== Menu3/Page ctx ===")
for kw in ("Menu3Page", "Menu3Name", "Menu3", "PageID"):
    hits = list(re.finditer(kw, app))[:4]
    for m in hits:
        print(f"[{kw}]", " ".join(app[max(0, m.start() - 100):m.start() + 200].split())[:280])