# probe_filter.py - read-only: login, extract live token, fetch Filter Criteria + DNS pages
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

# login
j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("login:", j.get("login_need_refresh"), "| token:", j.get("sess_token"))

app = s.get(GW + "/", timeout=10).text
open("app.html", "w").write(app)

# live token is hex-escaped in the page JS
m = re.search(r'var _sessionTmpToken = "((?:\\x[0-9a-fA-F]{2})+)"', app)
live = ""
if m:
    live = "".join(chr(int(h, 16)) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1)))
print("live token:", live)

def fetch(tag, fn):
    r = s.get(GW + f"/?_type=menuView&_tag={tag}", timeout=10)
    open(fn, "w").write(r.text)
    print(f"\n=== {tag} -> {r.status_code} len={len(r.text)} saved {fn}")
    return r.text

html = fetch("filterCriteria", "filter.html")
dns = fetch("dns", "dns.html")

for name, page in (("filter", html), ("dns", dns)):
    print(f"\n----- {name}: inputs -----")
    for mm in re.finditer(r"<(input|select|textarea)[^>]*>", page, re.I):
        tag = mm.group(0)
        n = re.search(r'(?:name|id)=["\']?([^"\'\s>]+)', tag, re.I)
        t = re.search(r'type=["\']?([^"\'\s>]+)', tag, re.I)
        v = re.search(r'value=["\']?([^"\'\s>]*)', tag, re.I)
        if n:
            print(f"  {t.group(1) if t else 'select':9} {n.group(1):30} {v.group(1) if v else ''}")
    print(f"----- {name}: .lua endpoints -----")
    for u in sorted(set(re.findall(r'["\']([^"\']*\.lua[^"\']*)["\']', page))):
        print(" ", u)
    print(f"----- {name}: _tag mentions -----")
    print(" ", sorted(set(re.findall(r"_tag=([\w\-.]+)", page))))

# try data endpoints with live token in query and body
if live:
    for tag in ("firewall_urlfilter_m.lua", "firewall_urlfilter_m", "firewall_filterglobal_t.lua",
                "dns_hostname_t.lua", "dns_localdns_t.lua"):
        u = f"/?_type=menuData&_tag={tag}&_sessionTOKEN={live}"
        p = s.get(GW + u, timeout=8)
        print(f"\nGET {u[:80]} -> {p.status_code} len={len(p.text)} timeout={'SessionTimeout' in p.text}")
        if len(p.text) < 3000:
            print("  ", " ".join(p.text.split())[:400])
