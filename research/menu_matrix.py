# menu_matrix.py - read-only: figure out what menuData needs
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = UA

j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("login:", j)
app = s.get(GW + "/", timeout=10).text
m = re.search(r'var _sessionTmpToken = "((?:\\x[0-9a-fA-F]{2})+)"', app)
live = "".join(chr(int(h, 16)) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))) if m else ""
print("live:", live, "| cookies:", s.cookies.get_dict())

base = GW + "/?_type=menuData&_tag=firewall_homepage_lua.lua"
urlf = GW + "/?_type=menuData&_tag=firewall_urlfilter_m.lua"
page_ref = GW + "/?_type=menuView&_tag=filterCriteria"

def probe(name, method, url, **kw):
    try:
        if method == "GET":
            r = s.get(url, timeout=8, **kw)
        else:
            r = s.post(url, timeout=8, **kw)
        t = "SessionTimeout" in r.text
        print(f"{name:48} -> {r.status_code} len={len(r.text):5} timeout={t} ct={r.headers.get('Content-Type','')[:30]}")
        if not t and len(r.text) < 600:
            print("   ", " ".join(r.text.split())[:400])
        return r
    except Exception as e:
        print(f"{name:48} -> ERR {e}")

probe("A plain homepage.lua", "GET", base)
probe("B plain urlfilter_m.lua", "GET", urlf)
probe("C +Referer filterCriteria", "GET", urlf, headers={"Referer": page_ref})
probe("D +XRW", "GET", urlf, headers={"X-Requested-With": "XMLHttpRequest"})
probe("E +Referer/ page", "GET", urlf, headers={"Referer": GW + "/"})
probe("F +token query", "GET", urlf + "&_sessionTOKEN=" + live)
probe("G +token+referer+xrw", "GET", urlf + "&_sessionTOKEN=" + live,
      headers={"Referer": page_ref, "X-Requested-With": "XMLHttpRequest"})
probe("H cookie _sessionTOKEN", "GET", urlf, cookies={"_sessionTOKEN": live})
probe("I header _sessionTOKEN", "GET", urlf, headers={"_sessionTOKEN": live})

# POST variants
probe("J POST token only", "POST", urlf, data={"_sessionTOKEN": live})
probe("K POST token+IF_ACTION=Apply(empty)", "POST", urlf,
      data={"IF_ACTION": "Apply", "_sessionTOKEN": live})
probe("L POST token+XRW+referer", "POST", urlf,
      data={"_sessionTOKEN": live},
      headers={"Referer": page_ref, "X-Requested-With": "XMLHttpRequest"})
probe("L2 POST token form-encoded explicit", "POST", urlf,
      data="_sessionTOKEN=" + live,
      headers={"Content-Type": "application/x-www-form-urlencoded"})

# maybe menuView of data page?
probe("M menuView urlfilter_m.lua", "GET", GW + "/?_type=menuView&_tag=firewall_urlfilter_m.lua")
probe("N hiddenData firewall", "GET", GW + "/?_type=hiddenData&_tag=firewall")

# check token after root
print("cookies end:", s.cookies.get_dict())
