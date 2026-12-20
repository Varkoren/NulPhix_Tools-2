# menu_dump.py - дерево меню и все page-id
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
print("login:", j)
s.get(GW + "/", timeout=10)

# меню
for url in ("/?_type=menuData", "/?_type=menuData&_tag=menu"):
    r = s.get(GW + url, timeout=8)
    print(f"\n=== GET {url} -> {r.status_code} len={len(r.text)}")
    body = r.text
    if len(body) < 6000:
        print(body)
    else:
        print(body[:3000])

# все page-id из главной
app = open("app.html").read()
print("\n=== menu ids from app.html ===")
for pat in (r'openLink\(["\']([^"\']+)', r'_tag=([\w\-]+)',
            r'Menu3Location[^;]{0,80}page\s*=\s*["\']([^"\']+)',
            r'pageID["\']?\s*[:=]\s*["\']([^"\']+)'):
    for v in sorted(set(re.findall(pat, app))):
        print(f"  [{pat[:12]}] {v}")

# все страницы, что упоминает меню
print("\n=== all _lua tags in app ===")
for v in sorted(set(re.findall(r"([a-z0-9_]+_lua)", app))):
    print(" ", v)