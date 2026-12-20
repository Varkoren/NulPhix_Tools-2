# app_probe.py - login, save app page, live token, menu tree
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
sess = j["sess_token"]
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
r = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": sess})
print("login:", r.json())

# главная приложения
app = s.get(GW + "/", timeout=10).text
with open("app.html", "w") as f:
    f.write(app)
print("app len:", len(app), "| login form:", "loginWrapper" in app)

# живой токен из страницы
m = re.search(r'name="_sessionTOKEN"[^>]*value="([^"]+)"', app)
live = m.group(1) if m else ""
print("live token:", live)

# меню
print("\n=== _tag ===")
print(sorted(set(re.findall(r"_tag=([\w\-]+)", app))))
print("\n=== _type ===")
print(sorted(set(re.findall(r"_type=([\w\-]+)", app))))
print("\n=== openLink ===")
for l in sorted(set(re.findall(r'openLink\(\s*["\']([^"\']+)', app))):
    print(" ", l)
print("\n=== menu tree names ===")
for t in sorted(set(re.findall(r"(?:menu|Menu)\w*\s*[:=]\s*[\"']([^\"']+)", app))):
    print(" ", t)

# пробуем menuData с живым токеном
for url in (
    f"/?_type=menuData&_tag=firewall_homepage_lua&_sessionTOKEN={live}",
    f"/?_type=menuData&_tag=firewall_homepage_lua&token={live}",
    f"/?_type=menuData&_tag=firewall_homepage_lua&sid={sess}",
):
    p = s.get(GW + url, timeout=8)
    bad = "SessionTimeout" in p.text
    print(f"\n{url[:70]} -> {p.status_code} len={len(p.text)} timeout={bad}")
    if not bad:
        print("  ", " ".join(p.text.split())[:300])