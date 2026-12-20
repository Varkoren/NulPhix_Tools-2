# inspect.py - контекст AjaxPageGet/menuData + пробные запросы
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"

app = open("app.html").read()

print("=== ctx AjaxPageGet ===")
for m in re.finditer(r"AjaxPageGet", app):
    print("-", " ".join(app[max(0, m.start() - 120):m.start() + 220].split())[:340])

print("\n=== ctx menuData ===")
for m in re.finditer(r"menuData", app):
    print("-", " ".join(app[max(0, m.start() - 120):m.start() + 200].split())[:320])

print("\n=== ctx _sessionTOKEN ===")
for m in re.finditer(r"_sessionTOKEN", app):
    print("-", " ".join(app[max(0, m.start() - 100):m.start() + 160].split())[:260])

print("\n=== ctx menuView ===")
for m in re.finditer(r"menuView", app):
    print("-", " ".join(app[max(0, m.start() - 120):m.start() + 200].split())[:320])

# логин
s = requests.Session()
s.verify = False
s.headers["User-Agent"] = "Mozilla/5.0 Chrome/120"
j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("\nlogin:", j)
s.get(GW + "/", timeout=10)  # прогрев

hdr = {"X-Requested-With": "XMLHttpRequest", "Referer": GW + "/"}
tries = [
    "/?_type=menuData&_tag=firewall_homepage_lua",
    "/?_type=menuView&_tag=firewall_homepage_lua",
    "/?_type=menuData&_tag=firewall_homepage",
    "/?_type=menuView&_tag=firewall",
    "/?_type=menuData&_tag=homePage",
]
for u in tries:
    for hname, h in (("plain", {}), ("xrw", hdr)):
        p = s.get(GW + u, timeout=8, headers=h)
        bad = "SessionTimeout" in p.text
        print(f"{hname:5} {u:52} -> {p.status_code} len={len(p.text):6} timeout={bad}")