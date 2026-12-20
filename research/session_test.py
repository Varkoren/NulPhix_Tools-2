# session_test.py - какая комбинация держит сессию
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = UA

# login
j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
sess = j["sess_token"]
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
r = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": sess},
           headers={"Referer": GW + "/", "X-Requested-With": "XMLHttpRequest"})
j = r.json()
print("login:", j)
sess = j.get("sess_token", sess)
print("new sess_token:", sess)
print("cookies after login:", s.cookies.get_dict())


def probe(label, url, method="GET", **kw):
    try:
        if method == "GET":
            p = s.get(url, timeout=8, **kw)
        else:
            p = s.post(url, timeout=8, **kw)
        txt = p.text
        timeout = "SessionTimeout" in txt
        print(f"  [{label}] {p.status_code} len={len(txt)} timeout={timeout}")
        if not timeout and p.status_code == 200:
            print("      head:", " ".join(txt.split())[:160])
        return txt
    except Exception as e:
        print(f"  [{label}] err {e}")
        return ""


base = "/?_type=menuData&_tag=firewall_homepage_lua"
ref = {"Referer": GW + "/"}

print("\n=== 1 cookie only ===")
probe("cookie", GW + base)

print("\n=== 2 + sessionTOKEN query ===")
probe("token-q", GW + base + f"&_sessionTOKEN={sess}")

print("\n=== 3 + referer ===")
probe("referer", GW + base, headers=ref)

print("\n=== 4 + token query + referer ===")
probe("token+ref", GW + base + f"&_sessionTOKEN={sess}", headers=ref)

print("\n=== 5 POST + token ===")
probe("post", GW + base, method="POST",
      data={"_sessionTOKEN": sess}, headers=ref)

print("\n=== 6 root page after login ===")
root = probe("root", GW + "/", headers=ref)
print("login form still?", "loginWrapper" in root)
print("menu tags:", sorted(set(re.findall(r"_tag=([\w\-]+)", root)))[:15])