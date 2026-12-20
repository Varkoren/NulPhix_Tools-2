# crawl_fw.py - login then dump firewall page + its endpoints
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
USER = "admin"
PASS = "admin"

s = requests.Session()
s.verify = False

# login
j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
sess = j.get("sess_token", "")
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256((PASS + tok).encode()).hexdigest()
r = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": USER, "_sessionTOKEN": sess})
j = r.json()
print("login:", j.get("login_need_refresh"), "| token:", j.get("sess_token", "")[:12])
if not j.get("login_need_refresh"):
    print("[-] не зашёл"); raise SystemExit

# тянем страницу firewall разными способами
candidates = [
    "/?_type=menuData&_tag=firewall_homepage_lua",
    "/?_type=menuView&_tag=firewall_homepage_lua",
    "/?_type=menuData&_tag=firewall_entry",
    "/?_type=hiddenData&_tag=firewall_homepage_lua",
    "/?_type=menuData",
]
dump = ""
for i, url in enumerate(candidates):
    try:
        p = s.get(GW + url, timeout=8)
        print(f"\n=== GET {url} -> {p.status_code} len={len(p.text)} ct={p.headers.get('content-type')}")
        dump += "\n" + p.text
        with open(f"fw_{i}.txt", "w") as f:
            f.write(p.text)
    except Exception as e:
        print(url, "err", e)

# все теги/типы и ajax-строки из собранного
print("\n=== all _tag ===")
print(sorted(set(re.findall(r"_tag=([\w\-]+)", dump))))
print("\n=== all _type ===")
print(sorted(set(re.findall(r"_type=([\w\-]+)", dump))))

print("\n=== ajax/post/getJSON/url lines ===")
seen = set()
for m in re.finditer(r"(?:\.post|\.get|\.getJSON|ajax|url\s*:)\s*\(\s*[\"']([^\"']+)", dump):
    u = m.group(1)
    if u not in seen:
        seen.add(u)
        print(" ", u)
for m in re.finditer(r"url\s*:\s*[\"']([^\"']+)", dump):
    u = m.group(1)
    if u not in seen:
        seen.add(u)
        print(" ", u)

print("\n=== filter-ish ===")
for t in sorted(set(re.findall(r"[\w\-]*(?:filter|url|access|block|acl|parental)[\w\-]*", dump, re.I))):
    print(" ", t)