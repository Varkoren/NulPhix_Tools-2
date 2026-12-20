# login2.py - LuQUID: token + sha256 login, then crawl endpoints
import re
import json
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
USER = "admin"
PASS = "admin"

s = requests.Session()
s.verify = False

# 1) session token
r = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8)
print("entry status:", r.status_code, "| ct:", r.headers.get("content-type"))
sess = ""
try:
    sess = r.json().get("sess_token", "")
except Exception:
    print("entry not json:", r.text[:200])
print("sess_token:", sess[:16])

# 2) login token (xml/text)
r = s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8)
raw = r.text
token = re.sub(r"<[^>]+>", "", raw).strip()
if not token:
    token = raw.strip()
print("login_token:", token[:32], "| len", len(token))

# 3) hash = sha256(password + token)
pwd_hash = hashlib.sha256((PASS + token).encode("utf-8")).hexdigest()
print("hash:", pwd_hash[:24], "...")

# 4) login POST
data = {
    "action": "login",
    "Password": pwd_hash,
    "Username": USER,
    "_sessionTOKEN": sess,
}
resp = s.post(GW + "/?_type=loginData&_tag=login_entry", data=data, timeout=8)
print("\nlogin status:", resp.status_code)
print("body:", resp.text[:500])

logged = False
try:
    j = resp.json()
    if j.get("login_need_refresh") or j.get("sess_token"):
        logged = True
        sess = j.get("sess_token", sess)
        print("[+] logged in, new token:", sess[:16])
    else:
        print("[-] login msg:", j.get("loginErrMsg"), "| wait:", j.get("lockingTime"))
except Exception:
    pass

if logged:
    # краулим все эндпоинты и меню
    tags, types, links = set(), set(), set()
    for page in ("/", "/?_type=menuData&_tag=menu_entry",
                 "/?_type=homeData&_tag=home_entry"):
        try:
            p = s.get(GW + page, timeout=8)
            tags.update(re.findall(r"_tag=([\w\-]+)", p.text))
            types.update(re.findall(r"_type=([\w\-]+)", p.text))
            links.update(re.findall(r'openLink\(\s*["\']([^"\']+)', p.text))
        except Exception as e:
            print("crawl err", page, e)

    print("\n=== _type values ===")
    print(sorted(types))
    print("\n=== _tag values ===")
    print(sorted(tags))
    print("\n=== openLink targets ===")
    for l in sorted(links)[:40]:
        print(" ", l)

    # ищем что-нибудь про filter/access/url
    print("\n=== filter-ish endpoints ===")
    for v in sorted(types | tags | links):
        if re.search(r"filter|url|access|block|acl|parental", v, re.I):
            print(" ", v)