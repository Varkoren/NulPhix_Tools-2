# filter_read.py - read-only: current global filter switch + URL filter rules
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

def last_token(text):
    out = []
    for m in re.finditer(r'_sessionTmpToken\s*=\s*"((?:\\x[0-9a-fA-F]{2})+)"', text):
        out.append("".join(chr(int(h, 16)) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))))
    return out[-1] if out else ""

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = UA

j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("login:", j.get("login_need_refresh"))
s.get(GW + "/", timeout=10)  # root

frag = s.get(GW + "/?_type=menuView&_tag=filterCriteria", timeout=10).text
tok2 = last_token(frag)
print("fragment token:", tok2)

for tag in ("firewall_filterglobal_lua.lua", "firewall_urlfilter_m.lua"):
    r = s.get(GW + "/?_type=menuData&_tag=" + tag, timeout=8)
    print(f"\n=== {tag} -> {r.status_code} len={len(r.text)} timeout={'SessionTimeout' in r.text}")
    print(r.text)
