# fw_page.py - firewall page fields + save endpoints
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = "Mozilla/5.0 Chrome/120"

# login
j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("login:", j)
s.get(GW + "/", timeout=10)

# страница firewall
r = s.get(GW + "/?_type=menuView&_tag=firewall", timeout=10)
html = r.text
with open("fwpage.html", "w") as f:
    f.write(html)
print("fw page:", r.status_code, "len", len(html))

print("\n=== inputs/selects ===")
for m in re.finditer(r"<(input|select|textarea)[^>]*>", html, re.I):
    tag = m.group(0)
    name = re.search(r'(?:name|id)=["\']?([^"\'\s>]+)', tag, re.I)
    typ = re.search(r'type=["\']?([^"\'\s>]+)', tag, re.I)
    val = re.search(r'value=["\']?([^"\'\s>]*)', tag, re.I)
    if name:
        print(f"  {typ.group(1) if typ else 'select':8} {name.group(1):28} {val.group(1) if val else ''}")

print("\n=== .lua endpoints ===")
for u in sorted(set(re.findall(r'["\']([^"\']*\.lua[^"\']*)["\']', html))):
    print(" ", u)

print("\n=== save/apply ctx ===")
for kw in ("Save", "Apply", "submit", "PostData", "setAction"):
    for m in list(re.finditer(kw, html))[:6]:
        print(f"- [{kw}]", " ".join(html[max(0, m.start() - 90):m.start() + 160].split())[:240])

print("\n=== menu links in page ===")
for l in sorted(set(re.findall(r'_tag=([\w\-]+)', html))):
    print(" ", l)

# пробуем подстраницы фильтра
print("\n=== subpage probes ===")
for tag in ("firewall_urlfilter", "firewall_url_filter", "urlfilter",
            "firewall_acl", "firewall_access", "firewall_macfilter",
            "firewall_ipfilter"):
    p = s.get(GW + f"/?_type=menuView&_tag={tag}", timeout=8)
    bad = "SessionTimeout" in p.text or p.status_code == 404
    print(f"  {tag:22} -> {p.status_code} len={len(p.text):6} bad={bad}")