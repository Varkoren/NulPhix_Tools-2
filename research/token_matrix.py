# token_matrix.py - read-only: rolling _sessionTmpToken investigation
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

def tokens_in(text):
    out = []
    for m in re.finditer(r'_sessionTmpToken\s*=\s*"((?:\\x[0-9a-fA-F]{2})+)"', text):
        out.append("".join(chr(int(h, 16)) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))))
    return out

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = UA

j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("login token:", j.get("sess_token"))

app = s.get(GW + "/", timeout=10).text
t = tokens_in(app)
print("root tokens:", t)
T = t[-1]

urlf = GW + "/?_type=menuData&_tag=firewall_urlfilter_m.lua"

def probe(name, method, url, **kw):
    r = s.get(url, timeout=8, **kw) if method == "GET" else s.post(url, timeout=8, **kw)
    bad = "SessionTimeout" in r.text
    newt = tokens_in(r.text)
    print(f"{name:44} -> {r.status_code} len={len(r.text):5} timeout={bad} tokens={newt}")
    if not bad and len(r.text) < 900:
        print("   ", " ".join(r.text.split())[:700])
    return newt[-1] if newt else None

print("\n--- after root, current token T =", T, "---")
probe("1 GET urlf plain", "GET", urlf)
T2 = probe("2 GET urlf ?_sessionTOKEN=T", "GET", urlf + "&_sessionTOKEN=" + T)
probe("3 GET urlf ?token=T", "GET", urlf + "&token=" + T)

# refresh the filter page fragment to get a fresh token from it
frag = s.get(GW + "/?_type=menuView&_tag=filterCriteria", timeout=10).text
ft = tokens_in(frag)
print("\nfilterCriteria tokens:", ft)
TF = ft[-1] if ft else ""

probe("4 GET urlf plain (after frag)", "GET", urlf)
probe("5 GET urlf ?_sessionTOKEN=TF", "GET", urlf + "&_sessionTOKEN=" + TF)
probe("6 POST urlf _sessionTOKEN=TF", "POST", urlf, data={"_sessionTOKEN": TF})

# maybe refetch fragment each time and immediately call data URL
for tag, data_tag in (("firewall", "firewall_dos_lua.lua"), ("dns", "dns_hostname_lua.lua")):
    frag = s.get(GW + f"/?_type=menuView&_tag={tag}", timeout=10).text
    tt = tokens_in(frag)
    tx = tt[-1] if tt else ""
    print(f"\n{tag} fragment tokens: {tt}")
    probe(f"7 GET {data_tag} with token", "GET", GW + f"/?_type=menuData&_tag={data_tag}&_sessionTOKEN={tx}")
    probe(f"8 GET {data_tag} plain", "GET", GW + f"/?_type=menuData&_tag={data_tag}")
