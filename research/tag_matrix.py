# tag_matrix.py - read-only: compare table data endpoints
import re
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"

s = requests.Session()
s.verify = False
s.headers["User-Agent"] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
pwd = hashlib.sha256(("admin" + tok).encode()).hexdigest()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": pwd, "Username": "admin",
                 "_sessionTOKEN": j["sess_token"]}).json()
print("login:", j.get("login_need_refresh"))
s.get(GW + "/", timeout=10)

tags = [
    "firewall_homepage_lua.lua",
    "firewall_urlfilter_m.lua",
    "firewall_urlfilter_m",
    "firewall_urlfilter_lua.lua",
    "firewall_urlfilter.lua",
    "firewall_urlfilter",
    "firewall_urlfilter_t.lua",
    "firewall_filterglobal_lua.lua",
    "firewall_filterglobal_m.lua",
    "firewall_filterglobal_t.lua",
    "firewall_ipfilter_lua.lua",
    "firewall_macfilterv3_lua.lua",
    "firewall_dos_lua.lua",
    "dns_hostname_lua.lua",
    "dns_localdns_lua.lua",
    "dns_dnsserver_lua.lua",
    "dns_hostname_t.lua",
    "dns_localdns_t.lua",
    "dns_localdns_t.lua",
    "wlan_homepage_lua.lua",
    "accessdev_homepage_lua.lua",
]
for tag in tags:
    try:
        r = s.get(GW + "/?_type=menuData&_tag=" + tag, timeout=8)
        t = "SessionTimeout" in r.text
        print(f"{tag:34} -> {r.status_code} len={len(r.text):5} timeout={t}")
        if not t and len(r.text) < 2500:
            print("   ", " ".join(r.text.split())[:500])
    except Exception as e:
        print(f"{tag:34} -> ERR {e}")
