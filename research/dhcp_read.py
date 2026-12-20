# dhcp_read.py - read LAN DHCP range to pick a safe sink IP (read-only)
import re, hashlib, requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

def last_token(t):
    o = []
    for m in re.finditer(r'_sessionTmpToken\s*=\s*"((?:\\x[0-9a-fA-F]{2})+)"', t):
        o.append("".join(chr(int(h, 16)) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))))
    return o[-1] if o else ""

s = requests.Session(); s.verify = False; s.headers["User-Agent"] = UA
j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": hashlib.sha256(("admin"+tok).encode()).hexdigest(),
                 "Username": "admin", "_sessionTOKEN": j["sess_token"]}).json()
s.get(GW + "/", timeout=10)
frag = s.get(GW + "/?_type=menuView&_tag=lanMgrIpv4", timeout=10)
print("lanMgrIpv4 fragment:", frag.status_code, len(frag.text))
tags = sorted(set(re.findall(r'_type=menuData&_tag=([\w\-.]+)', frag.text)))
print("data tags:", tags)
for t in tags:
    r = s.get(GW + "/?_type=menuData&_tag=" + t, timeout=8)
    print(f"\n=== {t} len={len(r.text)} timeout={'SessionTimeout' in r.text}")
    txt = r.text
    if len(txt) > 4000:
        # pull interesting fields
        for m in re.finditer(r'<Instance>(.*?)</Instance>', txt, re.S):
            inst = m.group(1)
            if re.search(r'(?i)dhcp|pool|minip|maxip|start|end|lanip|mask', inst):
                print("  ", " ".join(re.findall(r'<ParaName>([^<]+)</ParaName><ParaValue>([^<]*)</ParaValue>', inst)[i][0] + "=" + re.findall(r'<ParaName>([^<]+)</ParaName><ParaValue>([^<]*)</ParaValue>', inst)[i][1] for i in range(len(re.findall(r'<ParaName>', inst))))[:400])
    else:
        print(txt)
