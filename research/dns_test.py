# dns_test.py - add one harmless host entry (with RSA Check header), check resolution, delete it
import re
import base64
import subprocess
import hashlib
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36"

PUBKEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAodPTerkUVCYmv28SOfRV
7UKHVujx/HjCUTAWy9l0L5H0JV0LfDudTdMNPEKloZsNam3YrtEnq6jqMLJV4ASb
1d6axmIgJ636wyTUS99gj4BKs6bQSTUSE8h/QkUYv4gEIt3saMS0pZpd90y6+B/9
hZxZE/RKU8e+zgRqp1/762TB7vcjtjOwXRDEL0w71Jk9i8VUQ59MR1Uj5E8X3WIc
fYSK5RWBkMhfaTRM6ozS9Bqhi40xlSOb3GBxCmliCifOJNLoO9kFoWgAIw5hkSIb
GH+4Csop9Uy8VvmmB+B3ubFLN35qIa5OG5+SDXn4L7FeAA5lRiGxRi8tsWrtew8w
nwIDAQAB
-----END PUBLIC KEY-----"""

import tempfile, os
_pubfile = os.path.join(tempfile.gettempdir(), "nulphyx_pub.pem")
open(_pubfile, "w").write(PUBKEY)

def check_header(post_body):
    digest_hex = hashlib.sha256(post_body.encode("utf-8")).hexdigest()
    p = subprocess.run(
        ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", _pubfile,
         "-pkeyopt", "rsa_padding_mode:pkcs1"],
        input=digest_hex.encode(), capture_output=True, timeout=10)
    if p.returncode != 0:
        raise RuntimeError("openssl: " + p.stderr.decode()[:300])
    return base64.b64encode(p.stdout).decode()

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
s.get(GW + "/", timeout=10)

def fresh_token():
    frag = s.get(GW + "/?_type=menuView&_tag=dns", timeout=10).text
    return last_token(frag)

DATA_URL = "/?_type=menuData&_tag=dns_hostname_lua.lua"

def get_hosts():
    r = s.get(GW + DATA_URL, timeout=8)
    return r.text

def post_dns(body, token=None):
    if token:
        body = body + "&_sessionTOKEN=" + token
    hdr = {
        "Check": check_header(body),
        "X-Requested-With": "XMLHttpRequest",
        "Referer": GW + "/?_type=menuView&_tag=dns",
        "Origin": GW,
        "Accept": "*/*",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    }
    return s.post(GW + DATA_URL, data=body.encode("utf-8"), headers=hdr, timeout=8)

T = fresh_token()
print("token:", T)
print("\nbaseline hosts:", get_hosts())

body = ("IF_ACTION=Apply&_InstID=-1&OBJID=DNS&LeaseTime=isDNSHOSTInst"
        "&HostName=example.com&IPAddress=127.0.0.1")
r = post_dns(body, T)
print("\nAPPLY ->", r.status_code, r.text[:1500])

after = get_hosts()
print("\nafter apply:", after)
print("inst ids:", re.findall(r"<ParaName>_InstID</ParaName><ParaValue>([^<]*)</ParaValue>", after))

try:
    out = subprocess.run(["dig", "@192.168.1.1", "example.com", "A", "+short", "+time=2", "+tries=1"],
                         capture_output=True, text=True, timeout=10)
    print("\ndig via router:", repr(out.stdout.strip()), "| err:", out.stderr.strip()[:200])
except Exception as e:
    print("dig err:", e)

# cleanup: delete any entry named example.com
for inst in re.findall(r"<Instance>(.*?)</Instance>", after):
    host = re.search(r"<ParaName>HostName</ParaName><ParaValue>([^<]*)</ParaValue>", inst)
    iid = re.search(r"<ParaName>_InstID</ParaName><ParaValue>([^<]*)</ParaValue>", inst)
    if host and host.group(1) == "example.com" and iid:
        T = fresh_token()
        dbody = "IF_ACTION=Delete&_InstID=" + iid.group(1) + "&OBJID=DNS&LeaseTime=isDNSHOSTInst"
        dr = post_dns(dbody, T)
        print("\nDELETE", iid.group(1), "->", dr.status_code, dr.text[:800])

print("\nfinal hosts:", get_hosts())
