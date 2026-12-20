# dns_variants.py - try which hostname/IP forms the DNS host table accepts, then clean up
import re
import base64
import tempfile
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
_pubfile = tempfile.gettempdir() + "/nulphyx_pub.pem"
open(_pubfile, "w").write(PUBKEY)

def check_header(body):
    d = hashlib.sha256(body.encode()).hexdigest()
    p = subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", _pubfile,
                        "-pkeyopt", "rsa_padding_mode:pkcs1"], input=d.encode(), capture_output=True, timeout=10)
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
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": hashlib.sha256(("admin"+tok).encode()).hexdigest(),
                 "Username": "admin", "_sessionTOKEN": j["sess_token"]}).json()
s.get(GW + "/", timeout=10)

DATA = "/?_type=menuData&_tag=dns_hostname_lua.lua"

def fresh():
    return last_token(s.get(GW + "/?_type=menuView&_tag=dns", timeout=10).text)

def hosts():
    return s.get(GW + DATA, timeout=8).text

def post(fields, T):
    body = fields + "&_sessionTOKEN=" + T
    hdr = {"Check": check_header(body), "X-Requested-With": "XMLHttpRequest",
           "Referer": GW + "/?_type=menuView&_tag=dns", "Origin": GW,
           "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
    return s.post(GW + DATA, data=body.encode(), headers=hdr, timeout=8)

def short(x):
    err = re.search(r"<IF_ERRORSTR>([^<]*)</IF_ERRORSTR>", x)
    eid = re.search(r"<IF_ERRORID>([^<]*)</IF_ERRORID>", x)
    return f"{err.group(1) if err else '?'}/{eid.group(1) if eid else '?'}"

variants = [
    ("example.com", "127.0.0.1"),
    ("example.com", "0.0.0.0"),
    ("example.com", "192.168.1.250"),
    ("nulphyxtest", "192.168.1.250"),
    ("nulphyxtest.local", "192.168.1.250"),
]
for host, ip in variants:
    T = fresh()
    b = f"IF_ACTION=Apply&_InstID=-1&OBJID=DNS&LeaseTime=isDNSHOSTInst&HostName={host}&IPAddress={ip}"
    r = post(b, T)
    print(f"ADD {host:20} {ip:15} -> {r.status_code} {short(r.text)} | {r.text[:260]}")

print("\nhosts now:", hosts())

# clean up everything in DNS list (it was empty before)
T = fresh()
h = hosts()
for inst in re.findall(r"<Instance>(.*?)</Instance>", h):
    iid = re.search(r"<ParaName>_InstID</ParaName><ParaValue>([^<]*)</ParaValue>", inst)
    if iid:
        T = fresh()
        r = post("IF_ACTION=Delete&_InstID=" + iid.group(1) + "&OBJID=DNS&LeaseTime=isDNSHOSTInst", T)
        print("DEL", iid.group(1), "->", short(r.text))
print("hosts after cleanup:", hosts())

# test resolution
for name in ("example.com", "nulphyxtest", "nulphyxtest.local", "nulphyxtest.lan"):
    try:
        out = subprocess.run(["dig", "@192.168.1.1", name, "A", "+short", "+time=2", "+tries=1"],
                             capture_output=True, text=True, timeout=10)
        print(f"dig {name:20} -> {out.stdout.strip()!r}")
    except Exception as e:
        print("dig err", e)
