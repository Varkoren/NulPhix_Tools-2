# dns_resolve_test.py - add host, check dig while active, delete
import re, base64, tempfile, subprocess, hashlib, requests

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

s = requests.Session(); s.verify = False; s.headers["User-Agent"] = UA
j = s.get(GW + "/?_type=loginData&_tag=login_entry", timeout=8).json()
tok = re.sub(r"<[^>]+>", "", s.get(GW + "/?_type=loginData&_tag=login_token", timeout=8).text).strip()
j = s.post(GW + "/?_type=loginData&_tag=login_entry", timeout=8,
           data={"action": "login", "Password": hashlib.sha256(("admin"+tok).encode()).hexdigest(),
                 "Username": "admin", "_sessionTOKEN": j["sess_token"]}).json()
s.get(GW + "/", timeout=10)
DATA = "/?_type=menuData&_tag=dns_hostname_lua.lua"
fresh = lambda: last_token(s.get(GW + "/?_type=menuView&_tag=dns", timeout=10).text)
hosts = lambda: s.get(GW + DATA, timeout=8).text

def post(fields, T):
    body = fields + "&_sessionTOKEN=" + T
    hdr = {"Check": check_header(body), "X-Requested-With": "XMLHttpRequest",
           "Referer": GW + "/?_type=menuView&_tag=dns", "Origin": GW,
           "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
    return s.post(GW + DATA, data=body.encode(), headers=hdr, timeout=8)

def dig(name, server="192.168.1.1"):
    out = subprocess.run(["dig", "@" + server, name, "A", "+short", "+time=2", "+tries=1"],
                         capture_output=True, text=True, timeout=10)
    return out.stdout.strip()

def flush():
    subprocess.run(["dscacheutil", "-flushcache"], capture_output=True)
    subprocess.run(["killall", "-HUP", "mDNSResponder"], capture_output=True)

print("baseline:", hosts())
T = fresh()
b = "IF_ACTION=Apply&_InstID=-1&OBJID=DNS&LeaseTime=isDNSHOSTInst&HostName=example.com&IPAddress=192.168.1.250"
r = post(b, T)
print("ADD:", re.findall(r"<IF_ERRORSTR>([^<]+)", r.text), re.findall(r"<_InstID>([^<]+)", r.text))

print("hosts while active:", hosts())
for n in ("example.com", "www.example.com", "other.example.com"):
    print(f"dig @router {n:20} -> {dig(n)!r}")
flush()
print("dig default resolver example.com ->", repr(dig("example.com", "")))
out = subprocess.run(["nslookup", "example.com", "192.168.1.1"], capture_output=True, text=True, timeout=10)
print("nslookup:", " | ".join(l.strip() for l in out.stdout.splitlines() if l.strip())[:300])

# cleanup
h = hosts()
for inst in re.findall(r"<Instance>(.*?)</Instance>", h):
    iid = re.search(r"<ParaName>_InstID</ParaName><ParaValue>([^<]*)</ParaValue>", inst)
    host = re.search(r"<ParaName>HostName</ParaName><ParaValue>([^<]*)</ParaValue>", inst)
    if iid and host and host.group(1) == "example.com":
        r = post("IF_ACTION=Delete&_InstID=" + iid.group(1) + "&OBJID=DNS&LeaseTime=isDNSHOSTInst", fresh())
        print("DEL:", re.findall(r"<IF_ERRORSTR>([^<]+)", r.text))
print("final hosts:", hosts())
flush()
print("dig after cleanup ->", repr(dig("example.com")))
