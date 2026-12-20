# urlfilter_test.py - read-only baseline + test add rule / enable filter / delete rule / restore
import re
import time
import subprocess
import main

GW = "192.168.1.1"
BASE = "http://" + GW
FILTER_VIEW = BASE + "/?_type=menuView&_tag=filterCriteria"
GLOBAL = "/?_type=menuData&_tag=firewall_filterglobal_lua.lua"
RULES = "/?_type=menuData&_tag=firewall_urlfilter_m.lua"

s = main.login(GW)
assert s, "login failed"
s.get(BASE + "/", timeout=10)


def token():
    r = s.get(FILTER_VIEW, timeout=10)
    return main.page_token(r.text)


def post(path, fields, tok):
    body = fields + "&_sessionTOKEN=" + tok
    hdr = {
        "Check": main.check_header(body),
        "X-Requested-With": "XMLHttpRequest",
        "Referer": FILTER_VIEW,
        "Origin": BASE,
        "Accept": "*/*",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    }
    r = s.post(BASE + path, data=body.encode("utf-8"), headers=hdr, timeout=8)
    return r


def curl(url):
    t0 = time.time()
    try:
        p = subprocess.run(["curl", "-s", "-m", "5", "-o", "/dev/null",
                            "-w", "%{http_code} %{remote_ip} %{errormsg}", url],
                           capture_output=True, text=True, timeout=8)
        return f"{p.stdout.strip()!r} ({time.time()-t0:.2f}s)"
    except Exception as e:
        return f"ERR {e}"


print("baseline curl http :", curl("http://example.com/"))
print("baseline curl https:", curl("https://example.com/"))

tok = token()
print("global before:", s.get(BASE + GLOBAL, timeout=8).text)
print("rules before :", s.get(BASE + RULES, timeout=8).text)

# add test rule
tok = token()
f = ("IF_ACTION=Apply&OBJ_FWURL_ID._OBJ_InstID=-1"
     "&OBJ_FWURL_ID.Name=NULPHYXT&OBJ_FWURL_ID.Url=example.com")
r = post(RULES, f, tok)
print("\nadd rule ->", r.status_code, r.text[:500])

# read rules to find new id
txt = s.get(BASE + RULES, timeout=8).text
print("rules after add:", txt)
new_id = ""
for inst in re.findall(r"<Instance>(.*?)</Instance>", txt):
    name = re.search(r"<ParaName>OBJ_FWURL_ID\.Name</ParaName><ParaValue>([^<]*)</ParaValue>", inst)
    iid = re.search(r"<ParaName>OBJ_FWURL_ID\._OBJ_InstID</ParaName><ParaValue>([^<]*)</ParaValue>", inst)
    if name and name.group(1) == "NULPHYXT" and iid:
        new_id = iid.group(1)
print("new id:", new_id)

# enable URL filter (blacklist)
tok = token()
f = ("IF_ACTION=Apply&_InstID=IGD&MacFilterEnable=0&MacFilterTarget=Discard"
     "&UrlFilterEnable=1&UrlFilterTarget=0")
r = post(GLOBAL, f, tok)
print("\nenable global ->", r.status_code, r.text[:600])
print("global after enable:", s.get(BASE + GLOBAL, timeout=8).text)

time.sleep(1)
print("\nwith filter http :", curl("http://example.com/"))
print("with filter https:", curl("https://example.com/"))
print("dig example.com  :", subprocess.run(["dig", "@192.168.1.1", "example.com", "A", "+short", "+time=2", "+tries=1"],
                                           capture_output=True, text=True).stdout.strip())
print("with filter https://www.facebook.com:", curl("https://www.facebook.com/"))
print("dig www.facebook.com:", subprocess.run(["dig", "@192.168.1.1", "www.facebook.com", "A", "+short", "+time=2", "+tries=1"],
                                             capture_output=True, text=True).stdout.strip())

# cleanup: disable filter, delete test rule
tok = token()
f = ("IF_ACTION=Apply&_InstID=IGD&MacFilterEnable=0&MacFilterTarget=Discard"
     "&UrlFilterEnable=0&UrlFilterTarget=0")
r = post(GLOBAL, f, tok)
print("\nrestore global ->", r.status_code, r.text[:300])

if new_id:
    tok = token()
    f = ("IF_ACTION=Delete&OBJ_FWURL_ID._OBJ_InstID=" + new_id +
         "&OBJ_FWURL_ID.Name=NULPHYXT&OBJ_FWURL_ID.Url=example.com")
    r = post(RULES, f, tok)
    print("delete rule ->", r.status_code, r.text[:500])

print("\nglobal final:", s.get(BASE + GLOBAL, timeout=8).text)
print("rules final :", s.get(BASE + RULES, timeout=8).text)
