# urlfilter_sub_test.py - does rule "example.com" block subdomains? how many rules fit? then cleanup
import re, time, subprocess
import main

GW = "192.168.1.1"
BASE = "http://" + GW
FILTER_VIEW = BASE + "/?_type=menuView&_tag=filterCriteria"
GLOBAL = "/?_type=menuData&_tag=firewall_filterglobal_lua.lua"
RULES = "/?_type=menuData&_tag=firewall_urlfilter_m.lua"

s = main.login(GW)
assert s
s.get(BASE + "/", timeout=10)


def token():
    return main.page_token(s.get(FILTER_VIEW, timeout=10).text)


def post(path, fields, tok):
    body = fields + "&_sessionTOKEN=" + tok
    hdr = {"Check": main.check_header(body), "X-Requested-With": "XMLHttpRequest",
           "Referer": FILTER_VIEW, "Origin": BASE, "Accept": "*/*",
           "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
    return s.post(BASE + path, data=body.encode("utf-8"), headers=hdr, timeout=8)


def curl(url):
    p = subprocess.run(["curl", "-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code} %{remote_ip} %{errormsg}", url],
                       capture_output=True, text=True, timeout=6)
    return p.stdout.strip()


def add_rule(name, url):
    r = post(RULES, f"IF_ACTION=Apply&OBJ_FWURL_ID._OBJ_InstID=-1&OBJ_FWURL_ID.Name={name}&OBJ_FWURL_ID.Url={url}", token())
    ok = "IF_ERRORID>0<" in r.text
    iid = re.search(r"<INSTIDENTITY>([^<]*)</INSTIDENTITY>", r.text)
    return ok, (iid.group(1) if iid else ""), r.text


def del_rule(iid, name, url):
    return post(RULES, f"IF_ACTION=Delete&OBJ_FWURL_ID._OBJ_InstID={iid}&OBJ_FWURL_ID.Name={name}&OBJ_FWURL_ID.Url={url}", token())


def set_global(on):
    f = f"IF_ACTION=Apply&_InstID=IGD&MacFilterEnable=0&MacFilterTarget=Discard&UrlFilterEnable={on}&UrlFilterTarget=0"
    return post(GLOBAL, f, token())


# add rule example.com
ok, iid, txt = add_rule("NULPHYXT", "example.com")
print("add example.com:", ok, iid, txt[:200])
g = set_global(1)
print("global on:", "IF_ERRORID>0<" in g.text)

# wait a moment for rules to take effect
time.sleep(1)
tests = [
    ("apex        ", "https://example.com/"),
    ("www         ", "https://www.example.com/"),
    ("sub         ", "https://sub.example.com/"),
    ("notexample  ", "https://notexample.com/"),
    ("example.org ", "https://example.org/"),
    ("http apex   ", "http://example.com/"),
    ("http sub    ", "http://sub.example.com/"),
]
for label, url in tests:
    print(label, url, "->", curl(url))

# cleanup test rule
print("del:", "IF_ERRORID>0<" in del_rule(iid, "NULPHYXT", "example.com").text)

# capacity probe: add dummy rules until fail or 40, then delete all
names = []
for i in range(1, 41):
    nm = f"NXPROBE{i}"
    ok, rid, txt = add_rule(nm, f"nxprobe{i}.invalid")
    if not ok:
        print(f"capacity: failed at #{i}: {txt[:240]}")
        break
    names.append((nm, f"nxprobe{i}.invalid", rid))
else:
    print("capacity: at least 40 rules ok")
print("probe added:", len(names))
for nm, u, rid in names:
    d = del_rule(rid, nm, u)
    if "IF_ERRORID>0<" not in d.text:
        print("del FAIL", nm, d.text[:160])

print("global off:", "IF_ERRORID>0<" in set_global(0).text)
print("final rules:", s.get(BASE + RULES, timeout=8).text)
print("final global:", s.get(BASE + GLOBAL, timeout=8).text)
