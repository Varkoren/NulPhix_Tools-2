# urlfilter_path_test.py - does the rule match path/query or only host? cleanup after
import re, time, subprocess
import main

GW = "192.168.1.1"; BASE = "http://" + GW
FILTER_VIEW = BASE + "/?_type=menuView&_tag=filterCriteria"
GLOBAL = "/?_type=menuData&_tag=firewall_filterglobal_lua.lua"
RULES = "/?_type=menuData&_tag=firewall_urlfilter_m.lua"
s = main.login(GW); assert s; s.get(BASE + "/", timeout=10)
tok = lambda: main.page_token(s.get(FILTER_VIEW, timeout=10).text)
def post(path, fields):
    body = fields + "&_sessionTOKEN=" + tok()
    hdr = {"Check": main.check_header(body), "X-Requested-With": "XMLHttpRequest",
           "Referer": FILTER_VIEW, "Origin": BASE, "Accept": "*/*",
           "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
    return s.post(BASE + path, data=body.encode("utf-8"), headers=hdr, timeout=8)
def curl(url):
    p = subprocess.run(["curl", "-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code} %{remote_ip} %{errormsg}", url],
                       capture_output=True, text=True, timeout=7)
    return p.stdout.strip()

r = post(RULES, "IF_ACTION=Apply&OBJ_FWURL_ID._OBJ_InstID=-1&OBJ_FWURL_ID.Name=NULPHYXT&OBJ_FWURL_ID.Url=example.com")
iid = re.search(r"<INSTIDENTITY>([^<]*)</INSTIDENTITY>", r.text).group(1)
print("rule id:", iid)
r = post(GLOBAL, "IF_ACTION=Apply&_InstID=IGD&MacFilterEnable=0&MacFilterTarget=Discard&UrlFilterEnable=1&UrlFilterTarget=0")
print("on:", "IF_ERRORID>0<" not in r.text)
time.sleep(1)
for label, url in [
    ("query contains kw ", "https://example.org/?x=example.com"),
    ("path contains kw  ", "https://example.org/example.com/page"),
    ("subdomain         ", "https://www.example.com/"),
    ("plain example.org ", "https://example.org/"),
]:
    print(label, "->", curl(url))
# cleanup
r = post(GLOBAL, "IF_ACTION=Apply&_InstID=IGD&MacFilterEnable=0&MacFilterTarget=Discard&UrlFilterEnable=0&UrlFilterTarget=0")
print("off:", "IF_ERRORID>0<" not in r.text)
r = post(RULES, f"IF_ACTION=Delete&OBJ_FWURL_ID._OBJ_InstID={iid}&OBJ_FWURL_ID.Name=NULPHYXT&OBJ_FWURL_ID.Url=example.com")
print("del:", "IF_ERRORID>0<" not in r.text)
print("rules:", re.findall(r"<ParaValue>([^<]*)</ParaValue>", s.get(BASE + RULES, timeout=8).text))
print("global:", re.findall(r"<ParaName>(UrlFilterEnable|UrlFilterTarget)</ParaName><ParaValue>([^<]*)</ParaValue>", s.get(BASE + GLOBAL, timeout=8).text))
