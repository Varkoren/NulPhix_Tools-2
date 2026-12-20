# probe2.py
import re
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
s = requests.Session()
s.verify = False

r = s.get(GW + "/", timeout=8)
html = r.text
print("len:", len(html), "| cookies:", list(s.cookies.keys()))

print("\n=== forms ===")
for f in re.findall(r"<form[^>]*>", html, re.I):
    print(f)

print("\n=== hidden ===")
hidden = {}
for tag in re.findall(r"<input[^>]*>", html, re.I):
    if "hidden" in tag.lower() or "_sessionTOKEN" in tag:
        print(tag)
        nm = re.search(r'name=["\']?([^"\'\s>]+)', tag, re.I)
        vl = re.search(r'value=["\']?([^"\'\s>]*)', tag, re.I)
        if nm:
            hidden[nm.group(1)] = vl.group(1) if vl else ""

print("\n=== submit js ===")
for m in re.finditer(r"(submit|action\s*=|location\s*=|login)", html, re.I):
    seg = html[max(0, m.start() - 100):m.start() + 150]
    if any(k in seg.lower() for k in ("login", "cgi", "submit", ".gch")):
        print("-", " ".join(seg.split())[:180])

action = re.search(r"<form[^>]*action=[\"']?([^\"'\s>]+)", html, re.I)
action = action.group(1) if action else "/cgi-bin/login.cgi"
print("\n[action guess]:", action)


def try_login(url):
    data = dict(hidden)
    data.update({"Frm_Username": "admin", "Frm_Password": "admin"})
    try:
        resp = s.post(url if url.startswith("http") else GW + url,
                      data=data, timeout=8, allow_redirects=True)
        ok = resp.status_code in (200, 302) and "frm_password" not in resp.text.lower()
        print(f"  POST {url} -> {resp.status_code} ok={ok}")
        return ok
    except Exception as e:
        print(f"  POST {url} err: {e}")
        return False


print("\n=== login attempts ===")
logged = False
for path in [action, "/cgi-bin/login.cgi", "/login.cgi", "/goform/login", "/"]:
    if try_login(path):
        logged = True
        print("[+] logged via", path)
        break

if logged:
    links = set()
    for page in ("/", "/menu.asp", "/index.asp", "/main.asp", "/cgi-bin/main.cgi"):
        try:
            p = s.get(GW + page, timeout=6)
            for l in re.findall(r'(?:href|src|action)=["\']?([^"\'\s>]+)', p.text, re.I):
                if any(k in l.lower() for k in (".asp", ".cgi", ".gch", "menu", "frame")):
                    links.add(l)
        except Exception:
            pass
    print("\n=== menu links ===")
    for l in sorted(links)[:60]:
        print(" ", l)
else:
    print("\n[-] login не прошёл")