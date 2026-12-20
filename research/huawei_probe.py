# huawei_probe.py
import re
import requests

requests.packages.urllib3.disable_warnings()
GW = "http://192.168.1.1"
s = requests.Session()
s.verify = False

r = s.get(GW + "/", timeout=8)
m = re.search(r'name="_sessionTOKEN"[^>]*value="([^"]*)"', r.text)
tok = m.group(1) if m else ""
print("token:", tok[:16], "...")

for path in ("/asp/Login.asp", "/login.cgi", "/"):
    try:
        resp = s.post(
            GW + path,
            timeout=8,
            allow_redirects=True,
            data={
                "Frm_Username": "admin",
                "Frm_Password": "admin",
                "_sessionTOKEN": tok,
                "Language": "english",
            },
        )
        print("\nPOST", path, "->", resp.status_code, "final=", resp.url)
        print("cookies:", list(s.cookies.keys()))
        print("len:", len(resp.text))
        low = resp.text.lower()
        print("login page still?", "frm_password" in low)
        print("--- 400 chars ---")
        print(resp.text[:400].replace("\n", " "))
        if "frm_password" not in low:
            print("[+] possibly logged in")
            break
    except Exception as e:
        print(path, "err:", e)

for page in ("/index.asp", "/asp/urlfilter.asp",
             "/html/ssmp/urlfilter/urlfilter.asp"):
    try:
        p = s.get(GW + page, timeout=8)
        print("\nGET", page, "->", p.status_code, "len=", len(p.text))
        if p.status_code == 200 and "frm_password" not in p.text.lower():
            print("  title:", re.findall(r"<title>(.*?)</title>", p.text, re.S)[:1])
            print("  head:", p.text[:160].replace("\n", " "))
    except Exception as e:
        print(page, "err:", e)
