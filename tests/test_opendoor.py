import struct
import unittest
from unittest.mock import patch

from nullphyx import opendoor


class OpenDoor(unittest.TestCase):
    def test_kind(self):
        self.assertEqual(opendoor._kind({"status": 401}), "auth")
        self.assertEqual(opendoor._kind({"status": 403}), "auth")
        self.assertEqual(opendoor._kind({"status": 200, "auth": True}), "auth")
        self.assertEqual(opendoor._kind({"status": 200}), "open")
        self.assertEqual(opendoor._kind({"status": 500}), "denied")
        self.assertEqual(opendoor._kind({"error": "Timeout"}), "no-http")

    def test_password_form(self):
        self.assertTrue(opendoor.PASSWORD_RE.search('<input name="p" type="password">'))
        self.assertTrue(opendoor.PASSWORD_RE.search("<INPUT TYPE=Password>"))
        self.assertFalse(opendoor.PASSWORD_RE.search("<p>login</p>"))

    def test_device_type(self):
        self.assertEqual(opendoor._device_type({"title": "Hikvision IP Camera", "port": 80}),
                         "камера")
        self.assertEqual(opendoor._device_type({"title": "Synology DiskStation", "port": 5000}),
                         "NAS")
        self.assertEqual(opendoor._device_type({"title": "", "port": 631}), "принтер")
        self.assertEqual(opendoor._device_type({"title": "LuQUID", "port": 80}), "роутер")
        self.assertEqual(opendoor._device_type({"title": "x", "port": 1234}), "")

    def test_vendor(self):
        self.assertEqual(opendoor._vendor("b8:27:eb:00:00:01"), "Raspberry Pi")
        self.assertEqual(opendoor._vendor("02:11:22:33:44:55"), "локальный MAC")
        self.assertEqual(opendoor._vendor(""), "")

    def test_ssdp(self):
        text = ("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\n"
                "SERVER: Linux/3.14 UPnP/1.0 MiniUPnPd/2.1\r\n"
                "ST: upnp:rootdevice\r\nUSN: uuid:abc::upnp:rootdevice\r\n"
                "LOCATION: http://192.168.1.2:5000/rootDesc.xml\r\n\r\n")
        item = opendoor._parse_ssdp(text)
        self.assertEqual(item["st"], "upnp:rootdevice")
        self.assertTrue(item["location"].startswith("http://192.168.1.2"))
        self.assertIn("MiniUPnPd", item["server"])
        self.assertIsNone(opendoor._parse_ssdp("garbage"))

    def test_dns_name(self):
        head = b"\x00" * 12
        local = b"\x05local\x00"
        tail = b"\x05_http\x04_tcp\xc0\x0c"
        name, off = opendoor._dns_name(head + local + tail, 12 + len(local))
        self.assertEqual(name, "_http._tcp.local")
        self.assertEqual(off, 12 + len(local) + len(tail))

    def test_mdns_parse(self):
        local = b"\x05local\x00"
        found = set()
        query = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + local + struct.pack(">HH", 12, 1)
        opendoor._mdns_parse(query, found)
        self.assertEqual(found, set())
        answer = struct.pack(">HHHHHH", 0, 0, 0, 1, 0, 0) + local + \
            struct.pack(">HHIH", 12, 1, 120, len(local)) + local
        opendoor._mdns_parse(answer, found)
        self.assertEqual(found, {"local"})

    def test_diff(self):
        prev = {"ts": 1, "doors": [
            {"ip": "192.168.1.10", "port": 80, "url": "a", "status": 200, "title": "A"},
            {"ip": "192.168.1.11", "port": 80, "url": "b", "status": 200, "title": "B"},
        ]}
        cur = {"ts": 2, "doors": [
            {"ip": "192.168.1.10", "port": 80, "url": "a", "status": 200, "title": "A2"},
            {"ip": "192.168.1.12", "port": 80, "url": "c", "status": 200, "title": "C"},
        ]}
        ch = opendoor._diff_doors(prev, cur)
        self.assertEqual([d["url"] for d in ch["new"]], ["c"])
        self.assertEqual([d["url"] for d in ch["changed"]], ["a"])
        self.assertEqual([d["url"] for d in ch["gone"]], ["b"])
        self.assertIsNone(opendoor._diff_doors({}, cur))

    def test_link_normalization(self):
        self.assertEqual(opendoor._normalize_url("example.com/a#fragment"),
                         "https://example.com/a")
        with self.assertRaises(ValueError):
            opendoor._normalize_url("ftp://example.com")
        with self.assertRaises(ValueError):
            opendoor._normalize_url("https://user:pass@example.com")

    def test_link_probe(self):
        class Response:
            status_code = 200
            url = "https://example.com/"
            encoding = "utf-8"
            history = []
            headers = {
                "Content-Type": "text/html",
                "Server": "test-server",
            }

            def iter_content(self, chunk_size=16384):
                return iter([b"<title>Example</title>"])

        with patch.object(opendoor.requests, "get", return_value=Response()):
            item = opendoor.probe_link("https://example.com")
        self.assertEqual(item["kind"], "open")
        self.assertEqual(item["title"], "Example")
        self.assertIn("content-security-policy", item["missing_headers"])
        self.assertTrue(item["audit"]["https"])
        self.assertFalse(item["audit"]["csp"])
        self.assertTrue(item["audit"]["password_form_tls"])


if __name__ == "__main__":
    unittest.main()
