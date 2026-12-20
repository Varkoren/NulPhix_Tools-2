import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from nullphyx import gate, panic, router, recon
from nullphyx.apps import APPS
from nullphyx.local import hosts, client
from nullphyx.state import load_json


class Suite(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test"
        self.r = SimpleNamespace(gw="192.0.2.1", user="admin", password="custom")

    def test_catalog_roundtrip(self):
        data = b"# user\r\n127.0.0.1 localhost\r\n"
        self.path.write_bytes(data)
        domains = {d for values in APPS.values() for d in values}
        hosts.update(self.path, domains)
        self.assertEqual(hosts.split(self.path.read_bytes()), (data, domains))
        hosts.update(self.path, ["example.org"])
        self.assertEqual(hosts.split(self.path.read_bytes())[1], {"example.org"})
        hosts.update(self.path, [])
        self.assertEqual(self.path.read_bytes(), data)

    def test_no_final_newline(self):
        original = b"127.0.0.1 localhost"
        self.assertEqual(hosts.render(hosts.render(original, ["example.org"]), []), original)

    def test_conflicts(self):
        for before, domain in [(hosts.BEGIN, "example.org"),
                               (b"127.0.0.1 example.org", "EXAMPLE.org"),
                               (b"", "example.org\nfoo")]:
            with self.assertRaises(ValueError):
                hosts.render(before, [domain])

    def test_dns_mixed_answers(self):
        self.path.write_bytes(hosts.render(b"", ["example.org"]))
        answers = [(0, 0, 0, "", (ip, 0)) for ip in ("0.0.0.0", "2001:db8::1")]
        with patch.object(client, "system_path", return_value=self.path), patch.object(
                client.socket, "getaddrinfo", return_value=answers), patch("builtins.print") as out:
            client.verify(None)
            self.assertIn("другой адрес", str(out.call_args))

    def test_router_candidates(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(router, "PANEL_IP", ""), patch.object(
                router, "default_gateway", return_value="192.168.0.1"):
            cands = router.router_candidates()
            self.assertEqual(cands[0], "192.168.0.1")
            self.assertIn("192.168.1.1", cands)
            self.assertEqual(len(cands), len(set(cands)))
            self.assertEqual(router.router_candidates("192.0.2.2"), ["192.0.2.2"])
            self.assertEqual(router.router_candidates("bad"), [])
            os.environ["NULPHYX_ROUTER"] = "192.0.2.3"
            self.assertEqual(router.router_candidates(), ["192.0.2.3"])
        with patch.dict(os.environ, {}, clear=True), patch.object(router, "PANEL_IP", "192.0.2.9"), patch.object(
                router, "default_gateway", return_value="192.168.0.1"):
            self.assertEqual(router.router_candidates()[0], "192.0.2.9")

    def test_router_auto_login(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(
                router, "load_credentials", return_value=None), patch.object(
                router, "PANEL_IP", ""), patch.object(
                router, "default_gateway", return_value="192.168.0.1"), patch.object(
                router, "COMMON_PANELS", ("192.168.1.1",)), patch.object(
                router, "tcp_open", side_effect=lambda ip, port=80, timeout=1: ip == "192.168.1.1"), patch.object(
                router, "Router") as ctor:
            ctor.return_value.login.return_value = True
            self.assertIs(router.find_router(None, log=lambda _: None), ctor.return_value)
            ctor.assert_called_once_with("192.168.1.1", router.ADMIN_USER, router.ADMIN_PASS)
        with patch.dict(os.environ, {}, clear=True), patch.object(
                router, "load_credentials", return_value=None), patch.object(
                router, "PANEL_IP", ""), patch.object(
                router, "default_gateway", return_value="192.168.0.1"), patch.object(
                router, "COMMON_PANELS", ("192.168.1.1",)), patch.object(
                router, "tcp_open", return_value=True), patch.object(router, "Router") as ctor:
            ctor.return_value.login.return_value = False
            self.assertIsNone(router.find_router(None, log=lambda _: None))
            self.assertEqual(ctor.call_count, 2)

    def test_router_custom_credentials(self):
        env = {"NULPHYX_USER": "root", "NULPHYX_PASS": "secret"}
        with patch.dict(os.environ, env, clear=True), patch.object(
                router, "load_credentials", return_value=None), patch.object(
                router, "PANEL_IP", ""), patch.object(
                router, "default_gateway", return_value="192.168.0.1"), patch.object(
                router, "COMMON_PANELS", ()), patch.object(
                router, "tcp_open", return_value=True), patch.object(router, "Router") as ctor:
            ctor.return_value.login.return_value = True
            self.assertIs(router.find_router(None, log=lambda _: None), ctor.return_value)
            self.assertEqual(ctor.call_args.args, ("192.168.0.1", "root", "secret"))

    def test_saved_credentials(self):
        with patch.object(router, "CREDS_FILE", str(self.path)), patch.dict(os.environ, {}, clear=True):
            router.save_credentials("user", "pass")
            self.assertEqual(router.load_credentials(), {"user": "user", "password": "pass"})
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_panic_reused_id(self):
        state = {"created": [{"inst_id": "1", "name": "NX_p01", "mac": "aa"}]}
        with patch.object(panic, "PANIC_FILE", str(self.path)), patch.object(
                panic, "get_mac_rules", return_value=[dict(inst_id="1", name="other", src="bb")]), patch.object(
                panic, "delete_mac_rule") as delete:
            self.assertTrue(panic.rollback_panic(self.r, state, log=lambda _: None))
            delete.assert_not_called()

    def test_panic_offline(self):
        with patch.object(panic, "get_mac_rules", return_value=None):
            state = {"created": [{"inst_id": "1"}]}
            self.assertFalse(panic.rollback_panic(self.r, state, log=lambda _: None))
            self.assertEqual(len(state["created"]), 1)

    def test_gate_recovery(self):
        ap = dict(inst_id=gate.GATE_AP, enable=False, essid="old", hidden=True,
                  psk="old-password", raw={"VapIsolationEnable": "0"})
        def fail(*args, **kwargs):
            self.assertTrue(load_json(self.path)["pending"])
            return False, "offline", None
        with patch.object(gate, "GATE_FILE", str(self.path)), patch.object(
                gate, "get_ssid_config", return_value=[ap]), patch.object(gate, "set_ap", side_effect=fail):
            self.assertIsNone(gate.start_gate(self.r, "Guest", "new-password", 60)[0])
            self.assertEqual(gate.load_gate()["orig"]["essid"], "old")

    def test_gate_lifecycle(self):
        ap = dict(inst_id=gate.GATE_AP, enable=False, essid="old", hidden=True,
                  psk="old-password", raw={"VapIsolationEnable": "0"})
        with patch.object(gate, "GATE_FILE", str(self.path)), patch.object(
                gate, "get_ssid_config", return_value=[ap]), patch.object(
                gate, "set_ap", return_value=(True, "", None)) as write:
            st, _ = gate.start_gate(self.r, "Guest", "new-password", 60, 15)
            self.assertTrue(gate.qr_ascii(gate.wifi_qr_payload(st["ssid"], st["password"])))
            pw, _ = gate.rotate_gate_password(self.r)
            self.assertEqual(gate.load_gate()["password"], pw)
            self.assertTrue(gate.stop_gate(self.r))
            self.assertEqual(write.call_args.args[2:5], (False, "old", "old-password"))
            self.assertFalse(self.path.exists())

    def test_recon_credentials(self):
        report = dict(info={}, ssids=[], wps=[], devices=[], lan={}, default_gw=self.r.gw)
        for password, expected in (("custom", False), ("admin", True)):
            self.r.password = password
            findings = recon.analyze(self.r, report)
            self.assertEqual(any("Стандартные данные" in f["title"] for f in findings), expected)
