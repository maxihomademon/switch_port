"""Integration with isolated state. Never load any operator credentials."""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        with patch.dict(os.environ, {"PORTLINE_MODE": "demo"}), patch("settings.DATA", Path(cls.tmp.name)):
            import app
        cls.a = app
        assert app.sandbox and app.db.parent == Path(cls.tmp.name)
        cls.loop = asyncio.new_event_loop()
        cls.lifespan = app.lifespan(app.app)
        cls.loop.run_until_complete(cls.lifespan.__aenter__())

    @classmethod
    def tearDownClass(cls):
        cls.loop.run_until_complete(cls.lifespan.__aexit__(None, None, None))
        cls.loop.close()
        cls.tmp.cleanup()

    def setUp(self):
        a = self.a
        self.d = a.devices[0]
        self.snap = a.samples[self.d["id"]]
        self.p = self.snap["ports"][0]
        self.data = dict(device=self.d["id"], port=self.p["id"], mac=self.p["macs"][0]["mac"],
                         previous=self.p["vlan"], target=99 if self.p["vlan"]!=99 else 100)

    def test_policy(self):
        a = self.a
        self.assertEqual(a.block_reason(self.d, self.snap, self.p), "")
        for override in (dict(vlan=150), dict(neighbor="switch"), dict(macs=[]),
                         dict(macs=self.p["macs"]*2), dict(explicit_access=False), dict(mode="trunk"),
                         dict(status="down")):
            self.assertTrue(a.block_reason(self.d, self.snap, {**self.p, **override}))
        self.assertTrue(a.block_reason({**self.d,"writable":[]},self.snap,self.p))
        self.assertTrue(a.block_reason(self.d,{**self.snap,"lldp_ok":False},self.p))
        for override in (dict(target=150),dict(target=200),dict(mac="00:00:00:00:00:00"),dict(port="gi2/1/25")):
            with self.assertRaises(a.HTTPException):
                a.preview(a.Plan(**{**self.data, **override}), "demo")

    def test_stale(self):
        a = self.a
        snap = deepcopy(self.snap)
        snap["ports"][0]["vlan"] = 113
        with self.assertRaises(a.HTTPException):
            a.check(self.d,snap,a.Plan(**self.data))

    def test_snmp_forbids_preview_even_on_an_otherwise_writable_port(self):
        a = self.a
        with patch.dict(self.d, protocol="snmpv2c", community="read-only-test-value"):
            result = a.state()
            self.assertNotIn(self.d["community"], json.dumps(result))
            self.assertEqual(result["devices"][0]["targets"], [])
            self.assertIn("SNMP", result["devices"][0]["ports"][0]["blocked"])
            with self.assertRaises(a.HTTPException) as rejection:
                a.preview(a.Plan(**self.data), "demo")
            self.assertEqual(rejection.exception.status_code, 409)

    def test_confirmation_and_audit(self):
        a = self.a
        preview = a.preview(a.Plan(**self.data), "demo")
        confirm = a.Confirm(ticket=preview["ticket"])
        a.apply(confirm, "demo")
        with self.assertRaises(a.HTTPException):
            a.apply(confirm, "demo")
        self.assertEqual(self.p["vlan"],self.data["target"])
        self.assertEqual(a.history()[0]["target"],self.data["target"])

    def test_notes(self):
        a = self.a
        row = a.state()["devices"][0]["ports"][0]
        req = a.Note(device="sw01",port=row["id"],previous=row["note"],note="каб. 28 / МФУ")
        a.note(req)
        self.assertEqual(a.state()["devices"][0]["ports"][0]["note"],req.note)
        self.assertEqual(a.history()[0]["old_note"],req.previous)
        with self.assertRaises(a.HTTPException):
            a.note(req)

    def test_live_auth(self):
        a = self.a
        pwd = "random-operator-test-password"
        cfg = {"admin_hash":a.settings.password_hash(pwd)}
        with patch.object(a,"sandbox",False),patch.object(a,"cfg",cfg):
            resp = a.Response()
            req = a.Request({"type":"http","headers":[]})
            with self.assertRaises(a.HTTPException):
                a.auth(req)
            with self.assertRaises(a.HTTPException):
                a.login(a.Login(username="admin",password="bad"),resp)
            a.login(a.Login(username="admin",password=pwd),resp)
            req = a.Request({"type":"http","headers":[(b"cookie",resp.headers["set-cookie"].encode().split(b";")[0])]})
            token = a.auth(req)
            a.logout(resp,token)
            with self.assertRaises(a.HTTPException):
                a.auth(req)
            self.assertNotIn(pwd,json.dumps(a.state()))


if __name__ == "__main__":
    unittest.main()
