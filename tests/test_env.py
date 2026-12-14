"""No test reads the operator's .env or contacts a real switch."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import paramiko
import settings
import setup_panel


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(SWITCHES="SW01", SW01_VENDOR="cisco", SW01_HOST="192.0.2.1",
                        SW01_USERNAME="operator", SW01_PASSWORD="example$secret #",
                        SW01_LEGACY="1", ADMIN_PASSWORD="test-only admin",
                        VLAN_LABELS="10:test,99:local,150:mgmt", ALLOWED_VLANS="10,99")

    def test_explicit_and_default_values(self):
        c = settings.parse_env(self.env)
        d, = c["devices"]
        self.assertEqual((d["id"],d["name"],d["port"]),("sw01","SW01",22))
        self.assertTrue(d["legacy"])
        self.assertEqual(d["writable"],[])
        self.assertFalse(d["save"])
        self.assertEqual(c["targets"],{10,99})
        self.assertEqual(d["password"],self.env["SW01_PASSWORD"])
        self.assertTrue(settings.matches(self.env["ADMIN_PASSWORD"],c["admin_hash"]))

    def test_errors_do_not_echo_passwords(self):
        for changes in (dict(SWITCHES=""),dict(SWITCHES="SW01,SW01"),dict(SWITCHES="../DEV"),
                        dict(SW01_HOST="not-a-host"),dict(SW01_PORT="0"),dict(SW01_PASSWORD=""),
                        dict(SW01_VENDOR="huawei"),dict(SW01_SAVE="on"),dict(SECURE_COOKIE="n"),
                        dict(SW01_WRITABLE="gi2/1/1,garbage"),dict(ALLOWED_VLANS="150"),
                        dict(ALLOWED_VLANS="1"),dict(ALLOWED_VLANS="102"),dict(STALE_SECONDS="60"),
                        dict(ADMIN_PASSWORD="short"),dict(ADMIN_HASH="extra")):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError) as err:
                    settings.parse_env({**self.env,**changes})
                self.assertNotIn(self.env["SW01_PASSWORD"],str(err.exception))

    def test_explicit_mode_and_pinning(self):
        key = paramiko.ECDSAKey.generate()
        line = f"{key.get_name()} {key.get_base64()}"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,self.env,clear=True), \
             patch.multiple(settings, DATA=Path(tmp), CYCLE=90, STALE=240, LABELS={}, TARGETS=set()):
            missing = settings.load()["devices"][0]
            self.assertIn("SSH", missing["setup_error"])
            self.assertNotIn("known_hosts", missing)
            os.environ["SW01_HOST_KEY"] = line
            os.environ["SW01_PORT"] = "2222"
            cfg = settings.load()
            path = Path(cfg["devices"][0]["known_hosts"])
            self.assertEqual(path.read_text().strip(),"[192.0.2.1]:2222 "+line)
            del os.environ["SW01_HOST_KEY"]
            self.assertTrue(settings.load())
            os.environ["SW01_PORT"]="22"
            changed = settings.load()["devices"][0]
            self.assertIn("SSH", changed["setup_error"])
            self.assertNotIn("known_hosts", changed)
            os.environ["PORTLINE_MODE"]="demo"
            self.assertIsNone(settings.load())

    def test_migration(self):
        cfg = settings.parse_env(self.env)
        d, = cfg["devices"]
        k = paramiko.ECDSAKey.generate()
        d["key"] = f'{d["host"]} {k.get_name()} {k.get_base64()}'
        d["writable"] = ["gi2/1/2"]
        d["save"] = True
        text = setup_panel.migrate(cfg)
        self.assertIn("SW01_PASSWORD='example$secret #'",text)
        self.assertIn("SW01_WRITABLE='gi2/1/2'",text)
        self.assertIn("SW01_SAVE='1'",text)
        self.assertIn("ADMIN_HASH='"+cfg["admin_hash"]+"'",text)
        self.assertNotIn(self.env["ADMIN_PASSWORD"],text)
