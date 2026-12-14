"""Verify that SG200 is explicitly enabled, read-only and isolated from SSH."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import settings
import setup_panel
import snmpdriver
import sshdriver


class SnmpConfigTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(SWITCHES="SW03", VLAN_LABELS="99:local",
                        ADMIN_PASSWORD="isolated test password",
                        SW03_HOST="192.0.2.3", SW03_VENDOR="cisco",
                        SW03_PROTOCOL="snmpv2c", SW03_SNMP_COMMUNITY="secret-for-fixture",
                        SW03_PORT="22", SW03_LEGACY="1", SW03_WRITABLE="gi2", SW03_SAVE="1")

    def test_ssh_parameters_ignored_and_keys_untouched(self):
        log = StringIO()
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(log), \
                patch.dict(os.environ, self.env, clear=True), \
                patch.multiple(settings, DATA=Path(tmp), CYCLE=90, STALE=240, LABELS={}, TARGETS=set()), \
                patch.object(setup_panel, "handshake") as ssh, patch.object(snmpdriver, "collect") as poll:
            device, = settings.load(enroll=setup_panel.pin)["devices"]
            self.assertEqual((device["port"],device["save"],device["writable"]), (161,False,[]))
            self.assertNotIn("known_hosts", device)
            self.assertEqual(setup_panel.check(), 0)
            ssh.assert_not_called()
            poll.assert_not_called()
            with self.assertRaises(sshdriver.DriverError):
                sshdriver.commands(device, "gi2", 99)
            with self.assertRaises(sshdriver.DriverError):
                sshdriver.collect(device)
            poll.return_value = {"ports": [], "warnings": []}
            self.assertEqual(setup_panel.diagnose(["SW03"]), 0)
            poll.assert_called_once()
            self.assertEqual(list(Path(tmp).iterdir()), [])
        self.assertIn("SNMPv2c", log.getvalue())
        self.assertNotIn(device["community"], log.getvalue())

    def test_missing_community_only_blocks_that_switch(self):
        env = dict(self.env, SWITCHES="SW01,SW03", SW01_VENDOR="cisco", SW01_HOST="192.0.2.1",
                   SW01_USERNAME="test", SW01_PASSWORD="example", SW03_PASSWORD="unused",
                   SW03_SNMP_PORT="1161", SW03_SNMP_COMMUNITY="")
        good, bad = settings.parse_env(env)["devices"]
        self.assertEqual(good["protocol"], "ssh")
        self.assertNotIn("setup_error", good)
        self.assertIn("SW03_SNMP_COMMUNITY", bad["setup_error"])
        self.assertNotIn("password", bad)
        self.assertEqual(bad["port"], 1161)
        with patch.object(snmpdriver, "_poll") as poll, self.assertRaises(sshdriver.DriverError):
            snmpdriver.collect(bad)
        poll.assert_not_called()

    def test_invalid_options(self):
        for change in (dict(SW03_PROTOCOL="http"), dict(SW03_SNMP_PORT="65536"),
                       dict(SW03_VENDOR="huawei")):
            with self.assertRaises(ValueError):
                settings.parse_env({**self.env, **change})

    def test_timeout_and_library_errors_are_sanitized(self):
        device, = settings.parse_env(self.env)["devices"]
        for error in (TimeoutError(), RuntimeError(device["community"])):
            with patch.object(snmpdriver, "_poll", side_effect=error), \
                    self.assertRaises(sshdriver.DriverError) as caught:
                snmpdriver.collect(device)
            self.assertNotIn(device["community"], str(caught.exception))
        with patch.object(snmpdriver, "bulk_cmd", return_value=(snmpdriver.errind.requestTimedOut,0,0,())), \
                self.assertRaisesRegex(sshdriver.DriverError, "Нет ответа SNMP"):
            snmpdriver.collect(device)
