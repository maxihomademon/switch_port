"""First-run SSH enrollment with disposable keys and loopback-only switches."""
from contextlib import ExitStack, contextmanager, redirect_stdout
from io import StringIO
import logging
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import paramiko

import settings
import setup_panel
import sshdriver
from test_transport import FakeSwitch, Shell


class StartupSSHTests(unittest.TestCase):
    @contextmanager
    def network(self, switches):
        """Create isolated client settings. Enrollment must never attempt authentication."""
        with ExitStack() as stack:
            data = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            stack.callback(os.umask, os.umask(0o077))
            stack.enter_context(patch.multiple(
                settings, DATA=data, CONFIG=data / "settings.json",
                CYCLE=90, STALE=240, LABELS={}, TARGETS=set(),
            ))
            self.output = stack.enter_context(redirect_stdout(StringIO()))
            # The fake server logs a traceback for the deliberately incompatible key exchange.
            stack.enter_context(patch.object(logging.getLogger("paramiko.transport"), "disabled", True))
            auth = stack.enter_context(patch.object(
                Shell, "check_auth_password", autospec=True, return_value=paramiko.AUTH_FAILED,
            ))
            env = dict(PORTLINE_MODE="live", ADMIN_PASSWORD="isolated test password",
                       SWITCHES=",".join(switches), VLAN_LABELS="99:local,100:support")
            lines = {}
            for name, (switch, allow_legacy) in switches.items():
                endpoint = stack.enter_context(switch.device())
                lines[name.lower()] = Path(endpoint["known_hosts"]).read_text().strip()
                for field in ("vendor", "host", "port", "username", "password"):
                    env[f"{name}_{field.upper()}"] = str(endpoint[field])
                env[name + "_LEGACY"] = "1" if allow_legacy else "0"
            stack.enter_context(patch.dict(os.environ, env, clear=True))
            yield lines
        # All fake server threads have stopped, including any late auth attempts.
        auth.assert_not_called()
        for switch, _ in switches.values():
            self.assertEqual(switch.sessions, [])

    def assert_pending(self, device):
        self.assertIsInstance(device.get("setup_error"), str)
        self.assertTrue(device["setup_error"].strip())
        self.assertNotIn(device["password"], device["setup_error"])
        self.assertFalse(device.get("known_hosts"))
        self.assertFalse((settings.DATA / (device["id"] + ".hosts")).exists())
        self.assertNotIn(device["password"], self.output.getvalue())

    def test_incompatible_switch_does_not_block_others_or_restart(self):
        switches = {
            "SW01": (FakeSwitch("cisco", legacy=True), True),
            "SW03": (FakeSwitch("cisco", legacy=True), False),
            "HUAWEI": (FakeSwitch("huawei"), False),
        }
        with self.network(switches) as expected:
            with patch("builtins.input", return_value="да") as confirm:
                first = settings.load(enroll=setup_panel.pin)
                self.assertEqual(confirm.call_count, 2)
            with patch("socket.create_connection", side_effect=AssertionError("unexpected SSH enrollment")):
                restarted = settings.load()
            for cfg in (first, restarted):
                by_id = {d["id"]: d for d in cfg["devices"]}
                self.assertEqual(set(by_id), set(expected))
                self.assert_pending(by_id["sw03"])
                self.assertIn("KEX", by_id["sw03"]["setup_error"])
                self.assertIn("SW03_LEGACY=1", by_id["sw03"]["setup_error"])
                for name in ("sw01", "huawei"):
                    device = by_id[name]
                    self.assertFalse(device.get("setup_error"))
                    path = Path(device["known_hosts"])
                    self.assertEqual(path.parent, settings.DATA.resolve())
                    self.assertEqual(path.read_text().strip(), expected[name])

    def test_check_reports_profile_without_saving_or_logging_in(self):
        with self.network({"SW01": (FakeSwitch("cisco", legacy=True), False),
                           "HUAWEI": (FakeSwitch("huawei"), False)}):
            with patch("builtins.input", side_effect=AssertionError("unexpected confirm")):
                self.assertEqual(setup_panel.check(), 1)
            self.assertIn("SW01_LEGACY=0", self.output.getvalue())
            self.assertIn("SW01_LEGACY=1", self.output.getvalue())
            self.assertIn("HUAWEI_LEGACY=0", self.output.getvalue())
            self.assertIn("SHA256:", self.output.getvalue())
            self.assertEqual(list(settings.DATA.iterdir()), [])

    def test_declined_key_never_allows_password_authentication(self):
        with self.network({"HUAWEI": (FakeSwitch("huawei"), False)}):
            with patch("builtins.input", return_value="нет") as confirm:
                first = settings.load(enroll=setup_panel.pin)
                confirm.assert_called_once()
            for cfg in (first, settings.load()):
                device, = cfg["devices"]
                self.assert_pending(device)
                with self.assertRaises(sshdriver.DriverError):
                    sshdriver.collect(device)
