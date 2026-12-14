"""Simulate paged and incomplete SG responses without opening a network connection."""
from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

from test_driver import SwitchChannel, connection
import setup_panel
import sshdriver


class PagedChannel(SwitchChannel):
    def __init__(self, mode):
        super().__init__("cisco")
        self.reply = mode
        self.spaces = 0

    def write_channel(self, data):
        cmd = data.strip()
        if cmd == "show interfaces switchport" and self.reply != "unknown":
            self.log.append(cmd)
            self.buffer += "Port: gi2/1/38\nPort Mode: Access\nAccess Mode VLAN: 99\nSW01#"
        elif cmd == "show running-config":
            self.log.append(cmd)
            self.buffer += ("show running-config\nvlan database\nvlan 30,99\nexit\n"
                            "username test secret MUST_NOT_BE_LOGGED\ninterface gigabitethernet2/1/38\n"
                            " switchport mode access\n")
            if self.reply == "blocked":
                self.buffer += "Continue? [Y/N]: "
            elif self.reply == "paged":
                self.buffer += "More: <space>, Quit: q or CTRL+Z, One line: <return> "
        elif cmd == "show vlan":
            self.log.append(cmd)
            self.buffer += "Vlan Name Tagged Ports Untagged Ports\n30 office\n99 local\nSW01#"
        elif data == " ":
            self.spaces += 1
            self.buffer += "\r          \r switchport access vlan 99\n!\nexit\nSW01#"
        else:
            super().write_channel(data)


class PartialPollTests(unittest.TestCase):
    def setUp(self):
        delay = patch("netmiko.base_connection.time.sleep", lambda _: None)
        delay.start()
        self.addCleanup(delay.stop)
        self.device = dict(id="sw01", name="SW01", vendor="cisco", writable=["gi2/1/38"],
                           host="192.0.2.1", port=22, legacy=True, password="not a real password")

    def connect(self, channel):
        conn = connection(channel)
        conn.read_timeout_override = .1
        return patch.object(sshdriver, "_connect", return_value=conn)

    def test_paged_running_config(self):
        channel = PagedChannel("paged")
        with self.connect(channel):
            snapshot = sshdriver.collect(self.device)
        self.assertEqual(channel.spaces, 1)
        self.assertTrue(snapshot["config_ok"])
        self.assertEqual(snapshot["ports"][0]["vlan"], 99)
        self.assertTrue(snapshot["ports"][0]["explicit_access"])

    def test_incomplete_or_interactive_config_is_never_used(self):
        for mode in ("timeout", "blocked", "unknown"):
            channel = PagedChannel(mode)
            with self.connect(channel):
                snapshot = sshdriver.collect(self.device)
            self.assertFalse(snapshot["config_ok"])
            self.assertNotIn("MUST_NOT_BE_LOGGED", str(snapshot))
            self.assertFalse(snapshot["ports"][0]["explicit_access"])
            self.assertEqual(snapshot["ports"][0]["status"], "up")
            self.assertEqual(snapshot["ports"][0]["macs"][0]["vlan"], 99)
            self.assertEqual(snapshot["ports"][0]["vlan"], 99 if mode != "unknown" else None)
            self.assertTrue(any("show running-config" in s for s in snapshot["warnings"]))
            self.assertNotIn("Y",channel.log)
            self.assertEqual(channel.spaces,0)

    def test_partial_read_cannot_enable_a_write(self):
        channel = PagedChannel("timeout")
        with self.connect(channel), self.assertRaises(sshdriver.DriverError):
            sshdriver.change(self.device, "gi2/1/38", 30, lambda _: None)
        self.assertNotIn("configure terminal", channel.log)

    def test_read_only_switch_skips_running_config_when_possible(self):
        channel = PagedChannel("blocked")
        with self.connect(channel):
            snapshot = sshdriver.collect({**self.device,"writable":[]})
        self.assertNotIn("show running-config",channel.log)
        self.assertEqual(snapshot["ports"][0]["vlan"], 99)
        self.assertFalse(snapshot["config_ok"])
        self.assertFalse(snapshot["warnings"])

    def test_diagnostics_no_raw_config(self):
        channel = PagedChannel("paged")
        output = StringIO()
        with self.connect(channel), redirect_stdout(output), patch.object(
                setup_panel.settings,"load",return_value=dict(devices=[self.device])):
            self.assertEqual(setup_panel.diagnose(["SW01"]),0)
        self.assertIn("записей MAC: 1",output.getvalue())
        self.assertNotIn("MUST_NOT_BE_LOGGED",output.getvalue())
        self.assertNotIn("00:11:22",output.getvalue())
        self.assertNotIn(self.device["password"],output.getvalue())
