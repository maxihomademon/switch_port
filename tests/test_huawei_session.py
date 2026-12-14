"""Loopback-only VRP login interactions with a real ECDSA NIST P-521 server."""
from contextlib import redirect_stdout
from io import StringIO
import logging
from pathlib import Path
import unittest
from unittest.mock import patch

import paramiko

import setup_panel
import sshdriver
from test_transport import FakeSwitch, Shell


class HuaweiVRP(FakeSwitch):
    banner = (
        b"\r\nInfo: The max number of VTY users is 10, and the number of "
        b"current VTY users on line is 1.\r\n"
        b"      The current login time is 2026-03-01 11:10:26+03:00.\r\n"
        b"Info: Last login IP: 192.0.2.10  Time: 2026-03-01 11:07:00+03:00.\r\n"
    )

    def __init__(self, challenge="", decorated=False, echo=True):
        super().__init__("huawei")
        self.key = paramiko.ECDSAKey.generate(bits=521)
        self.prompt = b"  \x1b[0m<HUAWEI> \x1b[1D" if decorated else b"<HUAWEI>"
        self.echo = echo
        self.challenge = challenge.encode()
        self.initial = True
        self.replies = []

    def answer(self, cmd):
        if self.initial:
            self.initial = False
            return self.banner + (self.challenge or self.prompt)
        if self.challenge:
            self.replies.append(cmd)
            if cmd.upper() != "N":
                return self.challenge
            self.challenge = b""
            return b"N\r\n" + self.prompt
        reply = super().answer(cmd).replace(b"<HUAWEI>", self.prompt)
        if not self.echo:
            reply = reply.removeprefix(cmd.encode() + b"\r\n")
        return reply


class HuaweiSessionTests(unittest.TestCase):
    def test_p521_enrollment_and_vrp_banner(self):
        switch = HuaweiVRP()
        with switch.device() as device:
            device.update(id="huawei", name="HUAWEI")
            # First-use key exchange closes before authentication, which can log a
            # connection reset on the in-process server.
            with patch.object(logging.getLogger("paramiko.transport"), "disabled", True), \
                    redirect_stdout(StringIO()), patch("builtins.input", return_value="да"):
                pinned = setup_panel.pin(device, "")
            self.assertEqual(pinned.split()[1], "ecdsa-sha2-nistp521")
            self.assertEqual(pinned, Path(device["known_hosts"]).read_text().strip())
            result = sshdriver.collect(device)
        self.assertEqual(result["ports"][0]["id"], "GE0/0/1")
        self.assertEqual(result["ports"][0]["vlan"], 99)
        self.assertEqual(len(switch.sessions), 1)

    def test_ansi_cursor_motion_and_leading_spaces(self):
        switch = HuaweiVRP(decorated=True)
        with switch.device() as device:
            result = sshdriver.collect(device)
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["ports"][0]["macs"][0]["mac"], "00:11:22:33:44:55")

    def test_command_echo_disabled(self):
        switch = HuaweiVRP(echo=False)
        with switch.device() as device:
            result = sshdriver.collect(device)
        self.assertEqual(result["ports"][0]["status"], "up")
        self.assertEqual(result["ports"][0]["vlan"], 99)

    def test_command_echo_disabled_change_with_verified_prompts(self):
        switch = HuaweiVRP(decorated=True, echo=False)
        with switch.device() as device:
            result = sshdriver.change(device, switch.port, 100, lambda _: None)
        self.assertEqual(result["ports"][0]["vlan"], 100)
        self.assertEqual(switch.sessions[0].count("port default vlan 100"), 1)

    def test_pty_refusal_distinguished_from_credentials(self):
        switch = HuaweiVRP()
        with patch.object(Shell, "check_channel_pty_request", return_value=False), switch.device() as device:
            with self.assertRaisesRegex(sshdriver.DriverError, "VTY|терминал") as caught:
                sshdriver.collect(device)
        self.assertNotIsInstance(caught.exception, sshdriver.AuthError)
        self.assertEqual(switch.sessions, [])

    def test_decline_optional_password_change_then_collect(self):
        switch = HuaweiVRP("Warning: The initial password poses security risks. "
                           "The password needs to be changed. Change now? [Y/N]:")
        with switch.device() as device:
            result = sshdriver.collect(device)
        self.assertEqual(switch.replies, ["N"])
        self.assertEqual(result["ports"][0]["vlan"], 99)
        commands, = switch.sessions
        self.assertEqual(commands[0], "N")
        self.assertIn("display mac-address", commands)
        self.assertFalse({"Y", "save", "system-view"} & set(commands))

    def test_unknown_and_configuration_prompts_are_never_answered(self):
        for question in (
            "Warning: There are security risks in the configuration file. "
            "Save the current configuration? [Y/N]:",
            "Please choose [Y/N]:",
        ):
            with self.subTest(question=question):
                switch = HuaweiVRP(question)
                with switch.device() as device:
                    with self.assertRaises(sshdriver.DriverError) as caught:
                        sshdriver.collect(device)
                self.assertIn("подтвержден", str(caught.exception))
                self.assertNotIn(switch.password, str(caught.exception))
                self.assertEqual(switch.replies, [])
                self.assertEqual(switch.sessions, [[]])

    def test_mandatory_password_change_never_sends_password_again(self):
        switch = HuaweiVRP("Warning: Your password has expired.\r\nEnter old password:")
        with switch.device() as device:
            with self.assertRaises(sshdriver.AuthError):
                sshdriver.collect(device)
        self.assertEqual(switch.replies, [])
        self.assertEqual(switch.sessions, [[]])
