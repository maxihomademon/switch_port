"""Loopback-only SSH round trips, including Netmiko prompts and key pinning."""
from contextlib import contextmanager
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import unittest

import paramiko

import sshdriver


class Shell(paramiko.ServerInterface):
    def __init__(self, password):
        self.password = password
        self.shell = threading.Event()

    def check_auth_password(self, username, password):
        if username == "test" and password == self.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True


class FakeSwitch:
    def __init__(self, vendor, legacy=False):
        self.vendor = vendor
        self.legacy = legacy
        self.vlan = 99
        self.port = "gi2/1/1" if vendor == "cisco" else "GE0/0/1"
        self.key = paramiko.DSSKey.generate(1024) if legacy else paramiko.ECDSAKey.generate()
        self.password = secrets.token_hex(16)
        self.sessions = []
        self.done = threading.Event()
        self.errors = []

    def answer(self, cmd):
        if self.vendor == "cisco":
            commands = {
                "show vlan": "Vlan Name Tagged Ports Untagged Ports\n99 local\n100 support",
                "show lldp neighbors": "Port Device ID Port ID System Name Capabilities TTL\n---- ------ -----",
                "show interfaces status": "gi2/1/1 1G-Copper Full 1000 Enabled Off Up Disabled Off",
                "show running-config": ("vlan database\nvlan 99-100\nexit\ninterface gigabitethernet2/1/1\n"
                                        f" switchport mode access\n switchport access vlan {self.vlan}\n!\nexit"),
                "show mac address-table": f"{self.vlan} 00:11:22:33:44:55 gi2/1/1 dynamic",
                "terminal width 511": "", "terminal datadump": "",
            }
            prompts = ("SW01#", "SW01(config)#", "SW01(config-if)#")
            steps = ("configure terminal", "interface gigabitethernet2/1/1",
                     "switchport access vlan 100", "end")
        else:
            commands = {
                "display vlan": "VID Type Ports\n99 common\n100 common",
                "display lldp neighbor brief": "Local Intf Neighbor Dev Neighbor Intf Exptime(s)\n---- ------",
                "display interface brief": "GigabitEthernet0/0/1 up up 0% 0% 0 0",
                "display current-configuration": ("vlan batch 99 to 100\n#\ninterface GigabitEthernet0/0/1\n"
                                                  f" port link-type access\n port default vlan {self.vlan}\n#\nreturn"),
                "display mac-address": f"0011-2233-4455 {self.vlan}/-/- GE0/0/1 dynamic",
                "screen-length 0 temporary": "",
            }
            prompts = ("<HUAWEI>", "[HUAWEI]", "[HUAWEI-GigabitEthernet0/0/1]")
            steps = ("system-view", "interface GigabitEthernet0/0/1", "port default vlan 100", "return")
        result = ""
        if cmd == steps[0] and self.mode == 0:
            self.mode = 1
        elif cmd == steps[1] and self.mode == 1:
            self.mode = 2
        elif cmd == steps[2] and self.mode == 2:
            self.vlan = 100
        elif cmd == steps[3]:
            self.mode = 0
        elif cmd:
            result = commands.get(cmd, "% Invalid command") if self.mode == 0 else "% Invalid command"
        return (cmd + "\n" + (result + "\n" if result else "") + prompts[self.mode]).replace("\n", "\r\n").encode()

    def serve(self, listener):
        while not self.done.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            with client, paramiko.Transport(client) as transport:
                try:
                    self.session(transport)
                except (OSError, EOFError):
                    # An untrusted host key causes a disconnect before login.
                    pass
                except Exception as exc:
                    self.errors.append(exc)
                    return

    def session(self, transport):
        server = Shell(self.password)
        if self.legacy:
            options = transport.get_security_options()
            options.kex = ("diffie-hellman-group1-sha1",)
            options.key_types = ("ssh-dss",)
        transport.add_server_key(self.key)
        started = threading.Event()
        transport.start_server(event=started, server=server)
        if not started.wait(3):
            return
        channel = transport.accept(3)
        if channel is None or not server.shell.wait(3):
            return
        self.mode = 0
        self.sessions.append([])
        channel.settimeout(4)
        channel.sendall(self.answer(""))
        buffer = b""
        while not self.done.is_set():
            data = channel.recv(2048)
            if not data:
                return
            buffer += data
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                cmd = line.decode().strip()
                if cmd:
                    self.sessions[-1].append(cmd)
                if cmd in ("exit", "quit"):
                    return
                channel.sendall(self.answer(cmd))

    @contextmanager
    def device(self, wrong_key=False):
        with tempfile.TemporaryDirectory() as directory:
            try:
                listener = socket.create_server(("127.0.0.1", 0), family=socket.AF_INET)
            except OSError as exc:
                raise unittest.SkipTest(f"Loopback SSH unavailable: {exc}") from exc
            with listener:
                listener.settimeout(0.1)
                host, port = listener.getsockname()
                key = paramiko.ECDSAKey.generate() if wrong_key else self.key
                known = Path(directory, "known_hosts")
                known.write_text(f"[{host}]:{port} {key.get_name()} {key.get_base64()}\n")
                worker = threading.Thread(target=self.serve, args=(listener,), daemon=True)
                worker.start()
                try:
                    yield dict(host=host, port=port, vendor=self.vendor, known_hosts=str(known), legacy=self.legacy,
                               username="test", password=self.password, save=False)
                finally:
                    self.done.set()
                    worker.join(5)
                    if worker.is_alive():
                        raise AssertionError("Loopback server did not stop")
                    if self.errors:
                        raise self.errors[0]


class TransportTests(unittest.TestCase):
    def round_trip(self, vendor, legacy=False):
        switch = FakeSwitch(vendor, legacy)
        checked = []

        def validate(before):
            self.assertEqual(before["warnings"], [])
            port, = before["ports"]
            self.assertTrue(port["explicit_access"])
            self.assertEqual((port["id"], port["vlan"]), (switch.port, 99))
            self.assertEqual(port["macs"], [{"mac": "00:11:22:33:44:55", "vlan": 99}])
            checked.append(port["vlan"])

        with switch.device() as device:
            initial = sshdriver.collect(device)
            self.assertEqual(initial["ports"][0]["vlan"], 99)
            final = sshdriver.change(device, switch.port, 100, validate)
            self.assertEqual(final["ports"][0]["vlan"], 100)
            self.assertEqual(final["warnings"], [])
            self.assertEqual(checked, [99])
        read, write = switch.sessions
        for command in sshdriver.commands(device, switch.port, 100):
            self.assertNotIn(command, read)
            self.assertEqual(write.count(command), 1)
        self.assertFalse({"save", "write memory"} & set(read + write))

    def test_cisco(self):
        self.round_trip("cisco")

    def test_cisco_legacy(self):
        self.round_trip("cisco", legacy=True)

    def test_strict_profile_rejects_legacy_before_login(self):
        switch = FakeSwitch("cisco", legacy=True)
        with switch.device() as device:
            device["legacy"] = False
            with self.assertRaisesRegex(sshdriver.DriverError, "алгоритмов"):
                sshdriver.collect(device)
        self.assertEqual(switch.sessions, [])

    def test_legacy_is_cisco_only_and_opt_in(self):
        for vendor, flag in (("cisco", False), ("huawei", True), ("huawei", False)):
            blocked = sshdriver.disabled_algorithms(vendor, flag)
            self.assertIn("ssh-dss", blocked["keys"])
            self.assertIn("diffie-hellman-group1-sha1", blocked["kex"])
        legacy = sshdriver.disabled_algorithms("cisco", True)
        self.assertIn("ssh-dss", legacy["pubkeys"])
        self.assertIn("ssh-rsa", legacy["keys"])
        self.assertIn("diffie-hellman-group14-sha1", legacy["kex"])

    def test_wrong_password_classified_without_retry(self):
        switch = FakeSwitch("cisco")
        with switch.device() as device:
            device["password"] = "invalid"
            with self.assertRaises(sshdriver.AuthError):
                sshdriver.collect(device)
        self.assertEqual(switch.sessions, [])

    def test_huawei(self):
        self.round_trip("huawei")

    def test_mismatched_host_key(self):
        switch = FakeSwitch("cisco")
        with switch.device(wrong_key=True) as device:
            with self.assertRaisesRegex(sshdriver.DriverError, "ключ"):
                sshdriver.collect(device)
        self.assertEqual(switch.sessions, [])


if __name__ == "__main__":
    unittest.main()
