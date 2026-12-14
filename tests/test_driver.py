"""Drive real Netmiko prompt handling against an in-memory CLI, without sockets."""
import unittest
from unittest.mock import Mock, patch

import sshdriver as driver


class SwitchChannel:
    def __init__(self, vendor):
        self.vendor = vendor
        self.cisco = vendor == "cisco"
        self.exec_prompt = "SW01#" if self.cisco else "<HUAWEI>"
        self.prompt = self.exec_prompt
        self.buffer = self.prompt
        self.log = []
        self.mode = "access"
        self.vlan = 99
        self.accept = True
        self.response = "Copy succeeded" if self.cisco else "Info: Save the configuration successfully."

    def read_channel(self):
        chunk, self.buffer = self.buffer, ""
        return chunk

    def write_channel(self, data):
        cmd = data.strip()
        if cmd:
            self.log.append(cmd)
        body = ""
        if cmd == "show running-config":
            body = (f"vlan database\nvlan 30,99\nexit\ninterface gigabitethernet2/1/38\n"
                    f" switchport mode {self.mode}\n switchport access vlan {self.vlan}\n!\nexit")
        elif cmd == "display current-configuration":
            body = (f"vlan batch 30 99\n#\ninterface GigabitEthernet0/0/4\n"
                    f" port link-type {self.mode}\n port default vlan {self.vlan}\n#\nreturn")
        elif cmd == "show interfaces status":
            body = "gi2/1/38 1G-Copper Full 1000 Enabled Off Up Disabled Off"
        elif cmd == "display interface brief":
            body = "GE0/0/4 up up 0.0% 0.0% 0 0"
        elif cmd == "show mac address-table":
            body = f"{self.vlan} 00:11:22:33:44:55 gi2/1/38 dynamic"
        elif cmd == "display mac-address":
            body = f"0011-2233-4455 {self.vlan}/-/- GE0/0/4 dynamic"
        elif cmd in ("show lldp neighbors", "display lldp neighbor brief"):
            body = "Total neighbors: 0"
        elif cmd == "configure terminal":
            self.prompt = "SW01(config)#"
        elif cmd == "system-view":
            self.prompt = "[HUAWEI]"
        elif cmd == "interface gigabitethernet2/1/38":
            self.prompt = "SW01(config-if)#"
        elif cmd == "interface GigabitEthernet0/0/4":
            self.prompt = "[HUAWEI-GigabitEthernet0/0/4]"
        elif cmd in ("switchport access vlan 30", "port default vlan 30"):
            if self.accept:
                self.vlan = 30
        elif cmd in ("return", "end"):
            self.prompt = self.exec_prompt
        elif cmd in ("write memory", "save"):
            self.prompt = "Overwrite? (Y/N)[N]" if self.cisco else "Continue? [Y/N]:"
        elif cmd == "Y":
            body = self.response
            self.prompt = self.exec_prompt
        self.buffer += (cmd + "\n" + body + "\n" + self.prompt).replace("\n", "\r\n")


def connection(channel):
    cls = driver.CiscoS300SSH if channel.cisco else driver._Huawei
    conn = cls(host="example.invalid", device_type="cisco_s300" if channel.cisco else "huawei",
               auto_connect=False, read_timeout_override=0.5)
    conn.channel = channel
    if not channel.cisco:
        conn.special_login_handler()
    conn.session_preparation()
    return conn


class DriverTests(unittest.TestCase):
    def setUp(self):
        delay = patch("netmiko.base_connection.time.sleep", lambda _: None)
        delay.start()
        self.addCleanup(delay.stop)

    def test_change_round_trip(self):
        for vendor, port in (("cisco", "gi2/1/38"), ("huawei", "GE0/0/4")):
            with self.subTest(vendor=vendor):
                device = {"vendor": vendor, "save": True}
                channel = SwitchChannel(vendor)
                validate = Mock()
                with patch.object(driver, "_connect", return_value=connection(channel)) as opened:
                    result = driver.change(device, port, 30, validate)
                opened.assert_called_once()
                validate.assert_called_once()
                self.assertEqual(validate.call_args.args[0]["ports"][0]["vlan"], 99)
                self.assertEqual(result["ports"][0]["vlan"], 30)
                self.assertEqual(channel.log.count(driver.commands(device, port, 30)[2]), 1)
                self.assertEqual(channel.log[-3:-1], [driver.commands(device, port, 30)[4], "Y"])

    def test_read_only(self):
        channel = SwitchChannel("huawei")
        with patch.object(driver, "_connect", return_value=connection(channel)):
            self.assertEqual(driver.collect({"vendor": "huawei"})["ports"][0]["vlan"], 99)
        self.assertNotIn("system-view", channel.log)
        self.assertNotIn("Y", channel.log)

    def test_never_accept_login_changes(self):
        mock = Mock()
        mock.read_until_pattern.return_value = "Configuration contains security risks. Continue? [Y/N]"
        with self.assertRaises(driver.DriverError):
            driver._Huawei.special_login_handler(mock)
        mock.write_channel.assert_not_called()
        mock.send_command.assert_not_called()

    def test_validate_stops_before_entering_config(self):
        channel = SwitchChannel("cisco")
        with patch.object(driver, "_connect", return_value=connection(channel)):
            with self.assertRaisesRegex(ValueError, "moved"):
                driver.change({"vendor": "cisco"}, "gi2/1/38", 30, Mock(side_effect=ValueError("moved")))
        self.assertNotIn("configure terminal", channel.log)

    def test_trunk_cannot_be_changed(self):
        channel = SwitchChannel("huawei")
        channel.mode = "trunk"
        with patch.object(driver, "_connect", return_value=connection(channel)):
            with self.assertRaises(driver.DriverError):
                driver.change({"vendor": "huawei"}, "GE0/0/4", 30, Mock())
        self.assertNotIn("system-view", channel.log)

    def test_silent_failure_never_saves(self):
        channel = SwitchChannel("cisco")
        channel.accept = False
        with patch.object(driver, "_connect", return_value=connection(channel)) as opened:
            with self.assertRaisesRegex(driver.DriverError, "не подтверждена"):
                driver.change({"vendor": "cisco", "save": True}, "gi2/1/38", 30, Mock())
        opened.assert_called_once()
        self.assertNotIn("write memory", channel.log)

    def test_rejected_save_has_distinct_error(self):
        channel = SwitchChannel("huawei")
        channel.response = "Error: bad password abcdef"
        with patch.object(driver, "_connect", return_value=connection(channel)):
            with self.assertRaisesRegex(driver.DriverError, "сохранение") as caught:
                driver.change({"vendor": "huawei", "save": True}, "GE0/0/4", 30, Mock())
        self.assertNotIn("abcdef", str(caught.exception))

    def test_failed_save_is_not_reported_as_success(self):
        channel = SwitchChannel("huawei")
        channel.response = "The configuration could not be saved successfully. Save failed."
        with patch.object(driver, "_connect", return_value=connection(channel)):
            with self.assertRaisesRegex(driver.DriverError, "сохранение"):
                driver.change({"vendor": "huawei", "save": True}, "GE0/0/4", 30, Mock())

    def test_save_is_opt_in(self):
        channel = SwitchChannel("cisco")
        with patch.object(driver, "_connect", return_value=connection(channel)):
            result = driver.change({"vendor": "cisco"}, "gi2/1/38", 30, Mock())
        self.assertEqual(result["ports"][0]["vlan"], 30)
        self.assertNotIn("write memory", channel.log)
        self.assertNotIn("Y", channel.log)

    def test_no_injected_commands(self):
        for port, vlan in [("gi2/1/1\nend", 10), ("GE0/0/1", 10),
                           ("gi1", "99\nend"), ("gi1", True), ("gi1", 4095)]:
            with self.assertRaises(driver.DriverError):
                driver.commands({"vendor": "cisco"}, port, vlan)
        self.assertEqual(driver.commands({"vendor": "cisco"}, "gi1", 10), [
            "configure terminal", "interface gigabitethernet1", "switchport access vlan 10", "end"])

    def test_enable_failure_is_authentication_error(self):
        conn = Mock()
        conn.enable.side_effect = ValueError("private details")
        with patch.object(driver, "_connect", return_value=conn) as login:
            with self.assertRaises(driver.AuthError) as caught:
                driver.collect({"vendor": "cisco", "secret": "example"})
        self.assertNotIn("private", str(caught.exception))
        login.assert_called_once()
        conn.disconnect.assert_called_once()
        conn.send_command.assert_not_called()

    def test_strict_host_key_and_masked_exception(self):
        device = dict(vendor="cisco", host="example.invalid", port=22, username="user",
                      password="example", known_hosts=__file__)
        with patch.object(driver, "CiscoS300SSH", side_effect=ValueError("secret details")) as login:
            with self.assertRaises(driver.DriverError) as caught:
                driver.collect(device)
        self.assertNotIn("secret", str(caught.exception))
        self.assertTrue(login.call_args.kwargs["ssh_strict"])
        self.assertTrue(login.call_args.kwargs["alt_host_keys"])
        self.assertEqual(login.call_args.kwargs["alt_key_file"], __file__)
