"""Synthetic Cisco Small Business rows with fixed-width and stacked port names."""
import unittest

from switchparse import parse


LLDP = """System capability legend:
B - Bridge; R - Router; H - Host

  Port        Device ID        Port ID       System Name    Capabilities  TTL
--------- ----------------- ------------- ----------------- ------------ -----
"""


def row(local="", chassis="", remote="", name="", caps="", ttl=""):
    return f"{local:9} {chassis:17} {remote:13} {name:17} {caps:12} {ttl:5}".rstrip() + "\n"


class SmbTableTests(unittest.TestCase):
    def test_skip_only_absent_channel_slots(self):
        rows = [f"gi2/1/{n} 1G-Copper -- -- -- -- Down -- --" for n in range(1, 51)]
        rows += [f"Po{n} -- -- -- -- -- Not Present" for n in range(1, 33)]
        result = parse("cisco", {"status": "\n".join(rows)})
        self.assertEqual(len(result["ports"]), 50)
        self.assertTrue(result["status_ok"])
        result = parse("cisco", {
            "status": "Po1 -- -- -- -- -- Not Present\nPo2 -- -- -- -- -- Down\nPo3 LAG Full 1000 On Off Up",
            "mac": "12 02:00:00:00:00:01 Po1 dynamic",
        })
        self.assertEqual([(p["id"], p["status"]) for p in result["ports"]],
                         [("po1", "unknown"), ("po2", "down"), ("po3", "up")])
        self.assertTrue(all(not p["explicit_access"] for p in result["ports"]))

    def test_switch_own_mac_is_not_an_endpoint(self):
        rows = "Vlan Mac Address Port Type\n10 02:00:00:00:00:01 gi2/1/1 dynamic\n"
        result = parse("cisco", {"mac": rows + "  1    02:00:00:00:00:02     0     self  "})
        self.assertTrue(result["mac_ok"])
        self.assertEqual(len(result["ports"]), 1)
        self.assertEqual(result["ports"][0]["macs"], [{"mac": "02:00:00:00:00:01", "vlan": 10}])
        for tail in ("0 dynamic", "1 self", "0 self extra", "missing"):
            with self.subTest(tail=tail):
                data = parse("cisco", {"mac": rows + f"1 02:00:00:00:00:02 {tail}"})
                self.assertFalse(data["mac_ok"])

    def test_multiline_neighbors_only_use_the_local_port(self):
        rows = LLDP + row("gi2/1/1", "02:00:00:00:00:01", "02:00:00:00:0", "", "H", "180")
        rows += row(remote="0:02")
        rows += row("gi2/1/2", "02:00:00:00:00:02", "remote-switch", "office-switch-001", "B", "120")
        rows += row(remote="gi12", name=".example")
        rows += row("gi2/1/2", "02:00:00:00:00:03", "gi39", "second", "B", "98")
        data = parse("cisco", {"lldp": rows})
        self.assertTrue(data["lldp_ok"])
        self.assertEqual([(p["id"], p["neighbor"]) for p in data["ports"]],
                         [("gi2/1/1", "02:00:00:00:00:01"),
                          ("gi2/1/2", "office-switch-001.example, second")])

    def test_ambiguous_neighbors_are_not_silently_discarded(self):
        good = row("gi2/1/1", "02:00:00:00:00:01", "gi1", "switch", "B", "120")
        for extra in (row(name="orphan") + good, good + row(remote="gi28"),
                      good + row(name="unexpected"), good + "??? extra", good + row(local="gi2/1/2"),
                      good + row("other", "host", "gi9", "test", "H", "100")):
            with self.subTest(row=extra):
                data = parse("cisco", {"lldp": LLDP + extra})
                self.assertFalse(data["lldp_ok"])
                self.assertEqual([p["id"] for p in data["ports"]], ["gi2/1/1"])
