import unittest

from snmp_tables import build_snapshot


MAC = (2, 0, 0, 0, 170, 187)


def sample():
    # Physical port, ifIndex, bridge port, FDB ID and VID intentionally differ.
    return {
        "ifIndex": {(101,): 101, (102,): 102, (103,): 103, (104,): 104},
        "ifName": {(101,): b"gi10", (102,): b"gi2", (103,): b"Po1", (104,): b"Vlan99"},
        "ifType": {(101,): 6, (102,): 6, (103,): 161, (104,): 135},
        "ifOperStatus": {(101,): 2, (102,): 1},
        "ifAdminStatus": {(101,): 2, (102,): 1},
        "ifHighSpeed": {(102,): 1000},
        "ifAlias": {(102,): "Стол 2".encode()},
        "dot1dBasePortIfIndex": {(5,): 101, (12,): 102},
        "dot1qPvid": {(5,): 1, (12,): 99},
        "dot1qVlanFdbId": {(0, 99): 42, (0, 30): 50},
        "dot1qTpFdbPort": {(42, *MAC): 12, (50, *MAC): 12},
    }


class TableTests(unittest.TestCase):
    def test_independent_indices_and_read_only(self):
        data = build_snapshot(sample())
        self.assertEqual(data["warnings"], [])
        self.assertEqual(data["vlans"], [1, 30, 99])
        self.assertFalse(data["config_ok"])
        self.assertTrue(data["mac_ok"])
        a, b = data["ports"]
        self.assertEqual((a["id"], a["vlan"], a["speed"], a["status"]), ("gi2", 99, "1000", "up"))
        self.assertEqual((b["id"], b["vlan"], b["status"], b["macs"]), ("gi10", 1, "disabled", []))
        self.assertEqual(a["description"], "Стол 2")
        self.assertEqual(a["mode"], "unknown")
        self.assertFalse(a["explicit_access"])
        self.assertEqual(a["macs"], [{"mac": "02:00:00:00:AA:BB", "vlan": 99},
                                    {"mac": "02:00:00:00:AA:BB", "vlan": 30}])

    def test_shared_missing_and_unknown_fdb_do_not_assume_vlan(self):
        for mapping in ({}, {(0, 30): 42, (0, 99): 42}, {(0, 99): 5}):
            data = build_snapshot({**sample(), "dot1qVlanFdbId": mapping})
            a = data["ports"][0]
            self.assertEqual(a["vlan"], 99)
            self.assertEqual(a["macs"], [{"mac": "02:00:00:00:AA:BB", "vlan": None}])
            self.assertFalse(data["mac_ok"])
            self.assertTrue(data["warnings"])

    def test_classic_bridge_fallback_never_assumes_vlan(self):
        tables = sample()
        tables["dot1dTpFdbPort"] = {MAC: 5}
        self.assertFalse(build_snapshot(tables)["ports"][1]["macs"])
        del tables["dot1qTpFdbPort"]
        a, b = build_snapshot(tables)["ports"]
        self.assertEqual(a["macs"], [])
        self.assertEqual(b["macs"], [{"mac": "02:00:00:00:AA:BB", "vlan": None}])

    def test_missing_bridge_mapping_does_not_assume_ifindex(self):
        tables = sample()
        del tables["dot1dBasePortIfIndex"]
        tables["dot1qPvid"] = {(102,): 99}
        tables["dot1qTpFdbPort"] = {(42, *MAC): 102}
        data = build_snapshot(tables)
        self.assertTrue(data["warnings"])
        self.assertTrue(all(not p["macs"] and not p["vlan"] for p in data["ports"]))

    def test_missing_or_conflicting_pvid_preserves_learned_vlan(self):
        tables = sample()
        tables["dot1dBasePortIfIndex"][(22,)] = 102
        tables["dot1qPvid"][(22,)] = 30
        tables["dot1qPvid"][(5,)] = 4095
        data = build_snapshot(tables)
        self.assertFalse(data["vlan_ok"])
        self.assertTrue(all(p["vlan"] is None for p in data["ports"]))
        self.assertTrue(data["mac_ok"])

    def test_malformed_and_non_unicast_rows(self):
        tables = sample()
        tables["dot1qTpFdbPort"].update({
            (42, 0, 0, 0, 0, 0, 0): 12,
            (42, 1, 0, 0, 0, 0, 1): 12,
            (42, 2, 0, 0, 0, 0, 256): 12,
            (42, 2, 3): 12,
            (42, 2, 0, 0, 0, 0, 1): 0,
            (42, 2, 0, 0, 0, 0, 2): 101,
        })
        data = build_snapshot(tables)
        self.assertFalse(data["mac_ok"])
        self.assertEqual(len(data["ports"][0]["macs"]), 2)
        self.assertEqual(data["ports"][1]["macs"], [])

    def test_partial_interface_columns(self):
        data = build_snapshot({"ifName": {(2,): b"gi2", (3,): b"3", (4,): b"Po1"},
                               "ifDescr": {(1,): b"GigabitEthernet 1\x00"},
                               "ifType": {(3,): 6}, "ifOperStatus": {(1,): 2}})
        self.assertEqual({p["id"]: p["status"] for p in data["ports"]},
                         {"gi1": "down", "gi2": "unknown", "3": "unknown"})
        self.assertFalse(data["status_ok"])
        self.assertTrue(data["warnings"])

    def test_no_physical_or_ambiguous_names(self):
        for tables in ({}, {"ifName": {(1,): b"Vlan1", (2,): b"Po1"}},
                       {"ifName": {(1,): b"Gi1", (2,): b"GigabitEthernet1"}},
                       {"ifName": {(1,): b"gi1"}, "ifIndex": {(1,): 99}}):
            with self.assertRaisesRegex(ValueError, "IF-MIB"):
                build_snapshot(tables)
