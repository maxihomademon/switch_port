"""Small anonymized fixtures for Cisco Small Business and Huawei VRP."""
import unittest

from switchparse import normalize_mac, normalize_port, parse

CISCO = {
    "config": """
vlan database
vlan 10,30,50,99-100,113,150,220
exit
username test password encrypted OMITTED
interface vlan 150
 ip address 192.0.2.10 255.255.255.0
!
interface gigabitethernet2/1/1
 switchport mode access
 switchport access vlan 100
 description desk 1
!
interface gigabitethernet2/1/2
 switchport mode access
!
interface gigabitethernet2/1/25
 switchport trunk allowed vlan add 10,30,50,100,113,220
 switchport trunk native vlan 150
!
interface gigabitethernet2/1/49
 description gw01
 switchport trunk allowed vlan add 10,30,50,99-100,113,150,220
!
exit""",
    "status": """
Port      Type       Duplex Speed Neg     ctrl State Pressure Mode
gi2/1/1   1G-Copper  Full   1000  Enabled Off  Up    Disabled Off
gi2/1/2   1G-Copper  --     --    --      --   Down  --       --
gi2/1/25  1G-Copper  Full   100   Enabled Off  Up    Disabled Off
gi2/1/49  1G-Combo   Full   1000  Enabled Off  Up    Disabled Off
""",
    "mac": """
Vlan     Mac Address          Port     Type
100      00:11:22:33:44:55   gi2/1/1  dynamic
100      0011.2233.4455      DYNAMIC  Gi2/1/1
100      00:11:22:33:44:55   gi2/1/25 dynamic
 10      00:11:22:33:44:55   gi2/1/25 dynamic
100      00:11:22:33:44:66   gi2/1/25 dynamic
100      00:11:22:33:44:77   CPU      static
""",
    "vlan": """
Vlan  Name       Tagged Ports  UnTagged Ports  Created by
----  ---------  ------------  --------------  ----------
1     1          gi2/1/25      gi2/1/2         D
100   support    gi2/1/25      gi2/1/1         S
""",
    "lldp": """
Port     Device ID           Port ID    System Name    Capabilities TTL
-------- ------------------- ---------- -------------- ------------ ---
gi2/1/25 00:11:22:33:44:55   GE0/0/18   SW02           B,R          120
""",
}

HUAWEI = {
    "config": """
vlan batch 10 30 50 99 to 100 113 150 220
#
interface GigabitEthernet0/0/1
 port link-type access
#
interface GigabitEthernet0/0/4
 port link-type access
 port default vlan 99
#
interface GigabitEthernet0/0/18
 port link-type trunk
 port trunk pvid vlan 150
 undo port trunk allow-pass vlan 1
 port trunk allow-pass vlan 10 30 50 100 113 150 220
 port description switch
#
interface GigabitEthernet0/0/47
 port link-type trunk
 port trunk pvid vlan 100
 undo port trunk allow-pass vlan 1
#
interface XGigabitEthernet0/0/1
#
return""",
    "status": """
Interface                  PHY   Protocol   InUti  OutUti   inErrors  outErrors
GigabitEthernet0/0/1       *down down       0%     0%       0         0
GigabitEthernet0/0/4       up    up         0.1%   1%       0         0
GE0/0/18                   up    up         2%     8%       0         0
GE0/0/47                   down  down       0%     0%       0         0
XGE0/0/1                   down  down       0%     0%       0         0
Vlanif150                  up    up         --     --       0         0
""",
    "mac": """
MAC Address    VLAN/VSI/BD  Learned-From        Type
0011-2233-4455 99/-/-       GE0/0/4             dynamic
0011-2233-4466 100   -   -  GigabitEthernet0/0/18 dynamic
0011-2233-4477 50/-/-       Eth-Trunk1          dynamic
""",
    "vlan": """
VID Type   Ports
1   common UT:GE0/0/1(D)
99  common UT:GE0/0/4(U)
""",
    "lldp": """
Local Intf     Neighbor Dev          Neighbor Intf         Exptime(s)
GE0/0/18       SW01                  gi2/1/25              115
""",
}


class ParseTest(unittest.TestCase):
    def test_formats(self):
        for value in ("AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff", " aaBB.ccdd.eeFF ",
                      "aabb-ccdd-eeff", "aa-bb-cc-dd-ee-ff", "aabb:ccdd:eeff"):
            self.assertEqual(normalize_mac(value), "AA:BB:CC:DD:EE:FF")
        for value in ("aa-bb:cc-dd-ee-ff", "fffffffffff", "00112233445566",
                      "aabb-ccdd-eeff; reset", None, 123):
            with self.assertRaises(ValueError):
                normalize_mac(value)
        self.assertEqual(normalize_port("huawei", "GigabitEthernet 0/0/1"), "GE0/0/1")
        self.assertEqual(normalize_port("cisco", "Gi2/1/1"), "gi2/1/1")
        for value in ("Gi2/1/1.10", "Gi2/1/1\nshutdown", "Vlan1", "Gi2/1/10-20"):
            with self.assertRaises(ValueError):
                normalize_port("cisco", value)

    def test_cisco(self):
        snapshot = parse("cisco", CISCO)
        self.assertEqual(snapshot["warnings"], [])
        self.assertEqual(snapshot["vlans"], [1, 10, 30, 50, 99, 100, 113, 150, 220])
        self.assertNotIn("OMITTED", str(snapshot))
        a, b, uplink, gateway = snapshot["ports"]
        self.assertTrue(a["explicit_access"])
        self.assertEqual((a["id"], a["vlan"], a["description"]), ("gi2/1/1", 100, "desk 1"))
        self.assertEqual((a["status"], a["speed"]), ("up", "1000"))
        self.assertEqual(a["macs"], [{"mac": "00:11:22:33:44:55", "vlan": 100}])
        self.assertEqual((b["vlan"], b["status"]), (1, "down"))
        self.assertFalse(uplink["explicit_access"])
        self.assertEqual((uplink["mode"], uplink["vlan"], uplink["neighbor"]), ("trunk", 150, "SW02"))
        self.assertEqual(len(uplink["macs"]), 3)
        self.assertEqual((gateway["mode"], gateway["vlan"]), ("trunk", None))

    def test_huawei(self):
        snapshot = parse("huawei", HUAWEI)
        self.assertEqual(snapshot["warnings"], [])
        self.assertEqual(snapshot["vlans"], [1, 10, 30, 50, 99, 100, 113, 150, 220])
        ports = {p["id"]: p for p in snapshot["ports"]}
        self.assertEqual(len(ports), 6)
        self.assertEqual(ports["GE0/0/1"]["status"], "disabled")
        self.assertEqual(ports["GE0/0/4"]["macs"], [{"mac": "00:11:22:33:44:55", "vlan": 99}])
        self.assertTrue(ports["GE0/0/4"]["explicit_access"])
        uplink = ports["GE0/0/18"]
        self.assertEqual((uplink["neighbor"], uplink["description"]), ("SW01", "switch"))
        self.assertEqual((uplink["vlan"], uplink["macs"][0]["vlan"]), (150, 100))
        self.assertFalse(ports["Eth-Trunk1"]["explicit_access"])
        self.assertEqual(ports["GE0/0/47"]["vlan"], 100)
        self.assertEqual(ports["XGE0/0/1"]["mode"], "unknown")

    def test_read_only(self):
        for extra in ("channel-group 1 mode active", "switchport trunk native vlan 100",
                      "switchport access vlan invalid", "switchport mode trunk", "switchport voice vlan 50",
                      "switchport access vlan 200", "dot1x port-control auto"):
            config = f"interface gi2/1/1\n switchport mode access\n switchport access vlan 100\n {extra}\n!"
            self.assertFalse(parse("cisco", {"config": config})["ports"][0]["explicit_access"])
        for extra in (" eth-trunk 1\n#", " port hybrid pvid vlan 100\n#", ""):
            config = f"interface GE0/0/1\n port link-type access\n{extra}"
            self.assertFalse(parse("huawei", {"config": config})["ports"][0]["explicit_access"])

    def test_incomplete(self):
        for k in ("mac", "lldp", "status", "config"):
            for value in ("", "Error: Unrecognized command", "% Invalid input"):
                snapshot = parse("huawei", {**HUAWEI, k: value})
                self.assertFalse(snapshot[k + "_ok"])
                self.assertTrue(snapshot["warnings"])
        self.assertFalse(parse("cisco", {**CISCO, "mac": CISCO["mac"] + "77 0011.2233.4455 ???"})["mac_ok"])
        self.assertFalse(parse("cisco", {**CISCO, "lldp": CISCO["lldp"] + "?? SW2 test"})["lldp_ok"])
        self.assertTrue(parse("huawei", {"lldp": "Total neighbors: 0"})["lldp_ok"])
        self.assertTrue(parse("cisco", {"mac": "Total addresses: 0"})["mac_ok"])

    def test_vlan_sources(self):
        self.assertEqual(parse("cisco", {"vlan": CISCO["vlan"]})["vlans"], [1, 100])
        self.assertEqual(parse("huawei", {"vlan": HUAWEI["vlan"]})["vlans"], [1, 99])
        config = "interface gi2/1/1\n switchport trunk allowed vlan add 30,50,100\n!"
        data = parse("cisco", {"config": config})
        self.assertFalse(data["vlan_ok"])
        self.assertNotIn(100, data["vlans"])


if __name__ == "__main__":
    unittest.main()
