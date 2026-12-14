"""Loopback SNMPv2c over UDP. The agent accepts only GETBULK requests."""
from bisect import bisect_right
from contextlib import contextmanager
import socket
import threading
import unittest

from pyasn1.codec.ber import decoder, encoder
from pysnmp.proto.api import v2c

import snmpdriver
from sshdriver import DriverError


def fixture():
    # Independent numeric MIB columns. gi2 has ifIndex 102 and bridge port 12.
    mib = (1, 3, 6, 1, 2, 1)
    if_table = mib + (2, 2, 1)
    if_x = mib + (31, 1, 1, 1)
    bridge = mib + (17,)
    q_bridge = bridge + (7, 1)
    rows = {}
    for port in range(1, 51):
        i, b = 100 + port, 10 + port
        rows[if_table + (1, i)] = v2c.Integer(i)
        rows[if_table + (2, i)] = v2c.OctetString(f"GigabitEthernet{port}")
        rows[if_table + (3, i)] = v2c.Integer(6)
        rows[if_table + (7, i)] = v2c.Integer(1)
        rows[if_table + (8, i)] = v2c.Integer(1 if port == 2 else 2)
        rows[if_x + (1, i)] = v2c.OctetString(f"gi{port}")
        rows[if_x + (15, i)] = v2c.Gauge32(1000)
        rows[if_x + (18, i)] = v2c.OctetString(f"Desk {port}")
        rows[bridge + (1, 4, 1, 2, b)] = v2c.Integer(i)
        rows[q_bridge + (4, 5, 1, 1, b)] = v2c.Unsigned32(99 if port == 2 else 1)
    rows[q_bridge + (4, 2, 1, 3, 0, 1)] = v2c.Unsigned32(4)
    rows[q_bridge + (4, 2, 1, 3, 0, 99)] = v2c.Unsigned32(42)
    rows[q_bridge + (2, 2, 1, 2, 42, 2, 0, 0, 0, 0, 42)] = v2c.Integer(12)
    return rows


class FakeSNMP:
    community = "test-fixture-RO"

    def __init__(self):
        self.rows = fixture()
        self.keys = sorted(self.rows)
        self.stop = threading.Event()
        self.error = None

    def answer(self, data):
        msg, tail = decoder.decode(data, asn1Spec=v2c.Message())
        pdu = v2c.apiMessage.get_pdu(msg)
        if tail or v2c.apiMessage.get_version(msg) != 1 or not isinstance(pdu, v2c.GetBulkRequestPDU):
            raise AssertionError("Expected only SNMPv2c GETBULK")
        response = v2c.apiMessage.get_response(msg)
        reply = v2c.apiMessage.get_pdu(response)
        if v2c.apiMessage.get_community(msg).asOctets() != self.community.encode():
            v2c.apiPDU.set_error_status(reply, 16)  # authorizationError
        else:
            cursors = [tuple(oid) for oid, _ in v2c.apiBulkPDU.get_varbinds(pdu)]
            bindings = []
            # Short pages force the manager to continue each large column.
            for _ in range(min(8, int(v2c.apiBulkPDU.get_max_repetitions(pdu)))):
                for col, oid in enumerate(cursors):
                    i = bisect_right(self.keys, oid)
                    if i < len(self.keys):
                        cursors[col] = self.keys[i]
                        bindings.append((self.keys[i], self.rows[self.keys[i]]))
                    else:
                        bindings.append((oid, v2c.EndOfMibView("")))
            v2c.apiPDU.set_varbinds(reply, bindings)
        return encoder.encode(response)

    def serve(self, sock):
        sock.settimeout(0.1)
        while not self.stop.is_set():
            try:
                data, peer = sock.recvfrom(65535)
                sock.sendto(self.answer(data), peer)
            except TimeoutError:
                continue
            except Exception as exc:
                self.error = exc
                return

    @contextmanager
    def device(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            host, port = sock.getsockname()
            worker = threading.Thread(target=self.serve, args=(sock,), daemon=True)
            worker.start()
            try:
                yield dict(id="sw03", name="SW03", vendor="cisco", protocol="snmpv2c",
                           host=host, port=port, community=self.community)
            finally:
                self.stop.set()
                worker.join(2)
                if worker.is_alive():
                    raise AssertionError("Loopback SNMP agent did not stop")
                if self.error:
                    raise self.error


class SNMPWireTests(unittest.TestCase):
    def test_paginated_sg200(self):
        log = []
        with FakeSNMP().device() as device:
            result = snmpdriver.collect(device, diagnostics=lambda *args: log.append(args))
        self.assertNotIn(device["community"], str((log, result)))
        self.assertEqual(result["warnings"], [])
        self.assertEqual([p["id"] for p in result["ports"]], [f"gi{n}" for n in range(1, 51)])
        self.assertFalse(any(p["explicit_access"] for p in result["ports"]))
        port = result["ports"][1]
        self.assertEqual((port["status"], port["speed"], port["description"]), ("up", "1000", "Desk 2"))
        self.assertEqual(port["vlan"], 99)
        self.assertEqual(port["macs"], [{"mac": "02:00:00:00:00:2A", "vlan": 99}])
        self.assertEqual(result["ports"][-1]["status"], "down")

    def test_rejected_request_does_not_log_community(self):
        log = []
        with FakeSNMP().device() as device:
            device["community"] = "denied-test-value"
            with self.assertRaises(DriverError) as error:
                snmpdriver.collect(device, diagnostics=lambda *args: log.append(args))
        self.assertNotIn(device["community"], str((log, error.exception)))
