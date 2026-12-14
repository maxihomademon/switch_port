"""Join Cisco SG200 read-only SNMP columns by their actual MIB indices."""
from collections import defaultdict
import re

from switchparse import normalize_port


OIDS = {
    "ifIndex": "1.3.6.1.2.1.2.2.1.1",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifType": "1.3.6.1.2.1.2.2.1.3",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "dot1dBasePortIfIndex": "1.3.6.1.2.1.17.1.4.1.2",
    "dot1qPvid": "1.3.6.1.2.1.17.7.1.4.5.1.1",
    "dot1qVlanFdbId": "1.3.6.1.2.1.17.7.1.4.2.1.3",
    "dot1qTpFdbPort": "1.3.6.1.2.1.17.7.1.2.2.1.2",
    "dot1dTpFdbPort": "1.3.6.1.2.1.17.4.3.1.2",
}


def _text(value):
    if not isinstance(value, bytes):
        return ""
    return " ".join(value[:800].decode("utf-8", "replace").replace("\x00", "").split())[:200]


def _physical_name(name, descr, kind):
    if kind is not None and kind not in (6, 62, 69, 117):
        return None  # Exclude VLAN, LAG, loopback and other virtual interfaces.
    for label in (name, descr):
        try:
            port = normalize_port("cisco", label)
        except ValueError:
            continue
        return port if port.startswith(("gi", "fa", "te")) else None
    # Some SG models expose only a short label. Keep it as reported and
    # require an Ethernet ifType, never guess a front-panel number from ifIndex.
    if kind is not None:
        for label in (name, descr):
            if re.fullmatch(r"(?:g|e|eth|ethernet|port)? *\d{1,4}(?:/\d{1,4}){0,3}", label, re.I):
                return label.lower().replace(" ", "")
    return None


def _interfaces(tables, warnings):
    ports, names, duplicates = {}, set(), set()
    indices = tables.get("ifName", {}).keys() | tables.get("ifDescr", {}).keys()
    for key in indices:
        if len(key) != 1 or key[0] <= 0:
            continue
        index = key[0]

        def at(column):
            return tables.get(column, {}).get(key)

        name = _physical_name(_text(at("ifName")), _text(at("ifDescr")), at("ifType"))
        if not name or at("ifIndex") not in (None, index):
            continue
        if name in names:
            duplicates.add(name)
            continue
        names.add(name)
        status = {1: "up", 2: "down", 7: "down"}.get(at("ifOperStatus"), "unknown")
        if at("ifAdminStatus") == 2:
            status = "disabled"
        speed = at("ifHighSpeed")
        ports[index] = dict(id=name, status=status, mode="unknown", vlan=None,
                            speed=str(speed) if isinstance(speed, int) and speed > 0 else "",
                            description=_text(at("ifAlias")), neighbor="", macs=[], explicit_access=False)
    if duplicates:
        warnings.append("SNMP вернул повторяющиеся имена интерфейсов. Такие порты пропущены.")
        ports = {i: p for i, p in ports.items() if p["id"] not in duplicates}
    if not ports:
        raise ValueError("SNMP не вернул распознаваемые физические порты. Проверьте доступ к IF-MIB.")
    return ports


def _vlan(value):
    return value if isinstance(value, int) and 1 <= value <= 4094 else None


def _macs(tables, bridge, fdb_vlans, warnings):
    # A bridge port number is not an ifIndex. An FDB ID is not a VLAN number.
    tagged = tables.get("dot1qTpFdbPort", {})
    entries = tagged or tables.get("dot1dTpFdbPort", {})
    seen = set()
    incomplete = False
    for suffix, number in entries.items():
        if len(suffix) != (7 if tagged else 6) or any(b > 255 or b < 0 for b in suffix[-6:]):
            incomplete = True
            continue
        address = bytes(suffix[-6:])
        if number == 0 or address[0] & 1 or not any(address):
            continue  # Unassociated, multicast or invalid address.
        port = bridge.get(number)
        if not port:
            incomplete = True
            continue
        vids = fdb_vlans.get(suffix[0], set()) if tagged else set()
        vid = next(iter(vids)) if len(vids) == 1 else None
        key = (port["id"], address, vid)
        if key not in seen:
            seen.add(key)
            port["macs"].append(dict(mac=address.hex(":").upper(), vlan=vid))
    if not seen:
        warnings.append("По SNMP не получены MAC-адреса физических портов.")
    elif incomplete:
        warnings.append("Часть записей MAC не удалось сопоставить с физическими портами.")
    unknown = any(vid is None for _, _, vid in seen)
    if unknown:
        warnings.append("Для некоторых MAC-адресов VLAN неизвестен. PVID порта показан отдельно.")
    return bool(seen) and not incomplete and not unknown


def build_snapshot(tables):
    """Consume {column: {OID suffix tuple: integer or bytes}}. No write eligibility."""
    warnings = []
    ports = _interfaces(tables, warnings)
    bridge = {key[0]: ports[index] for key, index in tables.get("dot1dBasePortIfIndex", {}).items()
              if len(key) == 1 and key[0] > 0 and index in ports}
    pvids = defaultdict(set)
    for number, port in bridge.items():
        pvids[port["id"]].add(_vlan(tables.get("dot1qPvid", {}).get((number,))))
    for port in ports.values():
        values = pvids[port["id"]]
        if len(values) == 1:
            port["vlan"] = next(iter(values))
    status_ok = all(p["status"] != "unknown" for p in ports.values())
    vlan_ok = all(p["vlan"] is not None for p in ports.values())
    if not status_ok:
        warnings.append("SNMP не вернул состояние части портов.")
    if not bridge:
        warnings.append("Нет соответствия номеров портов и интерфейсов. Проверьте доступ к BRIDGE-MIB.")
    elif not vlan_ok:
        warnings.append("Не все PVID доступны. Проверьте доступ к Q-BRIDGE-MIB.")

    fdb_vlans = defaultdict(set)
    vlans = {p["vlan"] for p in ports.values() if p["vlan"] is not None}
    for key, fdb in tables.get("dot1qVlanFdbId", {}).items():
        if len(key) == 2:  # dot1qVlanTimeMark, dot1qVlanIndex
            vid = _vlan(key[1])
            fdb_vlans[fdb].add(vid)
            if vid:
                vlans.add(vid)
    mac_ok = _macs(tables, bridge, fdb_vlans, warnings)

    def order(port):
        return tuple(int(k) if k.isdigit() else k for k in re.split(r"(\d+)", port["id"]))

    return dict(ports=sorted(ports.values(), key=order), vlans=sorted(vlans), warnings=warnings,
                status_ok=status_ok, vlan_ok=vlan_ok, mac_ok=mac_ok, config_ok=False, lldp_ok=False)
