"""Parse read-only CLI snapshots. Never return raw CLI, prompts or credentials."""
import re

_HEX = r"[a-fA-F0-9]"
_MAC = re.compile(
    r"(?<![a-zA-Z0-9])(?:"
    + "|".join(fr"{_HEX}{{{n}}}(?:{sep}{_HEX}{{{n}}}){{{12//n-1}}}"
               for n, sep in ((2, ":"), (2, "-"), (4, r"\."), (4, "-"), (4, ":"), (12, "")))
    + r")(?![a-zA-Z0-9])"
)
# Canonical short names differ between platforms. Do not equate Gi1 with Gi2/1/1.
_NAMES = {
    "cisco": {
        "gi": ("gi", "gig", "ge", "gigabitethernet"),
        "te": ("te", "ten", "tengigabitethernet", "xg"),
        "fa": ("fa", "fastethernet"), "po": ("po", "port-channel", "portchannel", "ch"),
    },
    "huawei": {
        "GE": ("ge", "gi", "gigabitethernet"),
        "XGE": ("xge", "10ge", "xgigabitethernet", "tengigabitethernet"),
        "Eth": ("eth", "ethernet"), "Eth-Trunk": ("eth-trunk", "ethtrunk"),
        "25GE": ("25ge",), "40GE": ("40ge",), "100GE": ("100ge",),
    },
}
_ALIASES = {v: {a: key for key, names in d.items() for a in names} for v, d in _NAMES.items()}
_PORT = {
    v: re.compile(r"(?<![\w/.-])(" + "|".join(names) + r")[ \t]*(\d{1,4}(?:/\d{1,4}){0,3})(?![\w/.-])", re.I)
    for v, names in _ALIASES.items()
}
_ERROR = re.compile(
    r"(?im)^(?:\s*%\s*(?:invalid|error|unrecognized|ambiguous|incomplete|unknown|bad |authorization)"
    r"|\s*error:|\s*permission denied|\s*(?:-+\s*)?more\s*-+)"
)


def normalize_mac(value):
    """Fully validate commonly used formats before canonicalizing a MAC."""
    if not isinstance(value, str) or not _MAC.fullmatch(value.strip()):
        raise ValueError("Неверный формат MAC-адреса")
    digits = re.sub(r"[:.\-]", "", value.strip()).upper()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def normalize_port(vendor, name):
    if vendor in _PORT and isinstance(name, str):
        m = _PORT[vendor].fullmatch(name.strip())
        if m:
            return _ALIASES[vendor][m[1].lower()] + m[2]
    raise ValueError("Неизвестный интерфейс")


def _port(name):
    return dict(id=name, status="unknown", mode="unknown", vlan=None, description="",
                macs=[], neighbor="", speed="", explicit_access=False)


def _valid(number):
    return number if 1 <= number <= 4094 else None


def _vlans(config, table):
    """Use only the VLAN database and VLAN table, never trunk allow-lists."""
    values = set()
    for line in config.splitlines():
        m = re.fullmatch(r"vlan\s+(?:batch\s+)?([0-9,\s\-]+(?:to\s+[0-9,\s\-]+)*)", line.strip(), re.I)
        if not m:
            continue
        spec = re.sub(r"\s*(?:\bto\b|-)\s*", "-", m[1], flags=re.I)
        for word in re.split(r"[,\s]+", spec):
            pair = re.fullmatch(r"(\d{1,4})(?:-(\d{1,4}))?", word)
            if pair:
                first, last = int(pair[1]), int(pair[2] or pair[1])
                if _valid(first) and _valid(last):
                    values.update(range(first, last + 1))
    # Cisco "Vlan Name ...", VRP "VID Type Ports" and "VID Status Property ...".
    header = False
    if not _ERROR.search(table):
        for line in table.splitlines():
            if re.match(r"^\s*(?:vlan(?:\s+id)?|vid)\s+(?:name|type|status)\b", line, re.I):
                header = True
            m = re.match(r"^\s*(\d{1,4})\s+\S", line)
            if header and m and _valid(int(m[1])):
                values.add(int(m[1]))
    return values


def _config(vendor, config, get):
    """Only make an access interface eligible when its own stanza is unambiguous."""
    current = None
    seen = set()
    duplicate = False
    for raw in config.splitlines():
        line = raw.strip()
        lower = " ".join(line.lower().split())
        if lower.startswith("interface "):
            current = None
            try:
                name = normalize_port(vendor, line.split(maxsplit=1)[1])
            except ValueError:
                continue  # SVIs, loopbacks, management, range statements
            current = get(name)
            blocked = name in seen or name.startswith(("po", "Eth-Trunk"))
            if name in seen:
                duplicate = True
            seen.add(name)
            current["explicit_access"] = False
            modes, pvid = set(), set()
            continue
        if not line or current is None:
            continue
        if lower in ("#", "!", "exit", "end", "return"):
            current = None
            continue
        if lower == "shutdown":
            current["status"] = "disabled"
        elif lower.startswith(("description ", "port description ")):
            current["description"] = re.sub(r"^(?:port )?description +", "", line, flags=re.I)[:200]
        elif lower.startswith(("switchport mode ", "port link-type ")):
            mode = lower.removeprefix("switchport mode ").removeprefix("port link-type ")
            modes.add(mode)
        elif lower.startswith(("switchport trunk ", "port trunk ", "undo port trunk ")):
            modes.add("trunk")
        elif lower.startswith(("port hybrid ", "switchport general ")):
            modes.add("hybrid")
        elif lower.startswith(("channel-group ", "eth-trunk ", "port-channel ", "voice vlan ",
                               "switchport voice ", "port-security ", "port security ",
                               "undo port link-type", "no switchport", "undo portswitch",
                               "authentication-profile ", "dot1x ", "mac-authen ")):
            blocked = True
        match = re.fullmatch(r"(?:switchport (?:access|trunk native)|port (?:default|trunk pvid|hybrid pvid)) vlan (\d{1,4})", lower)
        if match:
            pvid.add(_valid(int(match[1])))
        elif lower.startswith(("switchport access ", "port default ", "switchport trunk native ", "port trunk pvid ")):
            blocked = True
            pvid.add(None)
        mode = next(iter(modes)) if len(modes) == 1 else "unknown"
        current["mode"] = mode if mode in ("access", "trunk", "hybrid") else "unknown"
        current["vlan"] = next(iter(pvid)) if len(pvid) == 1 else (1 if not pvid and mode == "access" else None)
        current["explicit_access"] = not blocked and mode == "access" and current["vlan"] is not None
    if current is not None:
        # A partial response may omit a trailing LAG assignment or changed VLAN.
        current["explicit_access"] = False
    return bool(seen) and not duplicate and not _ERROR.search(config)


def _cisco_switchports(table):
    """SG and IOS-style blocks can include VLANs for several *inactive* modes."""
    blocks = re.split(r"(?im)^[ \t]*(?:port|interface|name)[ \t]*:[ \t]*([^\r\n]*)", table)
    for label, body in zip(blocks[1::2], blocks[2::2]):
        try:
            name = normalize_port("cisco", label)
        except ValueError:
            continue
        modes = set()
        vids = {"any": set(), "access": set(), "trunk": set(), "hybrid": set()}
        for raw in body.splitlines():
            field, sep, value = " ".join(raw.lower().split()).partition(":")
            if not sep:
                continue
            field, value = field.strip(), value.strip()
            if field in ("port mode", "administrative mode", "operational mode", "switchport mode"):
                mode = re.match(r"(?:static )?(access|trunk|general|hybrid)\b", value)
                if mode:
                    modes.add("hybrid" if mode[1] == "general" else mode[1])
                elif value not in ("down", "notconnect", "--", "-"):
                    modes.add("unknown")
                continue
            if field in ("access mode vlan", "access vlan"):
                kind = "access"
            elif field in ("trunking native mode vlan", "trunking native vlan", "trunk native vlan"):
                kind = "trunk"
            elif field in ("general pvid", "general mode pvid"):
                kind = "hybrid"
            elif field in ("pvid", "native vlan") or re.fullmatch(r"ingress untagged vlan(?: *\( *native *\))?", field):
                kind = "any"
            else:
                continue
            n = re.match(r"(\d{1,4})(?=$|\s|\()", value)
            vids[kind].add(_valid(int(n[1])) if n else None)
        if modes or any(vids.values()):
            yield name, modes, vids


def _huawei_switchports(table):
    # Port, Link Type, PVID, Trunk VLAN List. Never infer a PVID from the last column.
    for raw in table.splitlines():
        line = raw.strip()
        port = _PORT["huawei"].match(line)
        if not port:
            continue
        row = re.match(r"\s+(access|trunk|hybrid)\s+(\S+)", line[port.end():], re.I)
        if row:
            pvid = _valid(int(row[2])) if re.fullmatch(r"\d{1,4}", row[2]) else None
            yield normalize_port("huawei", port[0]), {row[1].lower()}, {"any": {pvid}}


def _switchports(vendor, table, get, warnings):
    """Fill missing display values only. A discrepancy vetoes writes on that port."""
    rows = _cisco_switchports(table) if vendor == "cisco" else _huawei_switchports(table)
    conflicts = set()
    for name, modes, by_mode in rows:
        port = get(name)
        if port["mode"] != "unknown":
            modes.add(port["mode"])
        active = next(iter(modes)) if len(modes) == 1 else None
        vids = by_mode["any"] | by_mode.get(active, set())
        if port["vlan"] is not None:
            vids.add(port["vlan"])
        if len(modes) > 1 or "unknown" in modes:
            port["explicit_access"] = False
            conflicts.add(name)
            continue
        if active:
            port["mode"] = active
        if len(vids) > 1 or None in vids:
            port["explicit_access"] = False
            conflicts.add(name)
        elif vids:
            port["vlan"] = next(iter(vids))
    if conflicts:
        names = ", ".join(sorted(conflicts)[:8]) + ("…" if len(conflicts) > 8 else "")
        warnings.append(f"Не удалось подтвердить режим или VLAN на портах {names}. Изменения на них запрещены.")


def _status(vendor, table, get):
    count = 0
    for raw in table.splitlines():
        line = raw.strip()
        m = _PORT[vendor].match(line)
        if not m:
            continue
        name = normalize_port(vendor, m[0])
        rest = line[m.end():].strip().lower()
        # SG lists a placeholder for every unused aggregation slot. Do not
        # create ports from those rows. Keep real channels, even when down.
        if vendor == "cisco" and name.startswith("po") and re.fullmatch(r"(?:--\s+)*not present", rest):
            continue
        port = get(name)
        if vendor == "huawei":
            # PHY column, before protocol. *down means administratively down.
            state = re.match(r"(\*down|up|down|admin(?:istratively)?\s+down)\b", rest)
        else:
            # Back Pressure can be 'Disabled' even on an active interface.
            state = re.search(r"\b(admin(?:istratively)?[ -]+down|up|down|connected|notconnect|err-disabled)\b", rest)
            if not state:
                state = re.search(r"\b(disabled)\b", rest)
            speed = re.search(r"\b(?:full|half|auto)\s+(?:a-)?(\d+(?:\.\d+)?[mg]?)\b", rest)
            if speed:
                port["speed"] = speed[1].upper()
        if state:
            count += 1
            if port["status"] != "disabled":
                port["status"] = {"up": "up", "connected": "up", "down": "down",
                                  "notconnect": "down"}.get(state[1], "disabled")
    return count > 0 and not _ERROR.search(table)


def _macs(vendor, table, get):
    found, failed = False, False
    seen = set()
    for line in table.splitlines():
        mac = _MAC.search(line)
        if not mac:
            if _PORT[vendor].search(line):
                failed = True
            continue
        # CPU, routed entries and discard entries do not identify a physical port.
        if re.search(r"\b(?:cpu|router|drop|discard|blackhole|vlanif\d+)\b", line, re.I):
            continue
        # SG's own management MAC is on logical port 0. Unknown destinations
        # and dynamic entries with a missing port must still fail validation.
        if vendor == "cisco" and re.fullmatch(r"\s+0\s+self\s*", line[mac.end():], re.I):
            own_vlan = re.fullmatch(r"\s*(\d{1,4})\s+", line[:mac.start()])
            if own_vlan and _valid(int(own_vlan[1])):
                continue
        before = re.search(r"\b(\d{1,4})\s+$", line[:mac.start()])
        after = re.match(r"\s+(\d{1,4})(?=[/\s]|$)", line[mac.end():])
        vid = _valid(int((before or after)[1])) if before or after else None
        ports = list(_PORT[vendor].finditer(line[mac.end():]))
        if not vid or not ports:
            failed = True
            continue
        entry = dict(mac=normalize_mac(mac[0]), vlan=vid)
        for m in ports:
            port = get(normalize_port(vendor, m[0]))
            key = (port["id"], entry["mac"], vid)
            if key not in seen:
                port["macs"].append(entry)
                seen.add(key)
        found = True
    empty = re.search(r"(?i)\b(?:total[^\n]*?[:=]\s*0\b|no mac address(?:es)?\b)", table)
    return bool(found or empty) and not failed and not _ERROR.search(table)


def _sg_neighbors(table, get):
    """Read fixed-width SG LLDP rows, including wrapped Port ID and System Name."""
    header = re.search(
        r"(?im)^ *port +device +id +port +id +system +name +capabilities +ttl *\r?\n"
        r"( *-+(?: +-+){5} *)\r?$", table,
    )
    if not header:
        return None  # Another layout, use the generic parser.
    columns = [m.span() for m in re.finditer(r"-+", header[1])]
    failed = bool(_PORT["cisco"].search(table[:header.start()]))
    previous = None
    wrap_remote = wrap_name = False
    remaining = 0
    for raw in table[header.end():].splitlines():
        if not raw.strip():
            previous = None
            continue
        if (raw[:columns[0][0]].strip() or raw[columns[-1][1]:].strip()
                or any(raw[left[1]:right[0]].strip() for left, right in zip(columns, columns[1:]))):
            failed, previous = True, None
            continue
        local, device, remote, name, caps, ttl = (raw[a:b].strip() for a, b in columns)
        if not local and not device and not caps and not ttl and (remote or name):
            # A continuation is valid only after a full-width field. A remote
            # Port ID resembling giN must never create a new local interface.
            if not previous or (remote and not wrap_remote) or (name and not wrap_name):
                failed, previous = True, None
                continue
            previous["neighbor"] += name[:remaining]
            remaining = max(0, remaining - len(name))
        elif _PORT["cisco"].fullmatch(local) and device and remote and ttl.isdigit():
            previous = get(normalize_port("cisco", local))
            neighbor = name if name and name not in ("-", "--") else device
            previous["neighbor"] = ", ".join(filter(None, (previous["neighbor"], neighbor[:100])))
            remaining = max(0, 100 - len(neighbor))
        else:
            failed, previous = True, None
            continue
        wrap_remote = len(remote) == columns[2][1] - columns[2][0]
        wrap_name = len(name) == columns[3][1] - columns[3][0]
    return not failed and not _ERROR.search(table)


def _neighbors(vendor, table, get):
    if vendor == "cisco":
        result = _sg_neighbors(table, get)
        if result is not None:
            return result
    # Small Business and VRP both normally list the local port first. IOS can
    # list Device ID first. Never use a remote interface as the local one.
    device_first = False
    system_name = False
    known, failed = False, False
    for raw in table.splitlines():
        line = raw.strip()
        lower = line.lower()
        if re.match(r"(?:local\s+(?:int|port)|port\s+(?:device|chassis)|device\s+id\s+local)", lower):
            device_first = lower.startswith("device")
            system_name = bool(re.search(r"system\s+name", lower))
            known = True
            continue
        if not line or set(line) <= set("-= "):
            continue
        if re.search(r"(?i)\b(?:total[^\n]*?:\s*0\b|no (?:lldp )?neighbors?\b)", line):
            known = True
            continue
        m = _PORT[vendor].search(line) if device_first else _PORT[vendor].match(line)
        if m:
            rest = line[m.end():].split()
            neighbor = line[:m.start()].strip() if device_first else (rest[0] if rest else "")
            # Cisco SG: Port, Device ID, Port ID, System Name, Capabilities, TTL.
            if vendor == "cisco" and system_name and len(rest) >= 5 and rest[2] not in ("-", "--"):
                neighbor = rest[2]
            if not neighbor:
                failed = True
                neighbor = "LLDP"
            port = get(normalize_port(vendor, m[0]))
            port["neighbor"] = ", ".join(filter(None, (port["neighbor"], neighbor[:100])))
            known = True
        elif _PORT[vendor].search(line) or (known and not lower.startswith(("total ", "note:", "info:"))):
            failed = True
    return known and not failed and not _ERROR.search(table)


CONFIG_WARNING = "Не удалось полностью разобрать настройки интерфейсов."


def parse(vendor, outputs):
    """Combine tables by local port name. Unavailable data stays unknown."""
    if vendor not in _PORT:
        raise ValueError("Неизвестная платформа")
    ports, warnings = {}, []

    def get(name):
        if name not in ports:
            ports[name] = _port(name)
        return ports[name]

    config, status, mac, vlan, lldp = (outputs.get(k) or "" for k in ("config", "status", "mac", "vlan", "lldp"))
    vlans = _vlans(config, vlan)
    flags = {
        "config_ok": _config(vendor, config, get),
        "status_ok": _status(vendor, status, get),
        "mac_ok": _macs(vendor, mac, get),
        "vlan_ok": bool(vlans),
        "lldp_ok": _neighbors(vendor, lldp, get),
    }
    _switchports(vendor, outputs.get("switchport") or "", get, warnings)
    if flags["config_ok"] or vlans:
        vlans.add(1)
    for flag, msg in (
        ("config_ok", CONFIG_WARNING),
        ("status_ok", "Состояние портов недоступно."),
        ("mac_ok", "Таблица MAC-адресов недоступна или разобрана частично."),
        ("vlan_ok", "Не удалось определить список VLAN."),
        ("lldp_ok", "Сведения о соседях LLDP недоступны или неполны."),
    ):
        if not flags[flag]:
            warnings.append(msg)

    def order(p):
        return tuple(int(k) if k.isdigit() else k for k in re.split(r"(\d+)", p["id"]))

    return dict(ports=sorted(ports.values(), key=order), vlans=sorted(vlans), warnings=warnings, **flags)
