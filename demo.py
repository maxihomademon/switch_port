"""Synthetic, in-memory Ethernet tables. No SSH connections."""
import random
from settings import DEFAULTS, LABELS

PORTS = [
    [100]*8 + [1]*8 + [99]*8 + [30]*6 + [50]*6 + [99]*4 + [10]*4 + [113]*2 + [150]*2,
    [50]*10 + [30]*8 + [113]*10 + [99]*8 + [10]*6 + [220]*2 + [150]*4,
    [113]*12 + [99]*8 + [100]*4 + [30]*8 + [50]*6 + [10]*6 + [220]*2 + [150]*2,
]
TRUNKS = [{47,48}, {45,46,47,48}, {47,48}]
DESCRIPTIONS = {100:"Поддержка", 30:"Офис", 10:"Тестирование", 50:"IP-телефон", 99:"Бухгалтерия",
                113:"Разработка", 220:"Гостевая сеть", 1:"Рабочее место"}


def sample():
    devices, tables = [], {}
    for idx, (ident,name,vendor,host) in enumerate(DEFAULTS):
        rng = random.Random(351 + idx)
        ports = []
        prefix = ["gi2/1/","GE0/0/","gi1/1/"][idx]
        for n, vid in enumerate(PORTS[idx], 1):
            trunk = n in TRUNKS[idx]
            state = "up" if (n in (1,2,3,38) or trunk or rng.random() < [.62,.73,.47][idx]) else "down"
            if n in [7,11,14,34,41][idx::3]:
                state = "disabled"
            label = (DESCRIPTIONS.get(vid, "") + f" · {n:02}") if state == "up" else ""
            if trunk:
                label = "Магистраль"
            if idx == 0 and n == 38:
                label = "printer_demo"
            addr = rng.choice(["D4:5D:64","BC:24:11","3C:52:82","A4:BB:6D","F8:32:E4"]) + f":{rng.randrange(256):02X}:{idx+1:02X}:{n:02X}"
            ports.append(dict(id=prefix+str(n), status=state, mode="trunk" if trunk else "access",
                              vlan=vid, description=label if trunk or label.startswith("printer") else "", sample_note=label if not trunk else "", explicit_access=not trunk,
                              neighbor="gw01" if trunk else "", speed="1000" if state=="up" else "",
                              macs=[] if trunk or state!="up" else [dict(mac=addr, vlan=vid)]))
        devices.append(dict(id=ident,name=name,vendor=vendor,host=host,
                            writable=[p["id"] for p in ports if p["explicit_access"]],save=False))
        tables[ident] = dict(ports=ports,vlans=[1,*LABELS],warnings=[],config_ok=True,
                             mac_ok=True,lldp_ok=True,status_ok=True,vlan_ok=True)
    mirror(tables)
    return devices, tables


def mirror(tables):
    for dest in tables.values():
        dest["ports"][-1]["macs"] = [dict(m) for source in tables.values() if source is not dest
            for port in source["ports"] if port["mode"] == "access" for m in port["macs"]
            if m["vlan"] != 1 and not (dest is tables["huawei"] and m["vlan"] == 220)]
