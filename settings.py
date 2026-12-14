"""Validate the Compose .env before contacting any switch."""
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from pathlib import Path

DATA = Path(os.environ.get("PANEL_DATA", "data"))
CONFIG = DATA / "settings.json"
LABELS = {10: "testers", 30: "office", 50: "voip", 99: "local", 100: "support", 113: "dev", 150: "mgmt", 220: "guest"}
TARGETS = set(LABELS) - {150}
DEFAULTS = [
    ("sw01", "SW01", "cisco", "192.0.2.1"),
    ("huawei", "HUAWEI", "huawei", "192.0.2.2"),
    ("sw03", "SW03", "cisco", "192.0.2.3"),
]


def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=2, maxmem=67108864)
    return salt + "$" + base64.b64encode(digest).decode()


def matches(password, stored):
    return hmac.compare_digest(stored, password_hash(password, stored.split("$")[0]))


def write_private(path, content):
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as file:
        os.chmod(tmp, 0o600)
        file.write(content)
        file.flush()
        os.fsync(file.fileno())
    tmp.replace(path)


CYCLE, STALE = 90, 240


def parse_env(env):
    def field(name, default=""):
        value = env.get(name, default)
        if not value.strip() or any(ch in value for ch in "\r\n\0"):
            raise ValueError(f"{name}: требуется непустое значение в одну строку.")
        return value

    def flag(name):
        value = env.get(name, "0")
        if value not in ("0", "1"):
            raise ValueError(f"{name}: укажите 0 или 1.")
        return value == "1"

    def number(name, default, low, high):
        value = env.get(name, str(default))
        if not re.fullmatch(r"[0-9]{1,6}", value) or not low <= int(value) <= high:
            raise ValueError(f"{name}: укажите число от {low} до {high}.")
        return int(value)

    def split(value):
        return [v.strip() for v in value.split(",")] if value.strip() else []

    cycle = number("POLL_SECONDS", 90, 15, 86400)
    stale = number("STALE_SECONDS", max(240, cycle * 2), cycle + 1, 604800)
    flag("SECURE_COOKIE")
    labels = {}
    for entry in split(field("VLAN_LABELS")):
        vid, sep, label = entry.partition(":")
        if not (sep and label.strip() and re.fullmatch(r"[1-9][0-9]{0,3}", vid)
                and int(vid) <= 4094 and int(vid) not in labels):
            raise ValueError("VLAN_LABELS: нужны уникальные пары номер:название.")
        labels[int(vid)] = label.strip()
    targets = set()
    for vid in split(env.get("ALLOWED_VLANS", "")):
        if not re.fullmatch(r"[1-9][0-9]{0,3}", vid) or int(vid) not in labels or int(vid) in (1, 150):
            raise ValueError("ALLOWED_VLANS: проверьте VLAN_LABELS и исключите VLAN 1 и 150.")
        targets.add(int(vid))

    devices = []
    for prefix in split(field("SWITCHES")):
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,28}", prefix):
            raise ValueError("SWITCHES: идентификатор должен начинаться с A–Z, далее A–Z, 0–9 или _.")
        key = prefix + "_"
        vendor = field(key+"VENDOR").lower()
        if vendor not in ("cisco", "huawei"):
            raise ValueError(key+"VENDOR: укажите cisco или huawei.")
        protocol = field(key+"PROTOCOL", "ssh").lower()
        if protocol not in ("ssh", "snmpv2c") or (protocol == "snmpv2c" and vendor != "cisco"):
            raise ValueError(key+"PROTOCOL: укажите ssh или для Cisco snmpv2c.")
        try:
            host = str(ipaddress.IPv4Address(field(key+"HOST")))
        except ValueError:
            raise ValueError(key+"HOST: нужен IPv4-адрес.") from None
        d = dict(id=prefix.lower(), name=field(key+"NAME", prefix).strip(),
                 host=host, vendor=vendor, protocol=protocol)
        if protocol == "snmpv2c":
            # Never reuse the SSH password, TCP port or permission to write.
            community = env.get(key+"SNMP_COMMUNITY", "")
            d.update(port=number(key+"SNMP_PORT",161,1,65535), community=community,
                     writable=[], save=False)
            if not community.strip() or not re.fullmatch(r"[ -~]{1,64}", community):
                d["setup_error"] = key+"SNMP_COMMUNITY: укажите строку доступа в .env (1–64 печатных символа ASCII)."
        else:
            legacy = flag(key+"LEGACY")
            if legacy and vendor != "cisco":
                raise ValueError(key+"LEGACY: поддерживается только для Cisco.")
            writable = split(env.get(key+"WRITABLE", ""))
            pattern = r"gi(?:[0-9]{1,3}/[0-9]{1,3}/)?[0-9]{1,3}" if vendor == "cisco" else r"GE[0-9]{1,3}/[0-9]{1,3}/[0-9]{1,3}"
            if any(not re.fullmatch(pattern, p) for p in writable):
                raise ValueError(key+"WRITABLE: проверьте формат имён клиентских портов.")
            d.update(port=number(key+"PORT",22,1,65535),
                     username=field(key+"USERNAME"), password=field(key+"PASSWORD"),
                     secret=env.get(key+"SECRET", ""), legacy=legacy, writable=writable,
                     save=flag(key+"SAVE"), public_key=env.get(key+"HOST_KEY", "").strip())
        if any((d["host"], d["port"]) == (other["host"], other["port"]) or
               d["id"] == other["id"] or d["name"] == other["name"] for other in devices):
            raise ValueError("Повторяются идентификаторы, имена либо адреса с портом.")
        devices.append(d)
    password, digest = env.get("ADMIN_PASSWORD",""), env.get("ADMIN_HASH","")
    if password and not digest and 12 <= len(password) <= 512 and password.strip():
        digest = password_hash(password)
    elif password or not re.fullmatch(r"[a-f0-9]{32}\$[A-Za-z0-9+/]{86}==", digest):
        raise ValueError("Задайте ADMIN_PASSWORD (12–512 символов) или один мигрированный ADMIN_HASH.")
    return dict(devices=devices, admin_hash=digest, labels=labels, targets=targets,
                cycle=cycle, stale=stale)


def host_target(d):
    return d["host"] if d["port"] == 22 else f'[{d["host"]}]:{d["port"]}'


def trusted_line(d, value):
    import paramiko
    try:
        algorithm, data = value.split()
        raw = base64.b64decode(data, validate=True)
        key = paramiko.PKey.from_type_string(algorithm, raw)
        if key.get_name() != algorithm or key.asbytes() != raw:
            raise ValueError
        return f"{host_target(d)} {algorithm} {data}"
    except Exception:
        raise ValueError(d["id"].upper()+"_HOST_KEY: нужен проверенный публичный ключ в формате 'алгоритм base64'.") from None


class EnrollmentError(Exception):
    """A safe, per-device message. Never put driver output or credentials here."""


def key_file(d):
    return DATA / (d["id"] + ".hosts")


def cached_key(d):
    path = key_file(d)
    return path.read_text().strip() if path.exists() else ""


def prepare_key(d, enroll):
    """Only enable polling after a key has been explicitly trusted for this endpoint."""
    path = key_file(d)
    target = host_target(d)
    pending = path.with_suffix(".pending")
    stamp = f'{target} {d["vendor"]} {int(d["legacy"])}\n'
    public_key = d.pop("public_key")
    try:
        if public_key:
            line = trusted_line(d, public_key)
        else:
            old = cached_key(d)
            if enroll:
                line = enroll(d, old)
            elif old.startswith(target+" "):
                line = trusted_line(d, old.split(" ", 1)[1])
            else:
                message = "Ключ SSH не подтверждён."
                if pending.exists():
                    saved = pending.read_text()
                    if saved.startswith(stamp):
                        message = saved[len(stamp):]
                raise EnrollmentError(message)
        if not line.startswith(target+" "):
            raise EnrollmentError("Адрес ключа SSH отличается от адреса устройства.")
        if line != cached_key(d):
            write_private(path, line+"\n")
        d["known_hosts"] = str(path.resolve())
        if pending.exists():
            pending.unlink()
    except (EnrollmentError, ValueError) as exc:
        # Only expose messages from EnrollmentError or trusted_line, never raw SSH exceptions.
        if enroll:
            write_private(pending, stamp+str(exc))
        d["setup_error"] = f"{exc} Проверьте .env и повторите ./start.sh."


def load(enroll=None):
    global CYCLE, STALE, LABELS, TARGETS
    os.umask(0o077)
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.environ.get("PORTLINE_MODE") == "demo":
        return None
    if os.environ.get("PORTLINE_MODE", "live") != "live":
        raise ValueError("Неизвестный режим панели.")
    cfg = parse_env(os.environ)
    for d in cfg["devices"]:
        if d["protocol"] == "snmpv2c":
            if enroll:
                status = d.get("setup_error", "SNMPv2c · только чтение")
                print(f'{d["name"]} ({d["host"]}:{d["port"]}/UDP) · {status}', flush=True)
            continue
        prepare_key(d, enroll)
        if enroll:
            status = d.get("setup_error", "Ключ SSH сохранён или уже подтверждён.")
            print(f'{d["name"]} ({host_target(d)}) · {status}', flush=True)
    CYCLE, STALE = cfg["cycle"], cfg["stale"]
    LABELS, TARGETS = cfg["labels"], cfg["targets"]
    return cfg
