"""Private configuration in the Docker volume, never in the image."""
import base64
import hashlib
import hmac
import json
import os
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


def load():
    os.umask(0o077)
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not CONFIG.exists():
        return None
    cfg = json.loads(CONFIG.read_text())
    if not cfg["devices"] or not cfg["admin_hash"]:
        raise RuntimeError("Проверьте настройки панели.")
    for d in cfg["devices"]:
        path = DATA / (d["id"] + ".hosts")
        write_private(path, d["key"] + "\n")
        d["known_hosts"] = str(path.resolve())
    return cfg
