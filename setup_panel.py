"""Interactive provisioning. No password is passed on the command line."""
import base64
from getpass import getpass
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys

import paramiko
from sshdriver import disabled_algorithms

from settings import CONFIG, DATA, DEFAULTS, password_hash, write_private


def ask(label, default=""):
    return input(label + (f" [{default}]" if default else "") + ": ").strip() or str(default)


def yes(label, default=False):
    return ask(label + " (да/нет)", "да" if default else "нет").lower() in {"да", "д", "yes", "y"}


def required(label):
    while True:
        password = getpass(label + ": ")
        if password:
            return password


def pin(host, port, old, vendor, legacy):
    target = host if port == 22 else f"[{host}]:{port}"
    with socket.create_connection((host, port), timeout=10) as sock:
        with paramiko.Transport(sock, disabled_algorithms=disabled_algorithms(vendor, legacy)) as ssh:
            ssh.start_client(timeout=15)
            key = ssh.get_remote_server_key()
            fp = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            line = f"{target} {key.get_name()} {key.get_base64()}"
    if old == line:
        print("Сохранённый ключ совпадает.")
        return line
    if old:
        print("ВНИМАНИЕ! Ключ или адрес изменился.")
    print(f"{target}  {key.get_name()}  SHA256:{fp}")
    if not yes("Отпечаток сверен через доверенный канал и совпадает?"):
        raise ValueError("Ключ не подтверждён.")
    return line


def ports(vendor, prev):
    print("Только проверенные клиентские порты через запятую. Пример формата:",
          "gi2/1/1,gi2/1/38" if vendor == "cisco" else "GE0/0/4,GE0/0/9")
    print("Для режима чтения введите минус.")
    while True:
        value = ask("Порты для смены VLAN", ",".join(prev) or "-")
        if value == "-":
            return []
        parts = [p.strip() for p in value.split(",")]
        pattern = r"gi(?:\d+/\d+/)?\d+" if vendor == "cisco" else r"GE\d+/\d+/\d+"
        if all(re.fullmatch(pattern, p) for p in parts):
            return sorted(set(parts))
        print("Проверьте регистр и полные имена портов.")


def configure():
    os.umask(0o077)
    DATA.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    print("Portline • рабочий режим. Логин панели — admin. Ctrl+C отменяет настройку.")
    if not cfg or yes("Сменить пароль панели?"):
        while True:
            pwd = required("Новый пароль панели, минимум 12 символов")
            if len(pwd) >= 12 and pwd == getpass("Повторите пароль: "):
                cfg["admin_hash"] = password_hash(pwd)
                break
            print("Пароли должны совпадать, длина от 12 символов.")
    result = []
    for ident, name, vendor, _ in DEFAULTS:
        d = next((v for v in cfg.get("devices", []) if v["id"] == ident), {})
        print(f"\n{name} • {vendor.upper()}", d.get("host", ""))
        if d and not yes("Изменить настройки этого коммутатора?"):
            result.append(d)
            continue
        if not yes("Использовать коммутатор?", True):
            continue
        if not d or yes("Изменить адрес, ключ или данные SSH?"):
            host = str(ipaddress.IPv4Address(ask("IP", d.get("host", ""))))
            port = int(ask("Порт SSH", d.get("port", 22)))
            if not 1 <= port <= 65535:
                raise ValueError("Некорректный порт SSH.")
            legacy = vendor == "cisco" and yes("Разрешить устаревшие group1-sha1 и ssh-dss для этого Cisco?", d.get("legacy", False))
            key = pin(host, port, d.get("key"), vendor, legacy)
            username = ask("Логин SSH", d.get("username", ""))
            if not username:
                raise ValueError("Нужен логин SSH.")
            d.update(id=ident, name=name, vendor=vendor, host=host, port=port, legacy=legacy,
                     username=username, password=required("Пароль SSH"), key=key,
                     secret=getpass("Пароль enable (Enter, если не нужен): ") if vendor == "cisco" else "")
        d["writable"] = ports(vendor, d.get("writable", []))
        d["save"] = bool(d["writable"]) and yes("Сохранять ВСЮ текущую конфигурацию после каждой смены VLAN?", d.get("save", False))
        result.append(d)
    if not result or len({(d["host"], d["port"]) for d in result}) != len(result):
        raise ValueError("Нужен хотя бы один коммутатор. Адреса и порты SSH не должны повторяться.")
    cfg["devices"] = result
    write_private(CONFIG, json.dumps(cfg, indent=2))
    print("Готово. Запустите docker compose up -d --force-recreate")


if __name__ == "__main__":
    if not sys.stdin.isatty():
        sys.exit("Запустите мастер в интерактивном терминале.")
    try:
        configure()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Настройка отменена.")
    except (OSError, ValueError, paramiko.SSHException) as exc:
        sys.exit(f"Настройки не сохранены. {exc}")
