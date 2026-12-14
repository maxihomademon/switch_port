"""Confirm SSH keys before starting, or export the previous JSON to a private file."""
import base64
import hashlib
import json
import socket
import sys

import paramiko

import settings
from sshdriver import disabled_algorithms


def pin(d, old):
    target = settings.host_target(d)
    if old.startswith(target+" "):
        return settings.trusted_line(d, old.split(" ", 1)[1])
    with socket.create_connection((d["host"], d["port"]), timeout=10) as sock:
        with paramiko.Transport(sock, disabled_algorithms=disabled_algorithms(d["vendor"],d["legacy"])) as ssh:
            ssh.start_client(timeout=15)
            key = ssh.get_remote_server_key()
            fp = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            line = f"{target} {key.get_name()} {key.get_base64()}"
    if old:
        print("Адрес изменился. Проверьте новый ключ.")
    print(f'{d["name"]}  {target}  {key.get_name()}  SHA256:{fp}')
    if input("Отпечаток сверен через доверенный канал и совпадает? (да/нет) ").strip().lower() not in ("да","yes"):
        raise ValueError("Ключ не подтверждён.")
    return line


def migrate(old):
    devices = old["devices"]
    result = {
        "ADMIN_PASSWORD":"", "ADMIN_HASH":old["admin_hash"], "BIND_IP":"127.0.0.1",
        "PANEL_PORT":"3000", "SECURE_COOKIE":"0", "POLL_SECONDS":"90", "STALE_SECONDS":"240",
        "SWITCHES":",".join(d["id"].upper() for d in devices),
        "VLAN_LABELS":",".join(f"{n}:{label}" for n,label in settings.LABELS.items()),
        "ALLOWED_VLANS":",".join(map(str,sorted(settings.TARGETS))),
    }
    for d in devices:
        prefix = d["id"].upper() + "_"
        host, key = d["key"].split(" ", 1)
        if host != settings.host_target(d):
            raise ValueError("Сохранённый ключ не соответствует адресу.")
        settings.trusted_line(d, key)
        for name in ("name","vendor","host","port","username","password","secret"):
            result[prefix+name.upper()] = str(d.get(name,""))
        result[prefix+"HOST_KEY"] = key
        result[prefix+"WRITABLE"] = ",".join(d.get("writable",[]))
        for name in ("legacy","save"):
            result[prefix+name.upper()] = "1" if d.get(name) else "0"
    settings.parse_env(result)
    lines = []
    for key, value in result.items():
        if "\n" in value or "\r" in value or value.endswith("\\"):
            raise ValueError(f"{key}: перенесите значение вручную.")
        quoted = value.replace("'", "\\'")
        lines.append(f"{key}='{quoted}'")
    return "\n".join(lines)+"\n"


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["migrate"]:
            if sys.stdout.isatty():
                sys.exit("Для переноса запустите bash start.sh migrate.")
            if not settings.CONFIG.is_file():
                sys.exit("Нет старого /data/settings.json. Проверьте имя проекта и том Docker.")
            sys.stdout.write(migrate(json.loads(settings.CONFIG.read_text())))
        elif not sys.argv[1:]:
            cfg = settings.load(enroll=pin)
            if not cfg:
                sys.exit("Для настройки укажите рабочий режим.")
            print(f'Настройки проверены. Коммутаторов: {len(cfg["devices"])}.')
        else:
            sys.exit("Неизвестный параметр.")
    except (KeyboardInterrupt, EOFError):
        sys.exit("Настройка прервана. Запустите bash start.sh в терминале.")
    except (OSError, ValueError, paramiko.SSHException) as exc:
        sys.exit(f"Проверьте .env и доступ по SSH. {exc}")
