"""Confirm SSH keys before starting, or export the previous JSON to a private file."""
import base64
import hashlib
import json
import logging
import os
import socket
import sys

import paramiko

import settings
import snmpdriver
from sshdriver import DriverError, collect, disabled_algorithms, negotiation_error

logging.getLogger("portline.enrollment").setLevel(logging.CRITICAL)


def describe(d):
    if d.get("protocol") == "snmpv2c":
        print(f'{d["name"]} ({d["host"]}:{d["port"]}/UDP) · SNMPv2c · только чтение', flush=True)
        return
    target = settings.host_target(d)
    print(f'{d["name"]} ({target}) · {d["vendor"]} · {d["id"].upper()}_LEGACY={int(d["legacy"])}', flush=True)


def handshake(d):
    """Get the server key without ever sending a username or password."""
    disabled = disabled_algorithms(d["vendor"], d["legacy"])
    try:
        with socket.create_connection((d["host"], d["port"]), timeout=10) as sock:
            with paramiko.Transport(sock, disabled_algorithms=disabled) as ssh:
                # The CLI presents a concise per-switch error instead of Paramiko's raw stack trace.
                ssh.set_log_channel("portline.enrollment")
                ssh.start_client(timeout=15)
                key = ssh.get_remote_server_key()
    except paramiko.ssh_exception.IncompatiblePeer as exc:
        raise settings.EnrollmentError(negotiation_error(d, exc)) from None
    except TimeoutError:
        raise settings.EnrollmentError("Истекло время ожидания SSH.") from None
    except ConnectionRefusedError:
        raise settings.EnrollmentError("Подключение к порту SSH отклонено.") from None
    except (EOFError, OSError, paramiko.SSHException, ValueError):
        raise settings.EnrollmentError("Сеанс SSH не установлен. Проверьте сеть, адрес и порт SSH.") from None
    fp = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    print(f"  SSH · {key.get_name()} · SHA256:{fp}", flush=True)
    return f"{settings.host_target(d)} {key.get_name()} {key.get_base64()}"


def pin(d, old):
    describe(d)
    target = settings.host_target(d)
    if old.startswith(target+" "):
        return settings.trusted_line(d, old.split(" ", 1)[1])
    if old:
        print("Адрес изменился. Проверьте новый ключ.")
    line = handshake(d)
    try:
        reply = input("Отпечаток сверен через доверенный канал и совпадает? (да/нет) ")
    except EOFError:
        reply = ""
    if reply.strip().lower() not in ("да", "yes", "y", "д"):
        raise settings.EnrollmentError("Ключ SSH не подтверждён. Опрос отключён.")
    return line


def check():
    """Probe only configured endpoints. Never save a key or authenticate."""
    failures = 0
    for d in settings.parse_env(os.environ)["devices"]:
        describe(d)
        if d["protocol"] == "snmpv2c":
            # "check" must not transmit secrets, including the SNMP community.
            if d.get("setup_error"):
                print("  Ошибка · " + d["setup_error"])
                failures += 1
            else:
                print(f'  Проверка SSH пропущена. Для опроса выполните ./start.sh diagnose {d["id"].upper()}')
            continue
        try:
            line = handshake(d)
            expected = (settings.trusted_line(d, d["public_key"])
                        if d["public_key"] else settings.cached_key(d))
            if not expected or not expected.startswith(settings.host_target(d) + " "):
                print("  SSH согласован. Для подтверждения ключа запустите ./start.sh.")
            elif expected != line:
                raise settings.EnrollmentError("ВНИМАНИЕ! Ключ отличается от сохранённого. Сверьте отпечаток.")
            else:
                print("  SSH согласован, ключ совпадает.")
        except (settings.EnrollmentError, ValueError) as exc:
            print(f"  Ошибка · {exc}")
            failures += 1
    print(f"Проверка SSH завершена без входа по паролю. Ошибок: {failures}.")
    return int(bool(failures))


def diagnose(names):
    """Run one read-only poll per selected switch after enrollment, without raw CLI output."""
    cfg = settings.load()
    if not cfg:
        raise ValueError("Для диагностики нужен рабочий режим.")
    selected = {name.lower() for name in names}
    if selected - {d["id"] for d in cfg["devices"]}:
        raise ValueError("Укажите идентификаторы коммутаторов из SWITCHES.")
    failed = False

    def report(command, result):
        print(f"  {command} · {result}", flush=True)

    for d in cfg["devices"]:
        if selected and d["id"] not in selected:
            continue
        describe(d)
        if d.get("setup_error"):
            report("SNMP" if d.get("protocol") == "snmpv2c" else "SSH", d["setup_error"])
            failed = True
            continue
        try:
            fetch = snmpdriver.collect if d.get("protocol") == "snmpv2c" else collect
            snapshot = fetch(d, diagnostics=report)
        except DriverError as exc:
            report("Ошибка", str(exc))
            failed = True
            continue
        ports = snapshot["ports"]
        print(f'  Портов: {len(ports)}, с VLAN: {sum(p["vlan"] is not None for p in ports)}, '
              f'записей MAC: {sum(len(p["macs"]) for p in ports)}.')
        for warning in snapshot["warnings"]:
            report("Предупреждение", warning)
    return int(failed)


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
        elif sys.argv[1:2] == ["diagnose"]:
            sys.exit(diagnose(sys.argv[2:]))
        elif sys.argv[1:] == ["check"]:
            sys.exit(check())
        elif not sys.argv[1:]:
            cfg = settings.load(enroll=pin)
            if not cfg:
                sys.exit("Для настройки укажите рабочий режим.")
            ready = sum(not d.get("setup_error") for d in cfg["devices"])
            print(f'К опросу готовы {ready} из {len(cfg["devices"])}. Панель продолжит запуск.')
        else:
            sys.exit("Неизвестный параметр.")
    except (KeyboardInterrupt, EOFError):
        sys.exit("Настройка прервана. Запустите bash start.sh в терминале.")
    except (OSError, ValueError, paramiko.SSHException) as exc:
        sys.exit(f"Проверьте .env и доступ к оборудованию. {exc}")
