"""One strict SSH connection per poll or change. No automatic retries or rollback."""
import re
import time

import paramiko
from collections.abc import Callable
from contextlib import contextmanager, suppress
from pathlib import Path

from netmiko.cisco.cisco_s300 import CiscoS300SSH
from netmiko.exceptions import NetmikoAuthenticationException, ReadTimeout
from netmiko.huawei.huawei import HuaweiSSH

import switchparse


class DriverError(RuntimeError):
    """Only these fixed messages, never terminal output, may reach the UI."""


class AuthError(DriverError):
    """Pause background authentication until the operator checks credentials."""


def disabled_algorithms(vendor: str, legacy: bool = False) -> dict[str, list[str]]:
    """Constrain Paramiko 3.5 per connection, including first-time key pinning."""
    blocked = {
        "kex": ["diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1"],
        "keys": ["ssh-rsa"],
        "pubkeys": ["ssh-rsa", "ssh-dss"],
        "ciphers": ["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc"],
        "macs": ["hmac-md5", "hmac-md5-96", "hmac-sha1-96"],
    }
    # Match the user's two OpenSSH '+' exceptions, never system-wide.
    # DSA, when enabled, is for the pinned server key only.
    if not (vendor == "cisco" and legacy is True):
        blocked["kex"].append("diffie-hellman-group1-sha1")
        blocked["keys"].append("ssh-dss")
    return blocked


def negotiation_error(device, exc):
    """Return a short explanation for the failing SSH phase, without driver logs."""
    reason = str(exc).lower()
    option = device.get("id", "switch").upper() + "_LEGACY"
    if "kex" in reason:
        message = "Нет общего алгоритма обмена ключами SSH (KEX)."
    elif "host key" in reason or "hostkey" in reason:
        message = "Нет общего алгоритма ключа сервера SSH."
    elif "cipher" in reason:
        return "Нет общего шифра SSH. Проверьте поддерживаемые шифры и версию прошивки."
    elif "mac" in reason:
        return "Нет общего алгоритма контроля целостности SSH (MAC)."
    else:
        return "Не удалось согласовать параметры SSH. Проверьте версию прошивки."
    if device["vendor"] == "cisco" and not device.get("legacy"):
        return f"{message} Если этому Cisco нужны group1-sha1 и ssh-dss, задайте {option}=1 в .env."
    if device.get("legacy"):
        return f"{message} Уже задано {option}=1. Проверьте адрес, порт и поддержку SSH на устройстве."
    return message + " Проверьте настройки SSH на устройстве."


class _Huawei(HuaweiSSH):
    """Use the initial VRP prompt; never agree to a configuration change on login."""

    def special_login_handler(self, delay_factor=1.0):
        self.ansi_escape_codes = True
        prompt = r"^[ \t]*<[^<>\r\n]+>[ \t]*\r?$"
        choice = r"(?:\[|\()\s*y\s*/\s*n\s*(?:\]|\))"
        new_password = r"(?:enter|input|confirm|repeat)\s+(?:the |your )?(?:new |old |current )?password\s*:"
        enter = r"press\s+(?:the\s+)?(?:<enter>|enter|return)\s+(?:key\s+)?to continue"
        try:
            declined = pressed = False
            for _ in range(3):
                text = self.read_until_pattern(
                    pattern=rf"(?:{prompt}|{choice}|{new_password}|{enter})",
                    re_flags=re.M | re.I, read_timeout=20,
                )
                match = re.search(prompt, text, re.M)
                if match:
                    self.base_prompt = match[0].strip()[1:-1]
                    return
                if re.search(new_password, text, re.I):
                    raise AuthError("Huawei требует смены или повторного ввода пароля. Проверьте вход вручную.")
                if not pressed and re.search(enter, text, re.I):
                    self.write_channel(self.RETURN)
                    pressed = True
                    continue
                optional = re.search(r"password[^\r\n]{0,180}?change now\s*\?", text, re.I)
                if (not declined and optional and re.search(choice, text, re.I)
                        and not re.search(r"configuration|\bsave\b", text, re.I)):
                    self.write_channel("N" + self.RETURN)
                    declined = True
                    continue
                raise DriverError("Huawei ожидает интерактивного подтверждения при входе. Проверьте вход вручную по SSH.")
            raise DriverError("Huawei повторяет запрос при входе. Проверьте вход вручную по SSH.")
        except ReadTimeout:
            self.paramiko_cleanup()
            raise DriverError("Huawei принял вход, но не прислал приглашение <имя> за 20 с. Проверьте запросы после входа.") from None
        except Exception:
            self.paramiko_cleanup()
            raise

    def _try_session_preparation(self, force_data=True):
        # BaseConnection normally writes a blank line and rediscovers the prompt.
        # We have already consumed the first prompt and know its exact value.
        super()._try_session_preparation(force_data=False)

    def session_preparation(self):
        try:
            # VRP can suppress the command echo. Wait for the prompt only.
            self.send_command("screen-length 0 temporary", cmd_verify=False,
                              expect_string=_exec_prompt(self, "huawei"), read_timeout=15)
        except ReadTimeout:
            raise DriverError("Huawei открыл CLI, но нет ответа после «screen-length 0 temporary». Проверьте права VTY.") from None
        except (OSError, EOFError):
            raise DriverError("Huawei закрыл CLI во время подготовки терминала. Проверьте доступ VTY.") from None


_READ = {
    "cisco": {
        "status": "show interfaces status",
        "mac": "show mac address-table",
        "vlan": "show vlan",
        "lldp": "show lldp neighbors",
        "switchport": "show interfaces switchport",
        "config": "show running-config",
    },
    "huawei": {
        "status": "display interface brief",
        "mac": "display mac-address",
        "vlan": "display vlan",
        "lldp": "display lldp neighbor brief",
        "switchport": "display port vlan",
        "config": "display current-configuration",
    },
}

_ERROR = re.compile(
    r"(?im)^[ \t]*(?:%|error\b|failed\b|(?:unrecognized|invalid|unknown|ambiguous|incomplete) "
    r"(?:input|command|parameter)|permission denied|access denied|authorization failed)"
)


def _connect(device):
    if device.get("protocol", "ssh") != "ssh":
        raise DriverError("SSH для этого коммутатора отключён.")
    try:
        vendor = device["vendor"]
        if vendor not in _READ:
            raise DriverError("Неизвестный тип коммутатора.")
        hosts = Path(device["known_hosts"])
        if not hosts.is_absolute() or not hosts.is_file():
            raise DriverError("Файл известных ключей SSH (known_hosts) недоступен.")
        driver = CiscoS300SSH if vendor == "cisco" else _Huawei
        return driver(
            device_type="cisco_s300" if vendor == "cisco" else "huawei",
            host=device["host"], port=device["port"],
            username=device["username"], password=device["password"],
            secret=device.get("secret") or "",
            ssh_strict=True, system_host_keys=False,
            alt_host_keys=True, alt_key_file=str(hosts),
            allow_agent=False, use_keys=False,
            disabled_algorithms=disabled_algorithms(vendor, device.get("legacy", False)),
            conn_timeout=15, auth_timeout=20, banner_timeout=20,
        )
    except DriverError:
        raise
    except NetmikoAuthenticationException:
        raise AuthError("SSH отклонил учётные данные. Проверьте имя пользователя и пароль.") from None
    except Exception as exc:
        # Netmiko wraps host verification and negotiation errors as timeouts.
        text = str(exc).lower()
        if "incompatible" in text or "no acceptable" in text:
            raise DriverError(negotiation_error(device, exc)) from None
        if "known_hosts" in text or "host key for" in text or "hostkey" in text:
            raise DriverError("SSH не подтвердил ключ устройства. Сверьте его с known_hosts.") from None
        cause = exc
        for _ in range(5):
            if not (cause.__cause__ or cause.__context__):
                break
            cause = cause.__cause__ or cause.__context__
        if isinstance(cause, paramiko.ssh_exception.NoValidConnectionsError):
            raise DriverError("Не удалось подключиться к TCP-порту SSH. Проверьте адрес, порт и службу SSH.") from None
        if isinstance(exc, ReadTimeout):
            raise DriverError("SSH подключён, но истекло время ожидания приглашения CLI. Проверьте вход вручную.") from None
        if isinstance(exc, (paramiko.ChannelException, EOFError)) or "channel" in text or "pty" in text:
            raise DriverError("SSH-канал закрыт при запросе терминала. Проверьте доступ к CLI и свободные линии VTY.") from None
        if "banner" in text:
            raise DriverError("Не получено приветствие сервера SSH. Проверьте службу и порт.") from None
        if "tcp connection" in text or "timed out" in text:
            raise DriverError("Нет ответа на подключение к TCP-порту SSH. Проверьте доступ из Docker.") from None
        kind = re.sub(r"[^a-zA-Z0-9_]", "", type(exc).__name__)[:50]
        raise DriverError(f"Ошибка при открытии SSH-сеанса ({kind}). Проверьте вход вручную с тем же логином.") from None


@contextmanager
def _session(device):
    connection = _connect(device)
    try:
        if device["vendor"] == "cisco" and device.get("secret"):
            try:
                connection.enable()
            except Exception:
                raise AuthError("Cisco не предоставил права enable. Проверьте пароль и уровень доступа.") from None
        yield connection
    finally:
        with suppress(Exception):
            connection.disconnect()


def _exec_prompt(connection, vendor):
    base = re.escape(connection.base_prompt.strip())
    ending = rf"{base}[>#]" if vendor == "cisco" else rf"<{base}>"
    return rf"(?m)^[ \t]*{ending}[ \t]*\r?$"


# Only advance known page separators in the fixed set of read-only commands.
_PAGE = re.compile(
    r"(?im)^[ \t]*(?:-{2,}[ \t]*more[ \t]*-{2,}|"
    r"more\s*:\s*<space>\s*,\s*quit\s*:\s*q(?:\s+or\s+ctrl\+z)?"
    r"(?:\s*,\s*one line\s*:\s*<(?:return|enter)>)?)"
    r"[ \t\r\n\x08]*\Z"
)
_QUESTION = re.compile(r"(?i)[\[(]\s*y\s*/\s*n\s*[\])][ \t:?.]*\Z")


def _read_table(connection, vendor, command):
    """Read up to a complete CLI prompt. Never use a partial table as a configuration."""
    if command not in _READ[vendor].values():
        raise DriverError("Команда не входит в список команд просмотра.")
    prompt = re.compile(_exec_prompt(connection, vendor))
    limit = connection.read_timeout_override or (90 if command == _READ[vendor]["config"] else 60)
    start = last = time.monotonic()
    pages, page, total = [], "", 0
    connection.write_channel(connection.normalize_cmd(command))
    while time.monotonic() - start < limit:
        chunk = connection.read_channel()
        if not chunk:
            if time.monotonic() - last >= 15:
                break
            time.sleep(.025)
            continue
        last = time.monotonic()
        total += len(chunk)
        if total > 8_000_000 or len(pages) >= 500:
            raise DriverError(f"Превышен лимит вывода «{command}».")
        if pages and not page:
            chunk = chunk.lstrip("\x08 \t\r\n")
        page += chunk
        tail = page[-1024:]
        end = prompt.search(tail)
        if end and not tail[end.end():].strip():
            pages.append(page[:len(page) - len(tail) + end.start()])
            text = "\n".join(pages).replace("\x08", "")
            return connection.strip_command(command, text)
        more = _PAGE.search(tail)
        if more:
            pages.append(page[:len(page) - len(tail) + more.start()])
            page = ""
            connection.write_channel(" ")
        elif _QUESTION.search(tail):
            raise DriverError(f"«{command}» требует подтверждения. Панель не отвечает на такие запросы.")
    raise DriverError(f"Нет полного ответа на «{command}». Проверьте приглашение CLI, права и постраничный вывод.")


def _read(connection, vendor, *, strict=False, diagnostics=None, read_only=False):
    outputs, warnings = {}, []
    # S300 session preparation can leave the prompt after the "terminal datadump" echo.
    try:
        connection.clear_buffer(delay_factor=1)
    except Exception:
        raise DriverError("CLI закрылся до начала опроса. Проверьте права на интерактивный вход.") from None
    # Poll the operational tables first. Recheck the MAC last before any write.
    order = ("status", "vlan", "lldp", "switchport", "config", "mac") if strict else tuple(_READ[vendor])
    skipped = False
    for key in order:
        command = _READ[vendor][key]
        if key == "config" and read_only and outputs.get("switchport"):
            # Avoid requesting sensitive running configuration on read-only deployments
            # when the switchport table covers all listed interfaces.
            partial = switchparse.parse(vendor, outputs)
            listed = [p for p in partial["ports"] if p["status"] != "unknown"]
            if listed and all(p["mode"] != "unknown" and p["vlan"] for p in listed):
                skipped = True
                if diagnostics:
                    diagnostics(command, "пропущена, данные портов получены в режиме чтения")
                continue
        try:
            text = _read_table(connection, vendor, command)
        except Exception as exc:
            detail = str(exc) if isinstance(exc, DriverError) else f"Сеанс прерван при чтении «{command}»."
            if diagnostics:
                diagnostics(command, detail)
            # Do not send further commands into an unknown prompt or pager.
            with suppress(Exception):
                connection.paramiko_cleanup()
            if strict:
                raise DriverError(detail) from None
            warnings.append(detail + " Показаны доступные данные. Смена VLAN заблокирована.")
            break
        rejected = bool(_ERROR.search(text))
        outputs[key] = "" if rejected else text
        if diagnostics:
            diagnostics(command, "команда отклонена" if rejected else f"строк: {len(text.splitlines())}")
        if rejected and key != "switchport":
            warnings.append(f"Коммутатор отклонил «{command}». Проверьте доступность команды и права.")
    try:
        snapshot = switchparse.parse(vendor, outputs)
    except Exception:
        raise DriverError("Не удалось разобрать ответ коммутатора. Проверьте формат команд просмотра.") from None
    if not snapshot.get("ports"):
        raise DriverError(warnings[0] if warnings else "Не получен список портов. Проверьте права на чтение и тип коммутатора.")
    if skipped:
        snapshot["warnings"] = [s for s in snapshot["warnings"] if s != switchparse.CONFIG_WARNING]
    snapshot["warnings"] = warnings + snapshot["warnings"]
    return snapshot


def collect(device: dict, diagnostics=None) -> dict:
    with _session(device) as connection:
        if diagnostics:
            diagnostics("SSH", "вход выполнен, CLI готов")
        return _read(connection, device["vendor"], diagnostics=diagnostics, read_only=not device.get("writable"))


def commands(device: dict, port_id: str, vlan: int) -> list[str]:
    """Generate the complete configuration preview from typed, bounded inputs."""
    if device.get("protocol", "ssh") != "ssh":
        raise DriverError("Смена VLAN через SNMP запрещена.")
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise DriverError("Недопустимый номер VLAN.")
    vendor = device["vendor"]
    if isinstance(port_id, str) and vendor == "cisco" and re.fullmatch(r"gi(?:[0-9]{1,3}/[0-9]{1,3}/)?[0-9]{1,3}", port_id):
        plan = ["configure terminal", f"interface gigabitethernet{port_id[2:]}",
                f"switchport access vlan {vlan}", "end"]
        save_cmd = "write memory"
    elif isinstance(port_id, str) and vendor == "huawei" and re.fullmatch(r"GE[0-9]{1,3}/[0-9]{1,3}/[0-9]{1,3}", port_id):
        plan = ["system-view", f"interface GigabitEthernet{port_id[2:]}",
                f"port default vlan {vlan}", "return"]
        save_cmd = "save"
    else:
        raise DriverError("Для этого интерфейса изменение VLAN не поддерживается.")
    if device.get("save") is True:
        plan.append(save_cmd)
    return plan


def _access_port(snapshot, port_id):
    matches = [p for p in snapshot["ports"] if p["id"] == port_id]
    if len(matches) == 1 and snapshot.get("config_ok"):
        port = matches[0]
        if port.get("explicit_access") and port.get("mode") == "access":
            return port
    return None


def _select(connection, vendor, port_id, plan):
    # Do not send the VLAN command unless the switch entered interface view.
    base = re.escape(connection.base_prompt)
    if vendor == "cisco":
        config_prompt = rf"(?im)^{base}\(config\)#\s*$"
        prompt = rf"(?im)^{base}\(config-if\)#\s*$"
    else:
        config_prompt = rf"(?im)^[ \t]*\[{base}\]\s*$"
        prompt = rf"(?im)^[ \t]*\[{base}-(?:GigabitEthernet|GE){re.escape(port_id[2:])}\]\s*$"
    try:
        for cmd, expected in ((plan[0], config_prompt), (plan[1], prompt)):
            text = connection.send_command(cmd, expect_string=expected, strip_prompt=False, cmd_verify=vendor == "cisco")
            if _ERROR.search(text) or not re.search(expected, text):
                raise ValueError
        return prompt
    except Exception:
        raise DriverError("Коммутатор не подтвердил выбор порта. Команда смены VLAN не отправлена.") from None


def _save(connection, vendor, command):
    # Only confirm an explicit Y/N challenge to the fixed, user-previewed command.
    challenge = r"(?i:[(\[]\s*y\s*/\s*n\s*[)\]])"
    prompt = _exec_prompt(connection, vendor)
    try:
        text = connection.send_command(
            command, expect_string=prompt + "|" + challenge, strip_prompt=False, read_timeout=100
        )
        if re.search(challenge, text) and not _ERROR.search(text) and not re.search(prompt, text):
            text += connection.send_command(
                "Y", expect_string=prompt, strip_prompt=False, strip_command=False,
                cmd_verify=False, read_timeout=100,
            )
        failure = re.search(r"(?i)\b(?:fail(?:ed|ure)?|unsuccessfully|not (?:be )?saved|not successful)\b", text)
        success = re.search(r"(?i)\bcopy succeeded\b|\bsave(?:d)?(?: the configuration)? successfully\b|\[ok\]", text)
        if _ERROR.search(text) or failure or not success:
            raise ValueError
    except Exception:
        raise DriverError("VLAN изменён и проверен, но сохранение при перезагрузке не подтверждено. "
                          "Проверьте конфигурацию вручную.") from None


def change(device: dict, port_id: str, vlan: int, validate: Callable[[dict], None]) -> dict:
    """Revalidate, apply once, and read back in the same authenticated session."""
    plan = commands(device, port_id, vlan)
    vendor = device["vendor"]
    with _session(device) as connection:
        before = _read(connection, vendor, strict=True)
        validate(before)  # Caller enforces authorization, port policy, MAC and expected old VLAN.
        port = _access_port(before, port_id)
        if (not port or port.get("status") != "up" or not port.get("vlan")
                or not all(before.get(k) for k in ("vlan_ok", "status_ok", "mac_ok", "lldp_ok"))
                or vlan not in before.get("vlans", []) or vlan == port["vlan"]):
            raise DriverError("Не подтверждены активный access-порт и целевой VLAN. Обновите данные.")
        prompt = _select(connection, vendor, port_id, plan)
        try:
            text = connection.send_command(plan[2], expect_string=prompt, strip_prompt=False, cmd_verify=vendor == "cisco")
            connection.send_command(plan[3], expect_string=_exec_prompt(connection, vendor), cmd_verify=vendor == "cisco")
            if _ERROR.search(text):
                raise ValueError
            after = _read(connection, vendor, strict=True)
            current = _access_port(after, port_id)
            if not current or current.get("vlan") != vlan:
                raise ValueError
        except Exception:
            raise DriverError("Команда отправлена, но смена VLAN не подтверждена. "
                              "Проверьте порт вручную перед повторной попыткой.") from None
        if len(plan) == 5:
            _save(connection, vendor, plan[4])
        return after
