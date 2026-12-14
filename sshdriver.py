"""One strict SSH connection per poll or change. No automatic retries or rollback."""
import re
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
    def special_login_handler(self, delay_factor=1.0):
        # Netmiko 4.8's default handler can answer Y to prompts that save
        # configuration. An interactive login needs an operator, even for polls.
        try:
            text = self.read_until_pattern(
                pattern=r"(?:^<[^<>\r\n]+>[ \t]*$|Change now|Please choose|\[y/n\])",
                re_flags=re.M | re.I,
                read_timeout=12,
            )
            if not re.search(r"^<[^<>\r\n]+>[ \t]*$", text, re.M):
                raise DriverError("Huawei требует подтверждения при входе. Проверьте вход вручную по SSH.")
        except Exception:
            self.paramiko_cleanup()
            raise


# Collect the MAC table last so changes are checked against recent data.
_READ = {
    "cisco": {
        "vlan": "show vlan",
        "lldp": "show lldp neighbors",
        "status": "show interfaces status",
        "config": "show running-config",
        "mac": "show mac address-table",
    },
    "huawei": {
        "vlan": "display vlan",
        "lldp": "display lldp neighbor brief",
        "status": "display interface brief",
        "config": "display current-configuration",
        "mac": "display mac-address",
    },
}

_ERROR = re.compile(
    r"(?im)^[ \t]*(?:%|error\b|failed\b|(?:unrecognized|invalid|unknown|ambiguous|incomplete) "
    r"(?:input|command|parameter)|permission denied|access denied|authorization failed)"
)


def _connect(device):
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
            conn_timeout=8, auth_timeout=12, banner_timeout=12,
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
        raise DriverError("Не удалось открыть сеанс SSH. Проверьте адрес, порт и доступность устройства.") from None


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
    base = re.escape(connection.base_prompt)
    return rf"(?m)^{base}[>#]\s*$" if vendor == "cisco" else rf"(?m)^<{base}>\s*$"


def _read(connection, vendor):
    outputs = {}
    command = "SSH"
    try:
        prompt = _exec_prompt(connection, vendor)
        for key, command in _READ[vendor].items():
            text = connection.send_command(command, expect_string=prompt, read_timeout=30)
            outputs[key] = "" if _ERROR.search(text) else text
    except ReadTimeout:
        raise DriverError(f"Нет полного ответа на «{command}». Проверьте права и постраничный вывод.") from None
    except Exception:
        raise DriverError(f"Ошибка SSH при чтении «{command}».") from None
    try:
        snapshot = switchparse.parse(vendor, outputs)
    except Exception:
        raise DriverError("Не удалось разобрать ответ коммутатора. Проверьте формат команд просмотра.") from None
    if not snapshot.get("ports"):
        raise DriverError("Не получен список портов. Проверьте права на чтение и тип коммутатора.")
    return snapshot


def collect(device: dict) -> dict:
    with _session(device) as connection:
        return _read(connection, device["vendor"])


def commands(device: dict, port_id: str, vlan: int) -> list[str]:
    """Generate the complete configuration preview from typed, bounded inputs."""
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
        config_prompt = rf"(?im)^\[{base}\]\s*$"
        prompt = rf"(?im)^\[{base}-(?:GigabitEthernet|GE){re.escape(port_id[2:])}\]\s*$"
    try:
        for cmd, expected in ((plan[0], config_prompt), (plan[1], prompt)):
            text = connection.send_command(cmd, expect_string=expected, strip_prompt=False)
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
        before = _read(connection, vendor)
        validate(before)  # Caller enforces authorization, port policy, MAC and expected old VLAN.
        port = _access_port(before, port_id)
        if (not port or port.get("status") != "up" or not port.get("vlan")
                or not all(before.get(k) for k in ("vlan_ok", "status_ok", "mac_ok", "lldp_ok"))
                or vlan not in before.get("vlans", []) or vlan == port["vlan"]):
            raise DriverError("Не подтверждены активный access-порт и целевой VLAN. Обновите данные.")
        prompt = _select(connection, vendor, port_id, plan)
        try:
            text = connection.send_command(plan[2], expect_string=prompt, strip_prompt=False)
            connection.send_command(plan[3], expect_string=_exec_prompt(connection, vendor))
            if _ERROR.search(text):
                raise ValueError
            after = _read(connection, vendor)
            current = _access_port(after, port_id)
            if not current or current.get("vlan") != vlan:
                raise ValueError
        except Exception:
            raise DriverError("Команда отправлена, но смена VLAN не подтверждена. "
                              "Проверьте порт вручную перед повторной попыткой.") from None
        if len(plan) == 5:
            _save(connection, vendor, plan[4])
        return after
