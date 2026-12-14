"""Read-only SNMPv2c polling for Cisco SG200. Only fixed GETBULK columns."""
import asyncio

from pyasn1.type.univ import Integer, Null, OctetString
from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData, ContextData, ObjectIdentity, ObjectType, SnmpEngine,
    UdpTransportTarget, bulk_cmd,
)
from pysnmp.proto import errind

from snmp_tables import OIDS, build_snapshot
from sshdriver import DriverError


_NO_RESPONSE = ("Нет ответа SNMP. Проверьте SNMP Service, порт UDP, community "
                "и разрешённый адрес сервера Ubuntu.")


async def _column(session, oid):
    root = cursor = tuple(map(int, oid.split(".")))
    rows = {}
    size = 12
    while True:
        error, status, _, bindings = await bulk_cmd(
            *session, 0, size, ObjectType(ObjectIdentity(cursor)), lookupMib=False
        )
        if error:
            if error == errind.requestTimedOut:
                raise DriverError(_NO_RESPONSE)
            raise DriverError("Ошибка обмена SNMP. Проверьте версию протокола и доступ к таблицам.")
        if status:
            if int(status) == 16:  # authorizationError
                raise DriverError("SNMP отклонил запрос. Проверьте community и адрес сервера Ubuntu.")
            if int(status) == 1 and size > 1:  # tooBig
                size //= 2
                continue
            return None  # The device rejected this column. Try other tables.
        if not bindings:
            return rows
        for name, value in bindings:
            path = tuple(name)
            if isinstance(value, Null) or path[:len(root)] != root:
                return rows
            if path <= cursor or len(rows) >= 16384:
                raise DriverError("Не удалось полностью прочитать таблицу SNMP. Проверьте диагностику.")
            if isinstance(value, Integer):
                item = int(value)
            elif isinstance(value, OctetString):
                item = value.asOctets()
            else:
                return None
            rows[path[len(root):]] = item
            cursor = path


async def _poll(device, diagnostics):
    engine = SnmpEngine()
    tables, rejected = {}, []
    try:
        async with asyncio.timeout(45):
            target = await UdpTransportTarget.create(
                (device["host"], device["port"]), timeout=2, retries=1
            )
            session = (engine, CommunityData(device["community"], mpModel=1), target, ContextData())
            for name, oid in OIDS.items():
                if name == "dot1dTpFdbPort" and tables.get("dot1qTpFdbPort"):
                    continue
                rows = await _column(session, oid)
                if rows is None:
                    rejected.append(name)
                else:
                    tables[name] = rows
                if diagnostics:
                    diagnostics(name, "нет доступа" if rows is None else f"строк: {len(rows)}")
    finally:
        engine.close_dispatcher()
    try:
        snapshot = build_snapshot(tables)
    except ValueError:
        raise DriverError("SNMP не вернул распознаваемые физические порты. Проверьте доступ к IF-MIB.") from None
    if rejected:
        snapshot["warnings"].append("Недоступны столбцы SNMP: " + ", ".join(rejected) + ".")
    return snapshot


def collect(device, diagnostics=None):
    """Run in the device's poll thread. Never expose library errors or community."""
    if device.get("protocol") != "snmpv2c" or not device.get("community") or device.get("setup_error"):
        raise DriverError("Проверьте параметры SNMPv2c в .env.")
    try:
        return asyncio.run(_poll(device, diagnostics))
    except DriverError:
        raise
    except TimeoutError:
        raise DriverError("Опрос SNMP не завершился за 45 секунд. Проверьте доступ к таблицам.") from None
    except Exception:
        raise DriverError("Ошибка чтения SNMP. Проверьте адрес, порт UDP и права чтения.") from None
