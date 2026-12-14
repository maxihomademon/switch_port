"""One process, one poller per switch, one serialized write path."""
from collections import deque
from contextlib import asynccontextmanager, closing
from copy import deepcopy
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import demo
import settings
import snmpdriver
import sshdriver
from switchparse import normalize_mac

cfg = settings.load()
CYCLE = settings.CYCLE
STALE = settings.STALE
sandbox = cfg is None
if sandbox:
    devices, samples = demo.sample()
else:
    devices = cfg["devices"]
index = {d["id"]: d for d in devices}
cache = {}
locks = {k: threading.Lock() for k in index}
state_lock = threading.RLock()
auth_lock = threading.Lock()
sessions, previews = {}, {}
attempts = deque()
paused = set()
db = settings.DATA / ("demo.db" if sandbox else "audit.db")
static = Path(__file__).parent / "static"


def audit(sql, *args):
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(sql, args).fetchall()


def publish(ident, snap=None, error=""):
    with state_lock:
        prev = cache.get(ident, {})
        cache[ident] = dict(time=int(time.time()) if snap else prev.get("time", 0),
                            snap=snap or prev.get("snap"), error=error)


def poll(device):
    ident = device["id"]
    try:
        driver = snmpdriver if device.get("protocol") == "snmpv2c" else sshdriver
        publish(ident, driver.collect(device))
    except sshdriver.AuthError as e:
        paused.add(ident)
        publish(ident, error=str(e) + " Опрос приостановлен до перезапуска панели.")
    except sshdriver.DriverError as e:
        publish(ident, error=str(e))
    except Exception:
        publish(ident, error="Ошибка опроса. Запустите ./start.sh diagnose для проверки устройства.")
    finally:
        locks[ident].release()


def refresh():
    for d in devices:
        key = d["id"]
        if sandbox:
            publish(key, samples[key])
        elif d.get("setup_error"):
            publish(key, error=d["setup_error"])
        elif key not in paused and locks[key].acquire(blocking=False):
            threading.Thread(target=poll, args=(d,), daemon=True).start()


@asynccontextmanager
async def lifespan(_):
    audit("""CREATE TABLE IF NOT EXISTS changes (
        id INTEGER PRIMARY KEY, ts INTEGER, name TEXT, port TEXT, mac TEXT,
        previous INTEGER, target INTEGER, result TEXT,
        kind TEXT DEFAULT 'vlan', old_note TEXT, note TEXT, actor TEXT DEFAULT 'admin', host TEXT)""")
    audit("""CREATE TABLE IF NOT EXISTS notes (
        device TEXT, host TEXT, port TEXT, note TEXT, PRIMARY KEY(device,host,port))""")

    if sandbox:
        for d in devices:
            for p in samples[d["id"]]["ports"]:
                if p.get("sample_note"):
                    audit("INSERT OR IGNORE INTO notes VALUES(?,?,?,?)", d["id"], d["host"], p["id"], p["sample_note"])
        for row in audit("SELECT name,port,target FROM changes WHERE kind='vlan' AND result='Демо' ORDER BY id"):
            for d in devices:
                if d["name"] == row["name"]:
                    for p in samples[d["id"]]["ports"]:
                        if p["id"] == row["port"] and len(p["macs"]) == 1 and p["mode"]=="access":
                            p["vlan"] = row["target"]
                            p["macs"][0]["vlan"] = row["target"]
        demo.mirror(samples)
    else:
        audit("UPDATE changes SET result='Прервано, проверьте порт' WHERE result='Выполняется'")
    stop = threading.Event()

    def loop():
        while not stop.wait(CYCLE):
            refresh()

    refresh()
    threading.Thread(target=loop, daemon=True).start()
    yield
    stop.set()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def protection(request, call_next):
    if request.method != "GET" and request.headers.get("x-panel") != "1":
        return JSONResponse({"detail":"Запрос отклонён"}, status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                                                   "base-uri 'none'; form-action 'self'; object-src 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.exception_handler(sshdriver.DriverError)
async def error_ssh(_, exc):
    return JSONResponse({"detail":str(exc)}, status_code=502)


def auth(request: Request):
    if sandbox:
        return "demo"
    token = request.cookies.get("portline", "")
    with auth_lock:
        if sessions.get(token, 0) <= time.monotonic():
            raise HTTPException(401, "Войдите в панель.")
    return token


class Login(BaseModel):
    username: str = Field(max_length=80)
    password: str = Field(max_length=512)


@app.post("/api/login")
def login(data: Login, response: Response):
    if sandbox:
        return {}
    with auth_lock:
        now = time.monotonic()
        while attempts and attempts[0] < now - 60:
            attempts.popleft()
        if len(attempts) >= 6:
            raise HTTPException(429, "Повторите вход через минуту.")
        attempts.append(now)
        if not settings.matches(data.password, cfg["admin_hash"]) or data.username != "admin":
            raise HTTPException(401, "Проверьте логин и пароль.")
        for t in list(sessions):
            if sessions[t] < now:
                sessions.pop(t)
        token = secrets.token_urlsafe(32)
        sessions[token] = now + 28800
        response.set_cookie("portline", token, max_age=28800, httponly=True, samesite="strict",
                            secure=os.getenv("SECURE_COOKIE") == "1")
    return {}


@app.post("/api/logout")
def logout(response: Response, token=Depends(auth)):
    with auth_lock:
        sessions.pop(token, None)
    response.delete_cookie("portline")
    return {}


def block_reason(d, snap, p):
    if d.get("protocol") == "snmpv2c":
        return "SNMP работает только на чтение. VLAN можно изменить в веб-интерфейсе коммутатора."
    if p["mode"] != "access" or not p["explicit_access"]:
        return "Изменения доступны только на явно настроенном порту Access вне агрегации."
    if p["id"] not in d["writable"]:
        return "Для этого порта включён режим чтения. Доступ настраивается в файле .env."
    if not all(snap.get(f + "_ok") for f in ("config","mac","vlan","lldp","status")):
        return "Не все данные коммутатора удалось проверить."
    if p["vlan"] not in settings.TARGETS | {1} or p["vlan"] not in snap["vlans"]:
        return "VLAN управления, неизвестный или защищённый VLAN."
    if p["status"] != "up":
        return "Изменения разрешены только на активных портах."
    if p["neighbor"]:
        return "На порту обнаружен сосед LLDP."
    if len(p["macs"]) != 1 or p["macs"][0]["vlan"] != p["vlan"]:
        return "Нужен один MAC-адрес в текущем VLAN порта."
    if not (settings.TARGETS.intersection(snap["vlans"]) - {p["vlan"]}):
        return "Других разрешённых VLAN на коммутаторе нет."
    return ""


def stale(rec):
    return bool(rec.get("error")) or time.time() - rec.get("time", 0) > STALE


@app.get("/api/state")
def state(_=Depends(auth)):
    result = []
    notes = {(r["device"],r["host"],r["port"]): r["note"] for r in audit("SELECT * FROM notes")}
    with state_lock:
        for d in devices:
            key = d["id"]
            rec = cache.get(key, {})
            snap = rec.get("snap") or {}
            ports = deepcopy(snap.get("ports", []))
            for p in ports:
                p["note"] = notes.get((key,d["host"],p["id"]), "")
                p["blocked"] = "Нет актуальных данных." if stale(rec) else block_reason(d, snap, p)
            result.append(dict(id=key, name=d["name"], vendor=d["vendor"], host=d["host"],
                               protocol=d.get("protocol", "ssh"),
                               timestamp=rec.get("time"), error=rec.get("error"), stale=stale(rec),
                               busy=locks[key].locked(), ports=ports, warnings=snap.get("warnings", []),
                               targets=[] if d.get("protocol") == "snmpv2c" else
                               sorted(settings.TARGETS.intersection(snap.get("vlans", []))),
                               save=d.get("save",False)))
    return dict(demo=sandbox, devices=result, labels=settings.LABELS, cycle=CYCLE)


@app.post("/api/refresh")
def update(_=Depends(auth)):
    refresh()
    return {}


@app.get("/api/history")
def history(_=Depends(auth)):
    return [dict(row) for row in audit("SELECT * FROM changes ORDER BY id DESC LIMIT 300")]


class Note(BaseModel):
    device: str = Field(max_length=30)
    port: str = Field(max_length=40)
    previous: str = Field(max_length=500)
    note: str = Field(max_length=500)


@app.post("/api/note")
def note(data: Note, _=Depends(auth)):
    d = index.get(data.device)
    with state_lock:
        snap = cache.get(data.device, {}).get("snap") or {}
        p = next((p for p in snap.get("ports", []) if p["id"] == data.port), None)
        if not d or not p:
            raise HTTPException(404, "Порт не найден.")
        address = (data.device, d["host"], data.port)
        text = data.note.strip()
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT note FROM notes WHERE device=? AND host=? AND port=?", address).fetchone()
            old = row[0] if row else ""
            if data.previous != old:
                raise HTTPException(409, "Комментарий уже изменён. Откройте порт заново.")
            if text == old:
                return {"note": old}
            conn.execute("INSERT OR REPLACE INTO notes VALUES(?,?,?,?)", (*address, text))
            mac = p["macs"][0]["mac"] if len(p["macs"]) == 1 else ""
            conn.execute("""INSERT INTO changes(ts,name,port,mac,previous,target,result,kind,old_note,note,host)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                         (int(time.time()), d["name"], data.port, mac, p["vlan"], p["vlan"], "Сохранено",
                          "note", old, text, d["host"]))
    return {"note": text}


class Plan(BaseModel):
    device: str = Field(max_length=30)
    port: str = Field(max_length=40)
    mac: str = Field(max_length=30)
    previous: int = Field(strict=True, ge=1, le=4094)
    target: int = Field(strict=True, ge=1, le=4094)


def check(d, snap, plan):
    p = next((p for p in snap["ports"] if p["id"] == plan.port), None)
    if not p:
        raise HTTPException(409, "Порт не найден.")
    reason = block_reason(d, snap, p)
    if reason:
        raise HTTPException(409, reason)
    if p["vlan"] != plan.previous or p["macs"][0]["mac"] != plan.mac:
        raise HTTPException(409, "VLAN или MAC изменился. Обновите данные.")
    if plan.target not in settings.TARGETS or plan.target not in snap["vlans"] or plan.target == plan.previous:
        raise HTTPException(409, "Недопустимый целевой VLAN.")
    return p


def current(d, plan):
    rec = cache.get(d["id"], {})
    if stale(rec):
        raise HTTPException(409, "Сначала обновите данные коммутатора.")
    return check(d, rec["snap"], plan)


@app.post("/api/preview")
def preview(plan: Plan, token=Depends(auth)):
    d = index.get(plan.device)
    if not d:
        raise HTTPException(404, "Коммутатор не найден.")
    try:
        plan.mac = normalize_mac(plan.mac)
    except ValueError:
        raise HTTPException(400, "Неверный MAC-адрес.")
    with state_lock:
        current(d, plan)
        lines = sshdriver.commands(d, plan.port, plan.target)
        for key in list(previews):
            if previews[key][0] <= time.monotonic():
                previews.pop(key)
        if len(previews) >= 200:
            raise HTTPException(429, "Слишком много запросов. Повторите через минуту.")
        ticket = secrets.token_urlsafe(24)
        previews[ticket] = time.monotonic()+90, token, plan
    return dict(ticket=ticket, commands=lines)


class Confirm(BaseModel):
    ticket: str = Field(max_length=100)


@app.post("/api/apply")
def apply(data: Confirm, token=Depends(auth)):
    with state_lock:
        item = previews.pop(data.ticket, None)
    if not item or item[0] <= time.monotonic() or item[1] != token:
        raise HTTPException(409, "Срок подтверждения истёк. Проверьте команды ещё раз.")
    plan = item[2]
    d = index[plan.device]
    with locks[d["id"]]:
        with state_lock:
            p = current(d, plan)
        row = audit("""INSERT INTO changes(ts,name,port,mac,previous,target,result,host,note)
                       VALUES(?,?,?,?,?,?,?,?,(SELECT note FROM notes WHERE device=? AND host=? AND port=?))
                       RETURNING id""", int(time.time()), d["name"], plan.port, plan.mac, plan.previous,
                    plan.target, "Выполняется", d["host"], plan.device, d["host"], plan.port)[0]["id"]
        try:
            if sandbox:
                with state_lock:
                    p["vlan"] = plan.target
                    p["macs"][0]["vlan"] = plan.target
                    demo.mirror(samples)
                    refresh()
            else:
                snap = sshdriver.change(d, plan.port, plan.target, lambda fresh: check(d, fresh, plan))
                publish(plan.device, snap)
        except Exception as exc:
            if isinstance(exc, sshdriver.AuthError):
                paused.add(plan.device)
            audit("UPDATE changes SET result=? WHERE id=?",
                  "Отклонено" if isinstance(exc, HTTPException) else "Ошибка, проверьте порт", row)
            publish(plan.device, error="Обновите данные и проверьте порт после попытки изменения.")
            if isinstance(exc, (HTTPException, sshdriver.DriverError)):
                raise
            raise HTTPException(502, "Не удалось подтвердить результат. Проверьте порт вручную.")
        result = "Демо" if sandbox else ("Сохранено" if d.get("save") else "Применено без сохранения")
        audit("UPDATE changes SET result=? WHERE id=?", result, row)
    return dict(result=result)


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/")
def root():
    return FileResponse(static / "index.html")


app.mount("/static", StaticFiles(directory=static))
