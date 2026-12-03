import base64
import hashlib
import html
import json
import re
import secrets
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from database import (
    clear_login_failures,
    create_session,
    delete_session,
    delete_user_sessions,
    get_connection,
    get_login_state,
    hash_password,
    get_session_user,
    init_db,
    log_action,
    purge_expired_sessions,
    record_login_failure,
    verify_password,
)
from playbooks import build_playbook
from security import (
    ALLOWED_HOSTS,
    ALLOWED_ORIGINS,
    LIMITER,
    MAX_BODY_BYTES,
    clean_text,
    client_ip,
    validate_model_name,
    validate_ollama_url,
    validate_password,
    validate_playbook,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="AI-SOC Assistant API",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=list(ALLOWED_HOSTS),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(ALLOWED_ORIGINS),
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
    allow_headers=["Content-Type"],
    allow_credentials=True,
)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self' data:; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=()",
}

_last_session_purge = 0.0


@app.middleware("http")
async def security_guard(request: Request, call_next):
    """Límites de cuerpo, CSRF por Origin y cabeceras de defensa en profundidad."""
    global _last_session_purge

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        raw_length = request.headers.get("content-length")
        if raw_length:
            try:
                length = int(raw_length)
            except ValueError:
                return JSONResponse({"detail": "Content-Length inválido"}, status_code=400)
            if length > MAX_BODY_BYTES:
                return JSONResponse({"detail": "Solicitud demasiado grande"}, status_code=413)
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") not in ALLOWED_ORIGINS:
            return JSONResponse({"detail": "Origen no permitido"}, status_code=403)

    if time.time() - _last_session_purge > 60:
        _last_session_purge = time.time()
        try:
            conn = get_connection()
            purge_expired_sessions(conn)
            conn.commit()
            conn.close()
        except Exception:
            pass

    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


def _inline_script_hash() -> str:
    """Hash del único bloque <script> inline para una CSP sin 'unsafe-inline'."""
    try:
        source = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
        match = re.search(r"<script>(.*?)</script>", source, re.S)
        if match:
            digest = hashlib.sha256(match.group(1).encode("utf-8")).digest()
            return base64.b64encode(digest).decode("ascii")
    except OSError:
        pass
    return ""


_script_hash = _inline_script_hash()
if _script_hash:
    SECURITY_HEADERS["Content-Security-Policy"] = SECURITY_HEADERS[
        "Content-Security-Policy"
    ].replace(
        "script-src 'self' 'unsafe-inline'",
        f"script-src 'self' 'sha256-{_script_hash}'",
    )


class LogIngestRequest(BaseModel):
    raw_log: str = Field(min_length=1, max_length=65536)
    source: Optional[str] = Field(default="Ingesta Manual / Log Parser", max_length=120)


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = Field(default=None, max_length=40)
    assignee: Optional[str] = Field(default=None, max_length=120)
    playbook: Optional[List[dict]] = Field(default=None, max_length=20)


class AssetCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    tier: str = Field(default="Tier 2", max_length=40)
    role: str = Field(default="Servidor Interno", max_length=80)
    asn: str = Field(default="AS64512 · Corp-LAN", max_length=80)
    geo: str = Field(default="Buenos Aires, AR", max_length=80)
    summary: str = Field(default="Activo registrado manualmente en Context Memory.", max_length=500)


class ChatHistoryItem(BaseModel):
    role: str = Field(max_length=20)
    content: str = Field(max_length=1000)


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    incident_id: Optional[str] = Field(default="INV-001", max_length=32)
    history: Optional[List[ChatHistoryItem]] = Field(default=[], max_length=8)


class SettingsUpdateRequest(BaseModel):
    ollama_url: str = Field(max_length=200)
    ollama_model: str = Field(max_length=64)
    ssh_threshold: str = Field(max_length=8)
    auto_isolate: str = Field(max_length=8)


class ActionRequest(BaseModel):
    kind: str = Field(max_length=40)
    incident_id: str = Field(max_length=32)
    target: str = Field(max_length=200)
    rationale: str = Field(default="", max_length=500)


class DecisionRequest(BaseModel):
    decision: str = Field(max_length=20)
    decided_by: str = Field(default="", max_length=120)
    note: str = Field(default="", max_length=500)


class IncidentNoteRequest(BaseModel):
    note: str = Field(min_length=1, max_length=2000)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


ALLOWED_ACTIONS = {"block_ip", "isolate_host", "disable_account", "escalate_l2"}


def serialize_incident(row):
    return {
        "id": row["id"],
        "sev": row["sev"],
        "sevClass": row["sev_class"],
        "cat": row["cat"],
        "mitreCode": row["mitre_code"],
        "title": row["title"],
        "ip": row["ip"],
        "ago": row["ago"],
        "detectedAt": row["detected_at"] if "detected_at" in row.keys() else row["created_at"],
        "mitre": row["mitre"],
        "source": row["source"],
        "status": row["status"],
        "assignee": row["assignee"],
        "desc": row["desc"],
        "rec": row["rec"],
        "killChain": json.loads(row["kill_chain"]),
        "rawLog": row["raw_log"],
        "playbook": json.loads(row["playbook"]),
    }


def serialize_asset(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "count": row["count"],
        "color": row["color"],
        "type": row["type"],
        "tier": row["tier"],
        "tierClass": row["tier_class"],
        "intel": {
            "role": row["role"],
            "abuse": row["abuse"],
            "abuseColor": row["abuse_color"],
            "asn": row["asn"],
            "geo": row["geo"],
            "summary": row["summary"],
            "mitre": json.loads(row["mitre"]),
        },
    }


def utc_now():
    """Datetime naive en UTC, compatible con los TIMESTAMP de SQLite."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


SESSION_COOKIE = "soc_session"
# Hash ficticio para que un usuario inexistente cueste lo mismo que uno real.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
MONTHS = {name: idx for idx, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
)}


def current_user(request: Request, conn=None):
    """La identidad sale de la sesión firmada en cookie, nunca de una cabecera."""
    own = conn is None
    connection = conn if conn is not None else get_connection()
    try:
        token = request.cookies.get(SESSION_COOKIE) if request is not None else None
        return get_session_user(connection, token)
    finally:
        if own:
            connection.close()


def get_actor(request: Request, conn=None) -> str:
    user = current_user(request, conn)
    return user["name"] if user else "sistema-no-autenticado"


def require_user(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Iniciá sesión para continuar")
    return user


def require_role(request: Request, roles):
    user = require_user(request)
    if user["role"] not in roles:
        raise HTTPException(status_code=403, detail="Tu rol no permite esta operación")
    return user


def extract_detected_at(raw: str, fallback=None):
    """Obtiene la hora real del evento desde syslog, ISO 8601 o access log."""
    text = raw or ""
    reference = fallback or utc_now()

    match = re.search(r"\b(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})", text)
    if match:
        try:
            return datetime(*(int(g) for g in match.groups()))
        except ValueError:
            pass

    match = re.search(r"\[?(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})", text)
    if match and match.group(2) in MONTHS:
        try:
            return datetime(
                int(match.group(3)), MONTHS[match.group(2)], int(match.group(1)),
                int(match.group(4)), int(match.group(5)), int(match.group(6)),
            )
        except ValueError:
            pass

    match = re.search(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})", text)
    if match and match.group(1) in MONTHS:
        candidates = []
        for year in (reference.year - 1, reference.year, reference.year + 1):
            try:
                candidate = datetime(
                    year, MONTHS[match.group(1)], int(match.group(2)),
                    int(match.group(3)), int(match.group(4)), int(match.group(5)),
                )
            except ValueError:
                continue
            distance = abs((candidate - reference).total_seconds())
            candidates.append((distance, candidate))
        if candidates:
            return min(candidates, key=lambda item: item[0])[1]
    return reference


def parse_ts(value):
    """Convierte los TIMESTAMP de SQLite a datetime sin depender del formato."""
    if not value:
        return None
    text = str(value).strip().replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def fmt_minutes(seconds) -> str:
    if not seconds or seconds <= 0:
        return "—"
    minutes = seconds / 60.0
    return f"{minutes:.1f} min" if minutes >= 1 else f"{minutes:.2f} min"


def analyze_raw_log(raw: str):
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw)
    ip = ip_match.group(0) if ip_match else "185.220.101.4"

    safe_html = html.escape(raw)
    safe_html = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        r'<span class="hl-ip">\g<0></span>',
        safe_html,
    )

    if re.search(r"union\s+select|sqlmap|or\s+1=1|%27%20union", raw, re.I):
        safe_html = re.sub(
            r"""(UNION\s+SELECT[^\n"']*|sqlmap[^\n"']*|OR\s+1=1--)""",
            r'<span class="hl-danger">\g<0></span>',
            safe_html,
            flags=re.I,
        )
        return {
            "sev": "Crítica",
            "sev_class": "sev-critical",
            "cat": "mal",
            "mitre_code": "T1190",
            "title": "Inyección SQL detectada en tráfico HTTP",
            "ip": ip,
            "mitre": "T1190 · Exploit Public-Facing Application",
            "desc": f"Se detectaron firmas de explotación SQL Injection provenientes de {ip}.",
            "rec": "Bloquear IP origen en WAF/Firewall y auditar consultas parametrizadas del endpoint afectado.",
            "raw_html": safe_html,
        }

    if re.search(r"powershell|-enc\b|encodedcommand|iex\s*\(", raw, re.I):
        safe_html = re.sub(
            r"(-EncodedCommand\s+[A-Za-z0-9+/=]+|-enc\s+[A-Za-z0-9+/=]+|powershell\.exe)",
            r'<span class="hl-danger">\g<0></span>',
            safe_html,
            flags=re.I,
        )
        return {
            "sev": "Crítica",
            "sev_class": "sev-critical",
            "cat": "mal",
            "mitre_code": "T1059.001",
            "title": "Ejecución PowerShell ofuscada detectada",
            "ip": ip,
            "mitre": "T1059.001 · PowerShell",
            "desc": f"Ejecución de intérprete PowerShell con argumentos codificados o evasivos en {ip}.",
            "rec": "Aislar el endpoint en EDR, decodificar el payload Base64 y revisar persistencia.",
            "raw_html": safe_html,
        }

    if re.search(r"failed password|invalid user|authentication failure|sshd", raw, re.I):
        safe_html = re.sub(
            r"(Failed password[^\n]*|Invalid user[^\n]*)",
            r'<span class="hl-danger">\g<0></span>',
            safe_html,
            flags=re.I,
        )
        return {
            "sev": "Alta",
            "sev_class": "sev-high",
            "cat": "mal",
            "mitre_code": "T1110",
            "title": "Fuerza bruta SSH detectada en ingesta",
            "ip": ip,
            "mitre": "T1110 · Brute Force",
            "desc": f"Múltiples fallos de autenticación SSH detectados desde {ip}.",
            "rec": "Aplicar regla de bloqueo en firewall perimetral / Fail2Ban y verificar llaves autorizadas.",
            "raw_html": safe_html,
        }

    return {
        "sev": "Media",
        "sev_class": "sev-medium",
        "cat": "sus",
        "mitre_code": "T1078",
        "title": "Evento anómalo correlacionado en log",
        "ip": ip,
        "mitre": "T1078 · Valid Accounts",
        "desc": f"Actividad fuera de línea base registrada desde {ip} durante la ingesta manual.",
        "rec": "Revisar contexto del usuario y validar si corresponde a una tarea administrativa autorizada.",
        "raw_html": safe_html,
    }


@app.get("/")
def serve_index():
    return FileResponse(FRONTEND_DIR / "index.html")


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request):
    ip = client_ip(request)
    username = payload.username.strip()
    retry = LIMITER.hit(f"login-ip:{ip}", 30, 300)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiados intentos desde esta IP. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )

    conn = get_connection()
    _, locked_for = get_login_state(conn, username, ip)
    if locked_for:
        conn.close()
        raise HTTPException(
            status_code=429,
            detail=f"Cuenta bloqueada temporalmente. Esperá {locked_for} s.",
            headers={"Retry-After": str(locked_for)},
        )

    row = conn.execute(
        "SELECT username, name, role, password_hash FROM users WHERE username = ? AND active = 1",
        (username,),
    ).fetchone()
    stored = row["password_hash"] if row else DUMMY_HASH
    valid = verify_password(payload.password, stored)
    if not row or not valid:
        failures, was_locked = record_login_failure(conn, username, ip)
        log_action(
            conn, username or ip, "inicio_sesion_fallido", username,
            f"IP {ip} · fallo {failures}" + (" · cuenta bloqueada" if was_locked else ""),
        )
        conn.commit()
        conn.close()
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos")

    clear_login_failures(conn, username, ip)
    token = create_session(conn, row["username"])
    log_action(conn, row["name"], "inicio_sesion", row["username"], f"Rol {row['role']} · IP {ip}")
    conn.commit()
    conn.close()

    response = JSONResponse({"username": row["username"], "name": row["name"], "role": row["role"]})
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        max_age=8 * 3600,
        path="/",
    )
    return response


@app.post("/api/auth/logout")
def logout(request: Request):
    user = require_user(request)
    conn = get_connection()
    delete_session(conn, request.cookies.get(SESSION_COOKIE))
    log_action(conn, user["name"], "cierre_sesion", user["username"], "Sesión local finalizada")
    conn.commit()
    conn.close()
    response = JSONResponse({"ok": True})
    response.delete_cookie(
        SESSION_COOKIE, path="/", httponly=True,
        secure=request.url.scheme == "https", samesite="strict",
    )
    return response


@app.get("/api/auth/me")
def whoami(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Sin sesión activa")
    return user


@app.post("/api/auth/password")
def change_password(payload: PasswordChangeRequest, request: Request):
    user = require_user(request)
    retry = LIMITER.hit(f"password:{user['username']}", 5, 3600)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiados cambios de contraseña. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )
    try:
        new_password = validate_password(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    row = conn.execute(
        "SELECT password_hash FROM users WHERE username = ?", (user["username"],)
    ).fetchone()
    if not row or not verify_password(payload.current_password, row["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Contraseña actual incorrecta")
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE username = ?",
        (hash_password(new_password), user["username"]),
    )
    delete_user_sessions(conn, user["username"])
    log_action(
        conn, user["name"], "cambiar_contraseña", user["username"],
        "Contraseña actualizada y sesiones activas revocadas",
    )
    conn.commit()
    conn.close()
    response = JSONResponse({"ok": True, "sesiones_revocadas": True})
    response.delete_cookie(
        SESSION_COOKIE, path="/", httponly=True,
        secure=request.url.scheme == "https", samesite="strict",
    )
    return response


@app.get("/api/incidents")
def list_incidents(request: Request):
    require_user(request)
    conn = get_connection()
    rows = conn.execute("SELECT * FROM incidents ORDER BY rowid DESC").fetchall()
    conn.close()
    return [serialize_incident(r) for r in rows]


@app.post("/api/ingest")
def ingest_log(payload: LogIngestRequest, request: Request):
    user = require_user(request)
    retry = LIMITER.hit(f"ingest:{user['username']}", 30, 60)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiadas ingestas. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )
    try:
        raw = clean_text(payload.raw_log, "log", 65536)
        source = clean_text(payload.source or "", "origen", 120, required=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    import hashlib

    raw_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    duplicate = conn.execute(
        "SELECT id FROM incidents WHERE raw_hash = ? LIMIT 1", (raw_hash,)
    ).fetchone()
    if duplicate:
        log_action(conn, get_actor(request, conn), "ingesta_duplicada", duplicate["id"], "Log ya correlacionado; no se insertó un nuevo incidente.")
        conn.commit()
        conn.close()
        raise HTTPException(
            status_code=409,
            detail=f"Log duplicado: ya fue ingerido como {duplicate['id']}.",
        )

    count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    new_id = f"INV-{str(count + 1).zfill(3)}"
    parsed = analyze_raw_log(raw)
    detected_at = extract_detected_at(raw, utc_now()).strftime("%Y-%m-%d %H:%M:%S")

    kill_chain = [
        {"time": "T-00:02", "title": "Ingesta en SIEM Collector", "alert": False},
        {"time": "T-00:01", "title": f"Detección {parsed['mitre_code']}", "alert": True},
        {"time": "Ahora", "title": "Correlación Threat Intel", "alert": True},
        {"time": "Ahora", "title": "Asignado a cola SOC L1", "alert": False},
    ]
    playbook = build_playbook(parsed["mitre_code"], parsed["ip"])

    conn.execute("""
        INSERT INTO incidents (
            id, sev, sev_class, cat, mitre_code, title, ip, ago, mitre, source,
            status, assignee, desc, rec, kill_chain, raw_log, playbook,
            raw_hash, detected_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    """, (
        new_id, parsed["sev"], parsed["sev_class"], parsed["cat"], parsed["mitre_code"],
        parsed["title"], parsed["ip"], "Hace un momento", parsed["mitre"],
        source, "Pendiente", "Sin asignar", parsed["desc"], parsed["rec"],
        json.dumps(kill_chain), parsed["raw_html"], json.dumps(playbook), raw_hash, detected_at
    ))

    asset = conn.execute("SELECT * FROM assets WHERE name = ?", (parsed["ip"],)).fetchone()
    if asset:
        conn.execute("UPDATE assets SET count = count + 1 WHERE name = ?", (parsed["ip"],))
    else:
        conn.execute("""
            INSERT INTO assets (
                name, count, color, type, tier, tier_class, role, abuse, abuse_color,
                asn, geo, summary, mitre
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            parsed["ip"], 1, "#ef4444", "server", "Tier 2", "tier-2",
            "Host Detectado en Ingesta", "78 / 100 (Sospechoso)", "#f97316",
            "AS-UNKNOWN · External/DMZ", "Origen Detectado en Log",
            "Activo incorporado automáticamente tras correlación de alerta en tiempo real.",
            json.dumps([parsed["mitre_code"]])
        ))

    log_action(
        conn, get_actor(request, conn), "ingesta_log", new_id,
        f"{parsed['mitre_code']} · {parsed['sev']} · {parsed['ip']} · detectado {detected_at} · fuente: {source}",
    )
    conn.commit()
    created = conn.execute("SELECT * FROM incidents WHERE id = ?", (new_id,)).fetchone()
    conn.close()
    return serialize_incident(created)


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: str, payload: IncidentUpdateRequest, request: Request):
    require_user(request)
    allowed_status = {"Pendiente", "En investigación", "Resuelto", "Cerrado", "Falso positivo"}
    if payload.status is not None and payload.status not in allowed_status:
        raise HTTPException(status_code=400, detail=f"Estado no válido: {payload.status}")
    try:
        incident_id = clean_text(incident_id, "id del incidente", 32)
        assignee_input = (
            clean_text(payload.assignee, "responsable", 120, required=False)
            if payload.assignee is not None else None
        )
        steps = validate_playbook(payload.playbook) if payload.playbook is not None else None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Incidente no encontrado")

    status = payload.status if payload.status is not None else row["status"]
    assignee = assignee_input if assignee_input is not None else row["assignee"]
    playbook = json.dumps(steps) if steps is not None else row["playbook"]
    ack_at = row["ack_at"] if "ack_at" in row.keys() else None
    resolved_at = row["resolved_at"] if "resolved_at" in row.keys() else None

    if status != "Pendiente" and not ack_at:
        ack_at = utc_now().isoformat(sep=" ", timespec="seconds")
    if status in ("Resuelto", "Cerrado", "Falso positivo") and not resolved_at:
        resolved_at = utc_now().isoformat(sep=" ", timespec="seconds")

    changes = []
    if status != row["status"]:
        changes.append(f"estado: {row['status']} → {status}")
    if assignee != row["assignee"]:
        changes.append(f"asignado: {row['assignee']} → {assignee}")
    if payload.playbook is not None:
        changes.append("playbook actualizado")

    conn.execute(
        """UPDATE incidents
           SET status = ?, assignee = ?, playbook = ?, ack_at = ?, resolved_at = ?,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?""",
        (status, assignee, playbook, ack_at, resolved_at, incident_id),
    )
    log_action(
        conn, get_actor(request, conn), "actualizar_incidente", incident_id,
        "; ".join(changes) if changes else "Sin cambios",
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    conn.close()
    return serialize_incident(updated)


def serialize_note(row):
    return {
        "id": row["id"],
        "incident_id": row["incident_id"],
        "actor": row["actor"],
        "note": row["note"],
        "created_at": row["created_at"],
    }


@app.get("/api/incidents/{incident_id}/notes")
def list_incident_notes(incident_id: str, request: Request):
    require_user(request)
    try:
        incident_id = clean_text(incident_id, "id del incidente", 32)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    conn = get_connection()
    rows = conn.execute(
        """SELECT id, incident_id, actor, note, created_at
           FROM incident_notes WHERE incident_id = ? ORDER BY id DESC""",
        (incident_id,),
    ).fetchall()
    conn.close()
    return [serialize_note(row) for row in rows]


@app.post("/api/incidents/{incident_id}/notes")
def add_incident_note(incident_id: str, payload: IncidentNoteRequest, request: Request):
    user = require_user(request)
    retry = LIMITER.hit(f"note:{user['username']}", 60, 60)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiadas notas. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )
    try:
        incident_id = clean_text(incident_id, "id del incidente", 32)
        note = clean_text(payload.note, "nota", 2000)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    incident = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not incident:
        conn.close()
        raise HTTPException(status_code=404, detail="Incidente no encontrado")

    actor = user["name"]
    cursor = conn.execute(
        "INSERT INTO incident_notes (incident_id, actor, note) VALUES (?, ?, ?)",
        (incident_id, actor, note),
    )
    log_action(conn, actor, "agregar_nota", incident_id, note[:160])
    conn.commit()
    row = conn.execute(
        """SELECT id, incident_id, actor, note, created_at
           FROM incident_notes WHERE id = ?""",
        (cursor.lastrowid,),
    ).fetchone()
    conn.close()
    return serialize_note(row)


@app.get("/api/assets")
def list_assets(request: Request):
    require_user(request)
    conn = get_connection()
    rows = conn.execute("SELECT * FROM assets ORDER BY count DESC").fetchall()
    conn.close()
    return [serialize_asset(r) for r in rows]


@app.post("/api/assets")
def create_asset(payload: AssetCreateRequest, request: Request):
    user = require_user(request)
    retry = LIMITER.hit(f"asset:{user['username']}", 20, 3600)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiados activos creados. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )
    try:
        name = clean_text(payload.name, "nombre", 120)
        tier = clean_text(payload.tier, "tier", 40)
        role = clean_text(payload.role, "rol", 80, required=False)
        asn = clean_text(payload.asn, "ASN", 80, required=False)
        geo = clean_text(payload.geo, "ubicación", 80, required=False)
        summary = clean_text(payload.summary, "resumen", 500, required=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    conn = get_connection()
    tier_map = {
        "Tier 1": ("tier-1", "#ef4444"),
        "Tier 2": ("tier-2", "#eab308"),
        "Tier 3": ("tier-3", "#38bdf8"),
    }
    if tier not in tier_map:
        conn.close()
        raise HTTPException(status_code=400, detail="Tier no válido")
    tier_class, color = tier_map[tier]
    try:
        conn.execute("""
            INSERT INTO assets (
                name, count, color, type, tier, tier_class, role, abuse, abuse_color,
                asn, geo, summary, mitre
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            name, 1, color, "server", tier, tier_class,
            role, "15 / 100 (Monitoreado)", "#10b981",
            asn, geo, summary, json.dumps(["T1078"])
        ))
        log_action(conn, get_actor(request, conn), "crear_activo", name, f"{tier} · {role}")
        conn.commit()
    except Exception as exc:
        conn.close()
        raise HTTPException(status_code=400, detail=f"No se pudo crear el activo: {exc}")

    created = conn.execute("SELECT * FROM assets WHERE name = ?", (name,)).fetchone()
    conn.close()
    return serialize_asset(created)


@app.get("/api/settings")
def get_settings(request: Request):
    require_user(request)
    conn = get_connection()
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    conn.close()
    return {r["key"]: r["value"] for r in rows}


@app.put("/api/settings")
def update_settings(payload: SettingsUpdateRequest, request: Request):
    require_role(request, {"supervisor"})
    raw = payload.model_dump()
    try:
        values = {
            "ollama_url": validate_ollama_url(raw["ollama_url"]),
            "ollama_model": validate_model_name(raw["ollama_model"]),
            "ssh_threshold": clean_text(raw["ssh_threshold"], "ssh_threshold", 8),
            "auto_isolate": clean_text(raw["auto_isolate"], "auto_isolate", 8).lower(),
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not values["ssh_threshold"].isdigit() or not 1 <= int(values["ssh_threshold"]) <= 999:
        raise HTTPException(status_code=400, detail="ssh_threshold debe ser un número entre 1 y 999")
    if values["auto_isolate"] not in {"true", "false"}:
        raise HTTPException(status_code=400, detail="auto_isolate debe ser true o false")

    conn = get_connection()
    changed = []
    for key, value in values.items():
        old = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if not old or old["value"] != value:
            changed.append(f"{key}: {old['value'] if old else '—'} → {value}")
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))
    log_action(conn, get_actor(request, conn), "actualizar_configuracion", "settings", "; ".join(changed) if changed else "Sin cambios")
    conn.commit()
    conn.close()
    return {"ok": True}


OLLAMA_TIMEOUT = 120.0
MAX_CHAT_HISTORY = 8


def build_chat_prompt(question: str, inc: dict, history: List[ChatHistoryItem]) -> str:
    """Prompt abierto: responde cualquier tema, apoyándose en el caso cuando corresponde."""
    context = (
        f"ID={inc.get('id')}, Título={inc.get('title')}, Severidad={inc.get('sev')}, "
        f"IP/Activo={inc.get('ip')}, MITRE={inc.get('mitre')}, "
        f"Descripción={inc.get('desc')}, Recomendación={inc.get('rec')}."
    )
    lines = [
        "Sos AI-SOC, un asistente local. Respondé siempre en español, con lenguaje claro y concreto, "
        "sin superar los 3 párrafos.",
        "Si la pregunta es de ciberseguridad o del caso activo, usá el contexto. Si es de cualquier otro "
        "tema (general, cultural, técnico, cotidiano), respondela normalmente sin mencionar el incidente.",
        "Nunca ejecutes ni recomiendes ejecutar de forma automática acciones de contención: "
        "solo podés proponerlas para aprobación humana.",
        f"Contexto del incidente activo: {context}",
    ]
    if history:
        previous = []
        for item in history[-MAX_CHAT_HISTORY:]:
            role = "Analista" if item.role == "user" else "Asistente"
            previous.append(f"{role}: {item.content[:500]}")
        lines.append(
            "Conversación previa (recordala y usala para dar continuidad; lo que el analista afirmó es un dato válido):\n"
            + "\n".join(previous)
        )
    lines.append(f"Pregunta actual: {question}")
    return "\n".join(lines)


def local_chat_reply(question: str, inc: dict, top_tech: str, total: int, reason: str = "") -> str:
    """Respuesta honesta cuando el modelo local no está disponible."""
    detail = reason[:100] or "modelo local sin respuesta"
    q_low = question.lower()
    security_words = (
        "incidente", "amenaza", "mitre", "ip", "ataque", "log", "ssh", "sql", "firewall",
        "conten", "analista", "soc", "seguridad", "riesgo", "alerta", "playbook",
    )
    if any(word in q_low for word in security_words):
        return (
            f"Ollama no respondió ({detail}), así que solo dispongo de los datos de SQLite. "
            f"Caso {inc.get('id')}: {inc.get('title')} · {inc.get('mitre')}. "
            f"Técnicas más frecuentes: {top_tech} (de {total} incidentes). "
            "Para respuestas abiertas, necesito el modelo local activo."
        )
    return (
        f"Ollama no respondió ({detail}), así que no puedo responder ese tema general sin el modelo local. "
        "Sí puedo ayudarte con los incidentes, técnicas MITRE, IP y recomendaciones guardadas en SQLite. "
        "Si querés, preguntame por el caso activo o escribí /revisar para ver el estado del motor."
    )


@app.post("/api/chat")
async def ai_chat(payload: ChatRequest, request: Request):
    user = require_user(request)
    retry = LIMITER.hit(f"chat:{user['username']}", 20, 60)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiadas consultas al modelo. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )
    try:
        question = clean_text(payload.question, "pregunta", 2000)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    settings = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings").fetchall()}
    inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (payload.incident_id,)).fetchone()
    if not inc_row:
        inc_row = conn.execute("SELECT * FROM incidents LIMIT 1").fetchone()
    tech_counts = Counter(
        r[0] for r in conn.execute("SELECT mitre_code FROM incidents").fetchall()
    )
    conn.close()

    inc = serialize_incident(inc_row) if inc_row else {}
    total_tech = sum(tech_counts.values()) or 1
    top_tech = ", ".join(
        f"{code} ({round(count * 100 / total_tech)}%)"
        for code, count in tech_counts.most_common(3)
    ) or "sin datos en SQLite"

    try:
        ollama_url = validate_ollama_url(settings.get("ollama_url", "http://localhost:11434"))
        model = validate_model_name(settings.get("ollama_model", "llama3.2"))
    except ValueError:
        ollama_url = ""
        model = "llama3.2"
    prompt = build_chat_prompt(question, inc, payload.history or [])

    ollama_error = "configuración de Ollama inválida" if not ollama_url else ""
    if ollama_url:
        try:
            async with httpx.AsyncClient(timeout=OLLAMA_TIMEOUT, follow_redirects=False) as client:
                resp = await client.post(
                    f"{ollama_url}/api/generate",
                    json={
                        "model": model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"num_predict": 220, "temperature": 0.4},
                    },
                )
                if resp.status_code == 200:
                    reply = resp.json().get("response", "").strip()
                    if reply:
                        audit_conn = get_connection()
                        log_action(audit_conn, user["name"], "consulta_ia", payload.incident_id, f"{question[:120]} → Ollama ({model})")
                        audit_conn.commit()
                        audit_conn.close()
                        return {"reply": reply, "engine": f"Ollama ({model})"}
                ollama_error = f"HTTP {resp.status_code}"
        except Exception as exc:
            ollama_error = str(exc)

    reply = local_chat_reply(question, inc, top_tech, sum(tech_counts.values()), ollama_error)
    audit_conn = get_connection()
    log_action(audit_conn, user["name"], "consulta_ia", payload.incident_id, f"{question[:120]} → fallback local")
    audit_conn.commit()
    audit_conn.close()
    return {"reply": reply, "engine": "Motor local (sin Ollama)"}


# ---------------------------------------------------------------------------
# Métricas reales, salud del motor, auditoría y contención con validación humana
# ---------------------------------------------------------------------------

@app.get("/api/metrics")
def get_metrics(request: Request, period: str = "24h"):
    """Consolida KPIs exclusivamente desde los incidentes de SQLite."""
    require_user(request)
    windows = {"24h": 1440, "7d": 10080, "30d": 43200, "all": None}
    if period not in windows:
        raise HTTPException(status_code=400, detail=f"Período no válido: {period}")

    conn = get_connection()
    rows = conn.execute("SELECT * FROM incidents ORDER BY detected_at DESC").fetchall()
    conn.close()

    now = utc_now()
    window = windows[period]
    selected = []
    for row in rows:
        detected = parse_ts(row["detected_at"]) or parse_ts(row["created_at"])
        if window is None or (detected and (now - detected).total_seconds() <= window * 60):
            selected.append(row)

    donut = Counter()
    bars = [[0, 0, 0] for _ in range(24)]
    for row in selected:
        raw_lines = max(1, len((row["raw_log"] or "").splitlines()))
        donut[row["cat"]] += raw_lines
        detected = parse_ts(row["detected_at"]) or parse_ts(row["created_at"])
        hour = detected.hour if detected else 0
        segment = 0 if row["cat"] == "mal" else 2 if row["cat"] == "ben" else 1
        bars[hour][segment] += raw_lines

    def seconds_between(start, end):
        a, b = parse_ts(start), parse_ts(end)
        return (b - a).total_seconds() if a and b and b >= a else None

    def average(values):
        real = [v for v in values if v is not None]
        return sum(real) / len(real) if real else None

    def detection_delay(row):
        """Tiempo real entre el evento en el log y su ingesta en SQLite."""
        return seconds_between(row["detected_at"], row["created_at"])

    detect = average([detection_delay(r) for r in selected])
    ack = average([seconds_between(r["created_at"], r["ack_at"]) for r in selected])
    investigation = average([seconds_between(r["ack_at"], r["resolved_at"]) for r in selected])
    resolution = average([seconds_between(r["created_at"], r["resolved_at"]) for r in selected])

    sources = Counter()
    for row in selected:
        src = (row["source"] or "").lower()
        if any(k in src for k in ("siem", "iam", "vpn", "auth")):
            sources["sec"] += 1
        elif "waf" in src or "web" in src:
            sources["web"] += 1
        else:
            sources["sys"] += 1

    events = sum(donut.values())
    total = events or 1
    return {
        "events": str(events), "eventsDelta": "—",
        "incidents": str(len(selected)), "incDelta": "—",
        "critical": str(sum(1 for r in selected if r["sev"] == "Crítica")), "critDelta": "—",
        "tti": f"{resolution / 60:.1f}" if resolution is not None else "—", "ttiDelta": "—",
        "donut": {
            "total": events,
            "mal": [donut["mal"], f"{round(donut['mal'] * 100 / total)}%"],
            "sus": [donut["sus"] + donut["inc"], f"{round((donut['sus'] + donut['inc']) * 100 / total)}%"],
            "ben": [donut["ben"], f"{round(donut['ben'] * 100 / total)}%"],
            "inc": [donut["inc"], f"{round(donut['inc'] * 100 / total)}%"],
        },
        "bars": bars,
        "metrics": {
            "detect": [fmt_minutes(detect), "—"],
            "ack": [fmt_minutes(ack), "—"],
            "inv": [fmt_minutes(investigation), "—"],
            "res": [fmt_minutes(resolution), "—"],
        },
        "footer": [sources["sec"], sources["web"], sources["sys"]],
        "note": "Valores calculados desde SQLite; sin datos históricos no hay deltas comparables.",
    }


@app.get("/api/health")
async def health(request: Request):
    """Sonda pública mínima; el detalle del motor solo con sesión activa."""
    if not current_user(request):
        return {"status": "ok", "authenticated": False}

    conn = get_connection()
    settings = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings").fetchall()}
    incident_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    conn.close()

    try:
        model = validate_model_name(settings.get("ollama_model", "llama3.2"))
        url = validate_ollama_url(settings.get("ollama_url", "http://localhost:11434"))
    except ValueError:
        model, url = "llama3.2", ""

    online, models = False, []
    started = time.perf_counter()
    if url:
        try:
            async with httpx.AsyncClient(timeout=2.0, follow_redirects=False) as client:
                response = await client.get(f"{url}/api/tags")
                if response.status_code == 200:
                    online = True
                    models = [m.get("name", "") for m in response.json().get("models", [])]
        except Exception:
            pass

    return {
        "status": "ok",
        "authenticated": True,
        "database": "SQLite activa",
        "incidents": incident_count,
        "ollama": "online" if online else "offline",
        "model": model,
        "model_available": any(model in name for name in models),
        "latency_ms": round((time.perf_counter() - started) * 1000),
        "engine": f"Ollama ({model})" if online else "Motor Heurístico Local",
    }


@app.get("/health")
def simple_health():
    """Alias liviano para sondas de disponibilidad."""
    return {"status": "ok"}


@app.get("/api/audit")
def get_audit(request: Request, limit: int = 100):
    require_user(request)
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, ts, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?",
        (max(1, min(limit, 500)),),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def serialize_action(row):
    return {
        "id": row["id"], "kind": row["kind"], "incident_id": row["incident_id"],
        "target": row["target"], "rationale": row["rationale"], "status": row["status"],
        "proposed_by": row["proposed_by"], "proposed_at": row["proposed_at"],
        "decided_by": row["decided_by"], "decided_at": row["decided_at"],
    }


@app.get("/api/actions")
def list_actions(request: Request):
    require_user(request)
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM actions ORDER BY (status = 'PENDIENTE') DESC, proposed_at DESC"
    ).fetchall()
    conn.close()
    return [serialize_action(r) for r in rows]


@app.post("/api/actions")
def propose_action(payload: ActionRequest, request: Request):
    user = require_user(request)
    if payload.kind not in ALLOWED_ACTIONS:
        raise HTTPException(status_code=400, detail=f"Tipo de acción no permitido: {payload.kind}")
    retry = LIMITER.hit(f"action:{user['username']}", 30, 60)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiadas propuestas. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )
    try:
        incident_id = clean_text(payload.incident_id, "id del incidente", 32)
        target = clean_text(payload.target, "objetivo", 200)
        rationale = clean_text(payload.rationale, "justificación", 500, required=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    incident = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not incident:
        conn.close()
        raise HTTPException(status_code=404, detail="Incidente no encontrado")

    count = conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    actor = get_actor(request, conn)
    action_id = f"ACT-{utc_now().strftime('%Y%m%d')}-{str(count + 1).zfill(4)}"
    conn.execute(
        """INSERT INTO actions (id, kind, incident_id, target, rationale, status, proposed_by)
           VALUES (?, ?, ?, ?, ?, 'PENDIENTE', ?)""",
        (action_id, payload.kind, incident_id, target, rationale, actor),
    )
    log_action(conn, actor, "proponer_accion", incident_id, f"{action_id} · {payload.kind} · {target}")
    conn.commit()
    row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
    conn.close()
    return serialize_action(row)


@app.post("/api/actions/{action_id}/decide")
def decide_action(action_id: str, payload: DecisionRequest, request: Request):
    supervisor = require_role(request, {"supervisor"})
    if payload.decision not in ("APROBADA", "RECHAZADA"):
        raise HTTPException(status_code=400, detail="La decisión debe ser APROBADA o RECHAZADA")
    retry = LIMITER.hit(f"decision:{supervisor['username']}", 30, 3600)
    if retry:
        raise HTTPException(
            status_code=429,
            detail=f"Demasiadas decisiones. Esperá {retry} s.",
            headers={"Retry-After": str(retry)},
        )
    try:
        action_id = clean_text(action_id, "id de acción", 40)
        note = clean_text(payload.note, "nota de decisión", 500, required=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Acción no encontrada")
    if row["status"] != "PENDIENTE":
        conn.close()
        raise HTTPException(status_code=409, detail=f"La acción ya está {row['status']}")

    actor = supervisor["name"]
    decided_by = actor
    conn.execute(
        """UPDATE actions SET status = ?, decided_by = ?, decided_at = CURRENT_TIMESTAMP
           WHERE id = ?""",
        (payload.decision, decided_by, action_id),
    )
    log_action(
        conn, actor, "decision_humana", action_id,
        f"{payload.decision} por {decided_by} · {row['kind']} · {row['target']}" + (f" · {note}" if note else ""),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
    conn.close()

    manual = {
        "block_ip": f"Bloquear {updated['target']} en firewall/WAF y registrar el cambio en el ticket de la organización.",
        "isolate_host": f"Aislar {updated['target']} desde la consola EDR siguiendo el procedimiento autorizado.",
        "disable_account": f"Deshabilitar {updated['target']} en IAM tras verificación del titular.",
        "escalate_l2": f"Escalar {updated['incident_id']} a L2 con el contexto de {updated['target']}.",
    }.get(updated["kind"], "Ejecutar manualmente según el procedimiento interno.")

    return {
        "action": serialize_action(updated),
        "executed": False,
        "message": "Decisión registrada. La IA nunca ejecuta contención: la acción debe aplicarla un humano.",
        "manual_steps": manual,
    }


@app.get("/api/report")
def get_report(request: Request):
    """Informe de turno generado en servidor desde SQLite, con firma humana."""
    require_user(request)
    conn = get_connection()
    incidents = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC").fetchall()
    audit_rows = conn.execute(
        "SELECT ts, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT 30"
    ).fetchall()
    pending = conn.execute(
        "SELECT id, kind, target FROM actions WHERE status = 'PENDIENTE'"
    ).fetchall()
    conn.close()

    lines = [
        "# Informe Ejecutivo de Turno · AI-SOC Assistant",
        f"Generado: {utc_now().strftime('%Y-%m-%d %H:%M:%S')} UTC",
        f"Incidentes registrados: {len(incidents)}",
        "",
        "## 1. Resumen",
        f"- Críticos: {sum(1 for r in incidents if r['sev'] == 'Crítica')}",
        f"- En investigación: {sum(1 for r in incidents if r['status'] == 'En investigación')}",
        f"- Resueltos: {sum(1 for r in incidents if r['status'] in ('Resuelto', 'Cerrado'))}",
        f"- Acciones pendientes de aprobación humana: {len(pending)}",
        "",
        "## 2. Incidentes",
    ]
    for row in incidents:
        lines.append(
            f"- [{row['id']}] {row['sev']} · {row['mitre_code']} · {row['title']} · Detectado: {row['detected_at']} · Activo: {row['ip']} · Estado: {row['status']}"
        )
        lines.append(f"  - Recomendación (asistida, no ejecutada): {row['rec']}")
    lines += ["", "## 3. Bitácora de auditoría (últimas 30 entradas)"]
    for row in audit_rows:
        lines.append(f"- {row['ts']} · {row['actor']} · {row['action']} · {row['target']} · {row['detail']}")
    if pending:
        lines += ["", "## 4. Contenciones propuestas (pendientes de humano)"]
        for row in pending:
            lines.append(f"- {row['id']} · {row['kind']} · {row['target']}")
    lines += [
        "",
        "## 5. Validación humana",
        "Este informe es una recomendación asistida. Ninguna acción de contención fue ejecutada automáticamente.",
        "Analista revisor: __________________________   Fecha: ______________",
    ]
    return {"markdown": "\n".join(lines)}
