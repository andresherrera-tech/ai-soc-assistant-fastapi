import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from playbooks import build_playbook

DB_PATH = Path(__file__).parent / "soc_operations.db"


def hash_password(password: str) -> str:
    """PBKDF2 local: sin servicios externos ni contraseñas en texto plano."""
    salt = secrets.token_bytes(16)
    iterations = 200_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            sev TEXT NOT NULL,
            sev_class TEXT NOT NULL,
            cat TEXT NOT NULL,
            mitre_code TEXT NOT NULL,
            title TEXT NOT NULL,
            ip TEXT NOT NULL,
            ago TEXT NOT NULL,
            mitre TEXT NOT NULL,
            source TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pendiente',
            assignee TEXT DEFAULT 'Sin asignar',
            desc TEXT NOT NULL,
            rec TEXT NOT NULL,
            kill_chain TEXT NOT NULL,
            raw_log TEXT NOT NULL,
            playbook TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            color TEXT NOT NULL,
            type TEXT NOT NULL,
            tier TEXT NOT NULL,
            tier_class TEXT NOT NULL,
            role TEXT NOT NULL,
            abuse TEXT NOT NULL,
            abuse_color TEXT NOT NULL,
            asn TEXT NOT NULL,
            geo TEXT NOT NULL,
            summary TEXT NOT NULL,
            mitre TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            actor TEXT NOT NULL DEFAULT 'analista-local',
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            detail TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('L1', 'supervisor')),
            password_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS actions (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            incident_id TEXT NOT NULL,
            target TEXT NOT NULL,
            rationale TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'PENDIENTE',
            proposed_by TEXT NOT NULL DEFAULT 'analista-local',
            proposed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            decided_by TEXT,
            decided_at TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS incident_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            actor TEXT NOT NULL,
            note TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT NOT NULL,
            ip TEXT NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0,
            locked_until TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (username, ip)
        )
    """)

    columns = {row[1] for row in cur.execute("PRAGMA table_info(incidents)").fetchall()}
    for column, ddl in (
        ("updated_at", "ALTER TABLE incidents ADD COLUMN updated_at TIMESTAMP"),
        ("ack_at", "ALTER TABLE incidents ADD COLUMN ack_at TIMESTAMP"),
        ("resolved_at", "ALTER TABLE incidents ADD COLUMN resolved_at TIMESTAMP"),
        ("raw_hash", "ALTER TABLE incidents ADD COLUMN raw_hash TEXT"),
        ("detected_at", "ALTER TABLE incidents ADD COLUMN detected_at TIMESTAMP"),
    ):
        if column not in columns:
            cur.execute(ddl)
    cur.execute("UPDATE incidents SET updated_at = created_at WHERE updated_at IS NULL")
    cur.execute("UPDATE incidents SET detected_at = created_at WHERE detected_at IS NULL")

    # Actualiza todos los playbooks guardados a su versión por técnica,
    # conservando los pasos que el analista ya había marcado como hechos.
    for row in cur.execute(
        "SELECT id, mitre_code, ip, playbook FROM incidents"
    ).fetchall():
        try:
            old_steps = json.loads(row["playbook"] or "[]")
        except (ValueError, TypeError):
            continue
        if not isinstance(old_steps, list):
            continue
        done = [index for index, step in enumerate(old_steps) if step.get("done")]
        new_steps = build_playbook(row["mitre_code"], row["ip"], done=done)
        if old_steps == new_steps:
            continue
        cur.execute(
            "UPDATE incidents SET playbook = ? WHERE id = ?",
            (json.dumps(new_steps), row["id"]),
        )
        log_action(
            cur, "sistema", "actualizar_playbook", row["id"],
            "Playbook actualizado a versión por técnica con aprobación humana; pasos hechos conservados",
        )

    existing = cur.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    if existing == 0:
        seed_incidents = [
            (
                "INV-001", "Crítica", "sev-critical", "mal", "T1110",
                "Intentos fallidos de acceso SSH", "192.168.1.50", "Hace 5 min",
                "T1110 · Brute Force", "SIEM / auth.log", "Pendiente", "AH",
                "Se registraron 48 intentos fallidos consecutivos de inicio de sesión SSH sobre el usuario root desde 192.168.1.50 en menos de 2 minutos.",
                "Bloquear la IP origen en el firewall perimetral, forzar autenticación por llave SSH y revisar logs de sesiones activas.",
                json.dumps([
                    {"time": "14:41:02", "title": "Reconocimiento puerto 22/TCP", "alert": False},
                    {"time": "14:42:15", "title": "48 fallos auth SSH (T1110)", "alert": True},
                    {"time": "14:43:48", "title": "Bloqueo temporal Fail2Ban", "alert": False},
                    {"time": "14:44:00", "title": "Escalado a cola SOC L1", "alert": True}
                ]),
                'Nov 27 14:42:11 bastion-01 sshd[8821]: <span class="hl-danger">Failed password for invalid user admin</span> from <span class="hl-ip">192.168.1.50</span> port 54122 ssh2\nNov 27 14:42:13 bastion-01 sshd[8821]: <span class="hl-danger">Failed password for root</span> from <span class="hl-ip">192.168.1.50</span> port 54122 ssh2 [preauth]\nNov 27 14:42:15 bastion-01 sshd[8824]: <span class="hl-warn">Disconnecting authenticating user root</span> <span class="hl-ip">192.168.1.50</span> port 54124: Too many authentication failures [preauth]',
                json.dumps(build_playbook("T1110", "192.168.1.50", done=(0,)))
            ),
            (
                "INV-002", "Alta", "sev-high", "mal", "T1190",
                "Posible ataque SQL Injection", "10.0.0.23", "Hace 12 min",
                "T1190 · Exploit Public-Facing Application", "WAF / access.log", "Pendiente", "Sin asignar",
                "Patrón UNION SELECT y payloads de extracción de esquema detectados en el parámetro 'id' del endpoint /api/v1/users.",
                "Activar regla de bloqueo estricto en WAF para 10.0.0.23 y validar consultas parametrizadas en srv-app-01.",
                json.dumps([
                    {"time": "14:34:10", "title": "Fuzzing de parámetros GET", "alert": False},
                    {"time": "14:35:04", "title": "Payload UNION SELECT (T1190)", "alert": True},
                    {"time": "14:35:05", "title": "Respuesta HTTP 500 DB Error", "alert": True},
                    {"time": "14:36:00", "title": "Alerta generada por WAF", "alert": False}
                ]),
                '<span class="hl-ip">10.0.0.23</span> - - [27/Nov/2026:14:35:04 -0300] "GET /api/v1/users?id=1<span class="hl-danger">%27%20UNION%20SELECT%20username,password%20FROM%20users--</span> HTTP/1.1" <span class="hl-warn">500</span> 1420 "-" "sqlmap/1.7.11"',
                json.dumps(build_playbook("T1190", "10.0.0.23"))
            ),
            (
                "INV-003", "Media", "sev-medium", "sus", "T1059.001",
                "Comando PowerShell sospechoso", "172.16.0.10", "Hace 18 min",
                "T1059.001 · PowerShell", "EDR / Sysmon", "En investigación", "AH",
                "Ejecución de powershell.exe con parámetro -EncodedCommand y descarga de script remoto desde dominio no categorizado.",
                "Aislar preventivamente el host desktop-23, decodificar el payload Base64 y verificar persistencia en tareas programadas.",
                json.dumps([
                    {"time": "14:28:19", "title": "Proceso padre winword.exe", "alert": False},
                    {"time": "14:28:21", "title": "Spawn powershell -enc (T1059.001)", "alert": True},
                    {"time": "14:28:24", "title": "Conexión saliente DNS sospechosa", "alert": True},
                    {"time": "14:29:00", "title": "Telemetría Sysmon EventID 1", "alert": False}
                ]),
                'EventID=1 Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" CommandLine="powershell.exe <span class="hl-warn">-NoP -NonI -W Hidden</span> <span class="hl-danger">-EncodedCommand JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==</span>" ParentImage="winword.exe" Host="<span class="hl-ip">172.16.0.10</span>"',
                json.dumps(build_playbook("T1059.001", "172.16.0.10"))
            ),
            (
                "INV-004", "Baja", "sev-low", "ben", "T1078",
                "Acceso anómalo de usuario", "192.168.1.77", "Hace 25 min",
                "T1078 · Valid Accounts", "IAM / VPN Logs", "Pendiente", "Sin asignar",
                "Inicio de sesión exitoso fuera de la franja horaria habitual (03:14 AM) desde una subred interna secundaria.",
                "Confirmar actividad con el propietario de la cuenta y exigir verificación MFA adicional.",
                json.dumps([
                    {"time": "03:14:02", "title": "Solicitud VPN corporativa", "alert": False},
                    {"time": "03:14:09", "title": "Login fuera de horario (T1078)", "alert": True},
                    {"time": "03:14:11", "title": "Desafío MFA aprobado", "alert": False},
                    {"time": "03:15:00", "title": "Registro preventivo UEBA", "alert": False}
                ]),
                '2026-11-27T03:14:09Z iam-vpn[4102]: <span class="hl-warn">Anomalous login window</span> user="m.gomez" src_ip="<span class="hl-ip">192.168.1.77</span>" mfa="PUSH_APPROVED" risk_score=32',
                json.dumps(build_playbook("T1078", "192.168.1.77", done=(0,)))
            )
        ]

        cur.executemany("""
            INSERT INTO incidents (
                id, sev, sev_class, cat, mitre_code, title, ip, ago, mitre, source,
                status, assignee, desc, rec, kill_chain, raw_log, playbook
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, seed_incidents)
        cur.execute("UPDATE incidents SET updated_at = created_at WHERE updated_at IS NULL")

    existing_assets = cur.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
    if existing_assets == 0:
        seed_assets = [
            ("192.168.1.50", 28, "#ef4444", "monitor", "Tier 1", "tier-1",
             "Bastion Host / Gateway SSH", "92 / 100 (Malicioso)", "#ef4444",
             "AS15169 · DMZ-Perimeter", "Frankfurt, DE (Origen Externo)",
             "IP reportada en 14 listas negras de escaneo SSH y fuerza bruta en las últimas 48 horas.",
             json.dumps(["T1110", "T1046"])),
            ("srv-app-01", 17, "#eab308", "server", "Tier 1", "tier-1",
             "Servidor API Producción", "45 / 100 (Bajo Riesgo)", "#eab308",
             "AS64512 · Internal-Prod-VLAN10", "Buenos Aires, AR (Datacenter)",
             "Activo crítico de producción objetivo de intentos de SQL Injection sobre endpoints REST.",
             json.dumps(["T1190", "T1059"])),
            ("desktop-23", 12, "#38bdf8", "monitor", "Tier 3", "tier-3",
             "Estación de Trabajo Finanzas", "68 / 100 (Sospechoso)", "#f97316",
             "AS64512 · Corp-LAN-VLAN20", "Buenos Aires, AR (Oficina Central)",
             "Endpoint Windows 11 con ejecución de comandos PowerShell ofuscados tras apertura de documento.",
             json.dumps(["T1059.001", "T1566"])),
            ("192.168.1.77", 9, "#a855f7", "server", "Tier 2", "tier-2",
             "Concentrador VPN / IAM", "12 / 100 (Confiable)", "#10b981",
             "AS64512 · Internal-Mgmt", "Buenos Aires, AR (Red Interna)",
             "Subred interna administrativa con autenticaciones registradas fuera de horario laboral.",
             json.dumps(["T1078"])),
            ("web-server", 6, "#10b981", "server", "Tier 2", "tier-2",
             "Frontend Portal Público", "18 / 100 (Normal)", "#10b981",
             "AS64512 · DMZ-Web", "Buenos Aires, AR (Datacenter)",
             "Servidor Nginx protegido por WAF; tráfico anómalo mitigado automáticamente.",
             json.dumps(["T1190"]))
        ]
        cur.executemany("""
            INSERT INTO assets (
                name, count, color, type, tier, tier_class, role, abuse, abuse_color,
                asn, geo, summary, mitre
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, seed_assets)

    default_settings = [
        ("ollama_url", "http://localhost:11434"),
        ("ollama_model", "llama3.2"),
        ("ssh_threshold", "5"),
        ("auto_isolate", "false"),
        ("analyst_name", "Analista L1")
    ]
    cur.executemany("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", default_settings)

    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # Sin claves literales en el código: se toman del entorno o se generan
        # al azar y se entregan en un archivo local de un solo uso.
        l1_password = os.getenv("SOC_L1_PASSWORD") or secrets.token_urlsafe(14)
        sup_password = os.getenv("SOC_SUPERVISOR_PASSWORD") or secrets.token_urlsafe(14)
        cur.executemany(
            "INSERT INTO users (username, name, role, password_hash) VALUES (?, ?, ?, ?)",
            [
                ("l1", "Analista L1", "L1", hash_password(l1_password)),
                ("supervisor", "Supervisor SOC", "supervisor", hash_password(sup_password)),
            ],
        )
        if not os.getenv("SOC_L1_PASSWORD") or not os.getenv("SOC_SUPERVISOR_PASSWORD"):
            credentials_file = DB_PATH.parent / ".initial_credentials"
            credentials_file.write_text(
                "Credenciales iniciales (cambiálas y borrá este archivo):\n"
                f"l1: {l1_password}\n"
                f"supervisor: {sup_password}\n",
                encoding="utf-8",
            )
            try:
                credentials_file.chmod(0o600)
            except OSError:
                pass

    cur.execute("DELETE FROM sessions WHERE expires_at < CURRENT_TIMESTAMP")

    conn.commit()
    conn.close()


def log_action(conn, actor: str, action: str, target: str, detail: str) -> None:
    """Registra una operación humana o automática en la bitácora local."""
    conn.execute(
        "INSERT INTO audit_log (actor, action, target, detail) VALUES (?, ?, ?, ?)",
        (actor or "sistema-no-autenticado", action, target, detail),
    )


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(conn, username: str) -> str:
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=8)).replace(tzinfo=None)
    conn.execute(
        "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
        (_token_hash(token), username, expires.strftime("%Y-%m-%d %H:%M:%S")),
    )
    return token


def get_session_user(conn, token):
    if not token:
        return None
    row = conn.execute(
        """SELECT u.username, u.name, u.role
           FROM sessions s JOIN users u ON u.username = s.username
           WHERE s.token_hash = ? AND s.expires_at > CURRENT_TIMESTAMP AND u.active = 1""",
        (_token_hash(token),),
    ).fetchone()
    return dict(row) if row else None


def delete_session(conn, token: str) -> None:
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


def delete_user_sessions(conn, username: str) -> None:
    """Revoca todas las sesiones de un usuario (tras cambio de contraseña)."""
    conn.execute("DELETE FROM sessions WHERE username = ?", (username,))


def purge_expired_sessions(conn) -> None:
    conn.execute("DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP")


def _utc_stamp():
    return datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")


def get_login_state(conn, username: str, ip: str):
    """Devuelve (fallos, segundos_restantes_de_bloqueo)."""
    row = conn.execute(
        "SELECT failures, locked_until FROM login_attempts WHERE username = ? AND ip = ?",
        (username, ip),
    ).fetchone()
    if not row:
        return 0, 0
    locked_until = row["locked_until"]
    if not locked_until:
        return row["failures"], 0
    try:
        until = datetime.strptime(locked_until, "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return row["failures"], 0
    remaining = int((until - datetime.strptime(_utc_stamp(), "%Y-%m-%d %H:%M:%S")).total_seconds())
    if remaining <= 0:
        conn.execute(
            "UPDATE login_attempts SET failures = 0, locked_until = NULL WHERE username = ? AND ip = ?",
            (username, ip),
        )
        return 0, 0
    return row["failures"], remaining


def record_login_failure(conn, username: str, ip: str, lock_after: int = 5, lock_minutes: int = 15):
    """Cuenta el fallo y bloquea temporalmente al superar el umbral."""
    failures, _ = get_login_state(conn, username, ip)
    failures += 1
    locked_until = None
    if failures >= lock_after:
        until = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=lock_minutes)
        locked_until = until.strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """INSERT INTO login_attempts (username, ip, failures, locked_until, updated_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(username, ip) DO UPDATE SET
             failures = excluded.failures,
             locked_until = excluded.locked_until,
             updated_at = excluded.updated_at""",
        (username, ip, failures, locked_until, _utc_stamp()),
    )
    return failures, bool(locked_until)


def clear_login_failures(conn, username: str, ip: str) -> None:
    conn.execute(
        "DELETE FROM login_attempts WHERE username = ? AND ip = ?", (username, ip)
    )
