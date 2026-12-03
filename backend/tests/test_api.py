"""Pruebas locales del AI-SOC Assistant (sin servicios externos)."""

import json
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

import database
import main

L1_USER = ("l1", "SocL1_2026!")
SUP_USER = ("supervisor", "SocSup_2026!")


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Cada prueba usa una SQLite temporal para no modificar soc_operations.db."""
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "soc_test.db")
    # Claves de prueba inyectadas por entorno: el código nunca las escribe.
    monkeypatch.setenv("SOC_L1_PASSWORD", L1_USER[1])
    monkeypatch.setenv("SOC_SUPERVISOR_PASSWORD", SUP_USER[1])
    main.LIMITER.clear()
    database.init_db()
    with TestClient(main.app) as test_client:
        yield test_client


def login(client, credentials=L1_USER):
    response = client.post(
        "/api/auth/login", json={"username": credentials[0], "password": credentials[1]}
    )
    assert response.status_code == 200
    return response.json()


def test_root_serves_dashboard(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "SOC Operations Dashboard" in response.text


def test_incidents_and_assets_come_from_sqlite(client):
    login(client)
    incidents = client.get("/api/incidents").json()
    assets = client.get("/api/assets").json()
    assert len(incidents) == 4
    assert {item["id"] for item in incidents} == {"INV-001", "INV-002", "INV-003", "INV-004"}
    assert len(assets) == 5


def test_metrics_are_derived_from_database(client):
    login(client)
    metrics = client.get("/api/metrics?period=all").json()
    assert metrics["incidents"] == "4"
    assert metrics["critical"] == "1"
    assert int(metrics["events"]) >= 4
    assert metrics["donut"]["total"] == int(metrics["events"])
    assert len(metrics["bars"]) == 24
    assert sum(sum(bucket) for bucket in metrics["bars"]) == int(metrics["events"])
    assert sum(metrics["footer"]) <= 4
    assert client.get("/api/metrics?period=nope").status_code == 400


def test_ingest_deduplicates_and_writes_audit(client):
    login(client)
    raw = "Nov 27 15:42:01 gw sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2"
    response = client.post(
        "/api/ingest",
        json={"raw_log": raw},
        headers={"X-Analyst": "Tester L1"},
    )
    assert response.status_code == 200
    created = response.json()
    assert created["mitreCode"] == "T1110"

    duplicate = client.post("/api/ingest", json={"raw_log": raw})
    assert duplicate.status_code == 409

    audit = client.get("/api/audit").json()
    assert any(entry["action"] == "ingesta_log" for entry in audit)
    assert any(entry["action"] == "ingesta_duplicada" for entry in audit)
    assert any(entry["actor"] == "Analista L1" for entry in audit)


def test_incident_update_sets_timestamps_and_is_audited(client):
    login(client)
    response = client.patch(
        "/api/incidents/INV-002",
        json={"status": "En investigación", "assignee": "Tester L1"},
        headers={"X-Analyst": "Tester L1"},
    )
    assert response.status_code == 200
    audit = client.get("/api/audit").json()
    assert any(
        entry["action"] == "actualizar_incidente" and entry["actor"] == "Analista L1"
        for entry in audit
    )
    assert client.patch("/api/incidents/INV-002", json={"status": "Invalido"}).status_code == 400


def test_containment_requires_human_decision_and_is_never_executed(client):
    login(client)
    proposed = client.post(
        "/api/actions",
        json={
            "kind": "block_ip",
            "incident_id": "INV-001",
            "target": "192.168.1.50",
            "rationale": "Fuerza bruta SSH",
        },
        headers={"X-Analyst": "Tester L1"},
    )
    assert proposed.status_code == 200
    action = proposed.json()
    assert action["status"] == "PENDIENTE"

    assert client.post(
        "/api/actions",
        json={"kind": "nuke", "incident_id": "INV-001", "target": "x"},
    ).status_code == 400

    denied = client.post(
        f"/api/actions/{action['id']}/decide", json={"decision": "APROBADA"}
    )
    assert denied.status_code == 403

    login(client, SUP_USER)
    decided = client.post(
        f"/api/actions/{action['id']}/decide",
        json={"decision": "APROBADA", "decided_by": "Intruso"},
    )
    assert decided.status_code == 200
    body = decided.json()
    assert body["executed"] is False
    assert body["action"]["decided_by"] == "Supervisor SOC"
    assert "firewall" in body["manual_steps"].lower()

    assert client.post(
        f"/api/actions/{action['id']}/decide", json={"decision": "RECHAZADA"}
    ).status_code == 409


def test_report_and_health(client):
    login(client)
    markdown = client.get("/api/report").json()["markdown"]
    assert "INV-001" in markdown
    assert "Validación humana" in markdown
    assert "Analista revisor" in markdown

    health = client.get("/api/health").json()
    assert health["database"] == "SQLite activa"
    assert health["incidents"] == 4
    assert health["ollama"] in ("online", "offline")


def test_writes_require_session_and_header_cannot_spoof_identity(client):
    raw = "sshd: Failed password for root from 9.9.9.9"
    unauthenticated = client.post(
        "/api/ingest",
        json={"raw_log": raw},
        headers={"X-Analyst": "Falso Supervisor"},
    )
    assert unauthenticated.status_code == 401

    login(client)
    client.post("/api/ingest", json={"raw_log": raw})
    audit = client.get("/api/audit").json()
    assert all(entry["actor"] != "Falso Supervisor" for entry in audit)
    assert any(entry["actor"] == "Analista L1" for entry in audit)


def test_detection_time_comes_from_the_log(client):
    login(client)
    raw = "Nov 27 15:42:01 gw sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2"
    created = client.post("/api/ingest", json={"raw_log": raw}).json()
    assert created["detectedAt"].endswith("15:42:01")

    metrics = client.get("/api/metrics?period=all").json()
    assert sum(metrics["bars"][15]) >= 1

    assert main.extract_detected_at("2026-11-27T03:14:09Z").hour == 3
    assert main.extract_detected_at("27/Nov/2026:14:35:04 -0300]").hour == 14
    assert main.extract_detected_at(
        "Dec 01 09:10:11 gw sshd[1]: Failed password", datetime(2026, 11, 27)
    ).month == 12
    assert main.extract_detected_at(
        "Dec 31 23:59:59 gw sshd[1]: Failed password", datetime(2026, 1, 2)
    ).year == 2025


def test_only_supervisor_changes_settings(client):
    payload = {
        "ollama_url": "http://localhost:11434",
        "ollama_model": "llama3.2",
        "ssh_threshold": "5",
        "auto_isolate": "false",
    }
    assert client.put("/api/settings", json=payload).status_code == 401

    login(client)
    assert client.put("/api/settings", json=payload).status_code == 403

    login(client, SUP_USER)
    assert client.put("/api/settings", json=payload).status_code == 200


def test_password_can_be_changed_locally(client):
    login(client)
    response = client.post(
        "/api/auth/password",
        json={"current_password": L1_USER[1], "new_password": "NuevaClaveSegura_2026"},
    )
    assert response.status_code == 200
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"username": "l1", "password": L1_USER[1]}).status_code == 401
    assert login(client, ("l1", "NuevaClaveSegura_2026"))["role"] == "L1"


def test_incident_notes_use_session_actor(client):
    login(client)
    response = client.post(
        "/api/incidents/INV-001/notes",
        json={"note": "Confirmé el log en auth.log y escalo a L2."},
        headers={"X-Analyst": "Analista Inventado"},
    )
    assert response.status_code == 200
    created = response.json()
    assert created["incident_id"] == "INV-001"
    assert created["actor"] == "Analista L1"
    assert created["note"].startswith("Confirmé")

    notes = client.get("/api/incidents/INV-001/notes").json()
    assert len(notes) == 1
    assert notes[0]["actor"] == "Analista L1"
    assert any(
        entry["action"] == "agregar_nota" and entry["actor"] == "Analista L1"
        for entry in client.get("/api/audit").json()
    )


def test_incident_notes_validate_and_require_session(client):
    assert client.post("/api/incidents/INV-001/notes", json={"note": "hola"}).status_code == 401
    login(client)
    assert client.post("/api/incidents/INV-001/notes", json={"note": "   "}).status_code == 400
    assert client.post("/api/incidents/INV-999/notes", json={"note": "hola"}).status_code == 404
    assert client.get("/api/incidents/INV-001/notes").status_code == 200


def test_playbooks_are_technique_specific_and_human_approved(client):
    login(client)
    seed = client.get("/api/incidents").json()
    ssh = next(item for item in seed if item["id"] == "INV-001")
    texts = " ".join(step["text"] for step in ssh["playbook"])
    assert "Proponer bloqueo perimetral" in texts
    assert "aprobación del supervisor" in texts
    assert ssh["playbook"][0]["done"] is True

    login(client)
    created = client.post(
        "/api/ingest",
        json={"raw_log": "GET /users?id=1 UNION SELECT password FROM users sqlmap 10.20.30.40"},
    ).json()
    texts = " ".join(step["text"] for step in created["playbook"])
    assert created["mitreCode"] == "T1190"
    assert "User-Agent 'sqlmap'" in texts
    assert "aprobación humana" in texts
    assert "Ejecutar contención inicial" not in texts


def test_chat_prompt_is_open_and_keeps_history():
    inc = {"id": "INV-001", "title": "SSH", "sev": "Crítica", "ip": "192.168.1.50",
           "mitre": "T1110", "desc": "Intentos fallidos", "rec": "Proponer bloqueo"}
    history = [
        main.ChatHistoryItem(role="user", content="Hola"),
        main.ChatHistoryItem(role="assistant", content="Hola, ¿en qué te ayudo?"),
    ]
    prompt = main.build_chat_prompt("¿Qué es la fotosíntesis?", inc, history)
    assert "¿Qué es la fotosíntesis?" in prompt
    assert "sin mencionar el incidente" in prompt
    assert "Conversación previa" in prompt
    assert "Analista: Hola" in prompt
    assert "Asistente: Hola, ¿en qué te ayudo?" in prompt


def test_local_fallback_does_not_repeat_canned_incident_for_general_questions():
    reply = main.local_chat_reply("¿Cómo hago un café con leche?", {}, "sin datos", 0, "sin modelo")
    assert "no puedo responder ese tema general" in reply
    assert "Acción recomendada" not in reply


def test_chat_answers_unprogrammed_question_with_ollama(client, monkeypatch):
    captured = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"response": "La capital de Francia es París."}

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json):
            captured["url"] = url
            captured["prompt"] = json["prompt"]
            return FakeResponse()

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    login(client)
    response = client.post(
        "/api/chat",
        json={
            "question": "¿Cuál es la capital de Francia?",
            "incident_id": "INV-001",
            "history": [{"role": "user", "content": "Hola"}],
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["reply"] == "La capital de Francia es París."
    assert data["engine"].startswith("Ollama")
    assert "¿Cuál es la capital de Francia?" in captured["prompt"]
    assert "Conversación previa" in captured["prompt"]

    assert client.post("/api/chat", json={"question": "   "}).status_code == 400


def test_parser_maps_techniques():
    assert main.analyze_raw_log("GET ?id=1 UNION SELECT password FROM users")["mitre_code"] == "T1190"
    assert main.analyze_raw_log("powershell.exe -enc JABjAGwAaQBlAG4AdAA=")["mitre_code"] == "T1059.001"
    assert main.analyze_raw_log("sshd: Failed password for root from 10.0.0.1")["mitre_code"] == "T1110"
    assert main.analyze_raw_log("login fuera de horario")["mitre_code"] == "T1078"


# ---------------------------------------------------------------------------
# Endurecimiento: defensa en profundidad sin romper el uso local
# ---------------------------------------------------------------------------

def test_all_api_reads_require_session(client):
    protected = [
        "/api/incidents", "/api/assets", "/api/settings", "/api/metrics",
        "/api/audit", "/api/actions", "/api/report",
        "/api/incidents/INV-001/notes",
    ]
    for path in protected:
        assert client.get(path).status_code == 401, path

    # La sonda mínima sigue disponible para monitoreo, sin filtrar datos.
    probe = client.get("/health").json()
    assert probe == {"status": "ok"}
    public = client.get("/api/health").json()
    assert public == {"status": "ok", "authenticated": False}


def test_docs_are_disabled_and_security_headers_are_present(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
    response = client.get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self' 'sha256-" in csp
    assert "script-src 'self' 'unsafe-inline'" not in csp
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_ollama_url_is_restricted_to_localhost_even_if_stored(client, monkeypatch):
    import security

    for bad in (
        "http://169.254.169.254/latest/meta-data",
        "http://localhost:11434/../../admin",
        "https://localhost:11434",
        "http://localhost:8080",
        "http://user:pass@localhost:11434",
        "http://evil.localhost.attacker.com:11434",
    ):
        with pytest.raises(ValueError):
            security.validate_ollama_url(bad)

    assert security.validate_ollama_url("http://127.0.0.1:11434/") == "http://127.0.0.1:11434"
    assert security.validate_ollama_url("http://[::1]:11434") == "http://[::1]:11434"

    login(client, SUP_USER)
    payload = {
        "ollama_url": "http://169.254.169.254/latest/meta-data",
        "ollama_model": "llama3.2",
        "ssh_threshold": "5",
        "auto_isolate": "false",
    }
    assert client.put("/api/settings", json=payload).status_code == 400
    assert client.get("/api/settings").json()["ollama_url"] == "http://localhost:11434"


def test_chat_never_calls_an_external_url(client, monkeypatch):
    captured = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"response": "Respuesta local"}

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            captured["follow_redirects"] = kwargs.get("follow_redirects")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json):
            captured["url"] = url
            return FakeResponse()

        async def get(self, url):
            captured["tags_url"] = url
            return FakeResponse()

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    conn = database.get_connection()
    conn.execute("UPDATE settings SET value = ? WHERE key = 'ollama_url'", ("http://10.0.0.1:11434",))
    conn.commit()
    conn.close()

    login(client)
    response = client.post("/api/chat", json={"question": "Hola"})
    assert response.status_code == 200
    # La URL envenenada se descarta: nunca se contacta al host externo.
    assert captured.get("url") is None

    conn = database.get_connection()
    conn.execute("UPDATE settings SET value = ? WHERE key = 'ollama_url'", ("http://localhost:11434",))
    conn.commit()
    conn.close()
    assert client.post("/api/chat", json={"question": "Hola de nuevo"}).status_code == 200
    assert captured["url"] == "http://localhost:11434/api/generate"
    assert captured["follow_redirects"] is False
    assert client.get("/api/health").status_code == 200
    assert captured["tags_url"] == "http://localhost:11434/api/tags"


def test_stored_xss_is_escaped_on_ingest(client):
    login(client)
    payload = "<script>alert('xss')</script> sshd: Failed password for root from 8.8.4.4"
    created = client.post("/api/ingest", json={"raw_log": payload}).json()
    assert "<script>" not in created["rawLog"]
    assert "&lt;script&gt;" in created["rawLog"]
    assert "<script>" not in json.dumps(client.get("/api/incidents").json())


def test_input_validation_rejects_control_chars_and_oversized_payloads(client):
    login(client)
    assert client.patch(
        "/api/incidents/INV-001", json={"assignee": "Analista\u0000malicioso"}
    ).status_code == 400
    assert client.post(
        "/api/incidents/INV-001/notes", json={"note": "x" * 2001}
    ).status_code == 422
    oversized = "A" * (main.MAX_BODY_BYTES + 1)
    response = client.post("/api/ingest", json={"raw_log": oversized})
    assert response.status_code == 413


def test_origin_allowlist_blocks_cross_site_writes(client):
    login(client)
    response = client.post(
        "/api/ingest",
        json={"raw_log": "sshd: Failed password for root from 1.2.3.4"},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert client.get("/api/incidents").status_code == 200


def test_failed_logins_are_audited_and_locked(client):
    for _ in range(5):
        assert client.post(
            "/api/auth/login", json={"username": "l1", "password": "incorrecta"}
        ).status_code == 401
    locked = client.post(
        "/api/auth/login", json={"username": "l1", "password": L1_USER[1]}
    )
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) > 0

    # El bloqueo es por usuario+IP: otro usuario local puede seguir trabajando.
    login(client, SUP_USER)
    audit = client.get("/api/audit").json()
    assert any(entry["action"] == "inicio_sesion_fallido" for entry in audit)


def test_password_change_revokes_existing_sessions(client):
    login(client)
    token = client.cookies.get("soc_session")
    assert token
    response = client.post(
        "/api/auth/password",
        json={"current_password": L1_USER[1], "new_password": "OtraClaveSegura_2027"},
    )
    assert response.status_code == 200
    assert response.json()["sesiones_revocadas"] is True
    client.cookies.set("soc_session", token)
    assert client.get("/api/auth/me").status_code == 401


def test_login_cookie_is_hardened_and_short_passwords_are_rejected(client):
    response = client.post(
        "/api/auth/login", json={"username": L1_USER[0], "password": L1_USER[1]}
    )
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "secure" not in cookie  # HTTP local; en HTTPS se activa automáticamente

    assert client.post(
        "/api/auth/password",
        json={"current_password": L1_USER[1], "new_password": "cortita1"},
    ).status_code == 400
    assert client.post(
        "/api/auth/password",
        json={"current_password": L1_USER[1], "new_password": "solo-letras-sin-numeros"},
    ).status_code == 400
