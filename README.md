# AI-SOC Assistant · Tier 1 Operations Platform

Plataforma SOC L1 local: ingesta y correlación de logs, mapeo MITRE ATT&CK,
Context Memory, asistente con Ollama y **contención siempre validada por un humano**.

Sin servicios pagos, sin cuentas externas: Python + FastAPI + SQLite + Ollama local.

## Ejecución

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Abrir `http://localhost:8000`. No hay credenciales escritas en el código, el
README ni la pantalla de login. Si la base es nueva, las claves iniciales se
toman de `SOC_L1_PASSWORD` y `SOC_SUPERVISOR_PASSWORD`; si no se definen, se
generan al azar y se guardan solo en `backend\.initial_credentials`
(borrá ese archivo después de cambiarlas).

Roles: `L1` (ingesta, triaje, cierres y propuestas) y `supervisor`
(configuración y decisiones de contención). Cambiá las contraseñas en
**Configuración → Seguridad local**: se exigen 10 a 128 caracteres, letras y
números, y se revocan todas las sesiones activas del usuario.

Si el entorno virtual no existe:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install "fastapi==0.115.0" "uvicorn==0.30.6" "httpx==0.27.2" "pydantic==2.9.2" pytest
```

## Qué hace

| Área | Comportamiento |
| --- | --- |
| Ingesta | Parsea logs manuales (SSH, SQLi, PowerShell, anómalos), guarda en SQLite y evita duplicados por hash del log crudo. Extrae `detected_at` del syslog/ISO/access log. |
| Dashboard | Los KPIs, la dona, las barras horarias y el footer se calculan desde `soc_operations.db` usando la hora real del evento. Sin números maqueta. |
| Investigaciones | Triaje, playbook por técnica MITRE, cambio de estado y asignación. La contención siempre se **propone** para aprobación humana. Cada cambio queda auditable. |
| Notas | Cada incidente acepta notas del analista con autor y fecha tomados de la sesión. Se muestran en el modal y quedan en la bitácora. |
| Ask AI | Usa Ollama (`llama3.2`) con hasta 120 s de espera y recuerda los últimos 8 mensajes de la conversación. Responde **cualquier tema**, no solo preguntas programadas: si es de SOC usa el incidente activo y si es general responde normalmente. Sin Ollama, indica honestamente que solo tiene los datos de SQLite. Nunca ejecuta acciones. |
| Gobernanza | Acciones de contención se **proponen**, nunca se ejecutan. Solo un `supervisor` aprueba o rechaza; el backend devuelve los pasos manuales a aplicar. |
| Auditoría | Ingesta, cambios de incidente, configuración, consultas IA, login y decisiones quedan en `audit_log` con la identidad de la sesión. La cabecera `X-Analyst` ya no puede falsificar al actor. |
| Informes | Reporte de turno generado en servidor desde SQLite, con firma humana pendiente. |

## Endpoints principales

Sesión: `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`,
`POST /api/auth/password`.

- `GET /api/incidents`, `PATCH /api/incidents/{id}`
- `GET /api/incidents/{id}/notes`, `POST /api/incidents/{id}/notes`
- `POST /api/ingest` (409 si el log ya fue ingestado)
- `GET /api/assets`, `POST /api/assets`
- `GET /api/metrics?period=24h|7d|30d|all`
- `GET /api/health` (detalle de SQLite + Ollama, solo con sesión; sin sesión devuelve `{status, authenticated:false}`)
- `GET /health` (sonda mínima pública: `{status:"ok"}`)
- `GET /api/audit`, `GET /api/actions`, `POST /api/actions`,
  `POST /api/actions/{id}/decide`
- `GET /api/report`
- `POST /api/chat`

## Pruebas

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest tests -q
```

Las pruebas usan una SQLite temporal; no modifican los datos reales.

## Seguridad local

- **Sesiones:** cookie `HttpOnly`, `SameSite=Strict` y `Secure` automático si se
  sirve por HTTPS; 8 h de validez. Las sesiones se revocan al cambiar la clave
  y se purgan vencidas.
- **Acceso:** todos los `GET /api/*` exigen sesión salvo la sonda mínima.
  `/docs`, `/redoc` y `/openapi.json` están desactivados. CORS solo acepta
  `http://localhost:8000` / `http://127.0.0.1:8000` (configurable con
  `SOC_ALLOWED_ORIGINS`). Hosts permitidos por `SOC_ALLOWED_HOSTS`.
- **Fuerza bruta:** límite por IP en login, bloqueo temporal por usuario+IP
  tras 5 fallos (15 min) y auditoría de cada intento fallido. Límites
  adicionales en chat, ingesta, notas, activos, decisiones y cambio de clave.
- **Inyecciones:** consultas parametrizadas, longitudes máximas con Pydantic,
  rechazo de caracteres de control y cuerpo limitado a 1 MB.
- **SSRF:** `ollama_url` solo puede ser `http://localhost|127.0.0.1|[::1]:11434`
  sin ruta/query/credenciales; los redirects están desactivados.
- **XSS:** el log se escapa antes de guardarse; el resto de datos se inserta
  con `textContent` o `esc()`. CSP con hash del script inline (sin
  `unsafe-inline` para scripts), `nosniff`, `DENY` y `no-referrer`.
- **Gobernanza:** la IA nunca ejecuta contenciones; solo propone y un humano
  decide. Ver `SECURITY-TEST.md` para la batería ofensiva local.

Ningún sistema es "inhackeable al 100 %": esto es defensa en profundidad para
un despliegue local. No expongas el puerto 8000 a Internet.

## Datos y respaldo

La base está en `backend/soc_operations.db`. Para respaldar:

```powershell
Copy-Item backend\soc_operations.db backend\soc_operations.db.bak
```

## Límite de confianza

La IA asiste con clasificación, recomendaciones y respuestas. La validación de
cierres, containment y decisiones es humana. El backend **no** bloquea IPs,
aísla hosts ni deshabilita cuentas: solo registra propuestas y decisiones.
