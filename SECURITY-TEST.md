# Prueba ofensiva local — AI-SOC Assistant

**Alcance:** solo la app local, con una SQLite temporal y descartable. No se
tocó `backend/soc_operations.db`, no se enviaron datos afuera y no se ejecutó
ninguna contención real.

**Resultado:** 55 controles OK · 0 fallos · 28 pruebas unitarias en verde.
Fecha: 29/11/2026. Script: `%TEMP%\opencode\security_battery.py`.

## Controles que resistieron

### Acceso y sesiones
- Escrituras sin sesión (`/api/ingest`, `/api/actions`, `PATCH /api/incidents/*`,
  `/api/auth/password`, `/api/settings`, `/api/chat`, notas) → **401**.
- Lecturas sin sesión (`/api/incidents`, `/api/assets`, `/api/settings`,
  `/api/metrics`, `/api/audit`, `/api/actions`, `/api/report`, notas) → **401**.
- `/health` → `{status:"ok"}`; `/api/health` sin sesión → solo
  `{status:"ok", authenticated:false}` (sin incidentes, motor ni auditoría).
- Suplantación con `X-Analyst`, `X-User`, `X-Role`, `X-Forwarded-User` → **401**.
- Cookie falsificada → **401**. Cookie real: `HttpOnly`, `SameSite=Strict`,
  8 h, y `Secure` automático cuando el esquema es HTTPS.
- Cambio de contraseña revoca las sesiones activas del usuario.
- `/docs`, `/redoc` y `/openapi.json` → **404**.

### Inyección y validación
- SQL injection en login (`' OR '1'='1`, `' OR 1=1--`, `admin'/*`) → **401**.
- SQL injection en ingesta y creación de activos (`'; DROP TABLE ...`) →
  tablas intactas e ingesta normal (consultas parametrizadas).
- Caracteres de control en `assignee` → **400**; notas de más de 2000
  caracteres → **422**; cuerpo mayor a 1 MB → **413**.
- Contraseña corta o sin números → **400**; clave actual incorrecta → **401**.

### Fuerza bruta y abuso
- 5 fallos de login: `401, 401, 401, 401, 401, 429` con `Retry-After`.
- Los fallos quedan en `audit_log` como `inicio_sesion_fallido`.
- Límites por ventana en login, cambio de clave, chat, ingesta, notas,
  activos, propuestas y decisiones.

### SSRF, CORS y cabeceras
- `ollama_url` rechaza metadata de AWS, otros puertos, HTTPS, credenciales y
  sufijos engañosos (`evil.localhost`). Solo `localhost`, `127.0.0.1` o `[::1]`
  en el puerto 11434, sin ruta/query/fragmento.
- Configuración con `http://169.254.169.254/...` → **400**; la DB no cambia.
- URL envenenada directamente en SQLite → el chat y `/api/health` **no** la
  consultan; con la URL legítima llaman solo a `http://localhost:11434` y con
  `follow_redirects=False`.
- Origen hostil en un POST → **403**; preflight CORS no devuelve `*`.
- Respuestas con CSP (hash del script inline, sin `unsafe-inline` para
  scripts), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` y
  `Referrer-Policy: no-referrer`.

### XSS y gobernanza
- `<script>` y `<img onerror>` en un log se guardan como `&lt;script&gt;`;
  ningún campo de la API devuelve `<script>` ejecutable.
- El frontend usa `textContent`/`esc()` para incidentes, activos, notas,
  playbooks, health e IOC.
- L1 propone acciones (**PENDIENTE**) pero no puede decidir (**403**) ni
  cambiar configuración (**403**). El supervisor aprueba, pero la respuesta
  indica `executed: false`: un humano aplica la contención.
- Log duplicado rechazado con **409** por hash SHA-256.

## Limitaciones honestas

- Ningún sistema es inhackeable al 100 %. Esto es defensa en profundidad para
  **uso local**; no expongas el puerto 8000 a Internet.
- La cuenta `andres` con clave débil `1234` se mantiene por pedido explícito
  del usuario; conviene cambiarla o desactivarla antes de cualquier exposición.
- No hay MFA/2FA ni TLS en local. El flag `Secure` se activa solo si se sirve
  por HTTPS.
- El limitador de velocidad vive en memoria: se reinicia con el proceso. Para
  un despliegue multiproceso haría falta un store compartido.
- La CSP permite estilos inline (`style-src 'unsafe-inline'`), necesarios por
  el diseño actual del dashboard. Los scripts ya no lo permiten.
- Ollama se ejecuta en la misma máquina y se confía en él como proceso local.
- `.initial_credentials` puede existir si la base se creó sin variables de
  entorno: contiene claves iniciales, hay que borrarlo tras cambiarlas.
