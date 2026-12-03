"""Controles de seguridad local para AI-SOC Assistant.

Sin servicios externos: todo se resuelve en el proceso y en SQLite.
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

MAX_BODY_BYTES = 1024 * 1024

ALLOWED_ORIGINS = tuple(
    origin.strip()
    for origin in os.getenv(
        "SOC_ALLOWED_ORIGINS",
        "http://localhost:8000,http://127.0.0.1:8000",
    ).split(",")
    if origin.strip()
)
ALLOWED_HOSTS = tuple(
    host.strip()
    for host in os.getenv(
        "SOC_ALLOWED_HOSTS",
        "localhost,127.0.0.1,::1,testserver",
    ).split(",")
    if host.strip()
)

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MODEL_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_PASSWORD_LETTER = re.compile(r"[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]")
_PASSWORD_DIGIT = re.compile(r"\d")


class RateLimiter:
    """Ventana deslizante en memoria, por clave (IP, usuario o combo)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int) -> int:
        """Registra un intento. Devuelve segundos de espera, o 0 si pasa."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= now - window:
                bucket.popleft()
            if len(bucket) >= limit:
                return max(1, int(bucket[0] + window - now) + 1)
            bucket.append(now)
            return 0

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def purge(self) -> None:
        now = time.monotonic()
        with self._lock:
            for key in list(self._hits):
                bucket = self._hits[key]
                while bucket and bucket[0] <= now - 3600:
                    bucket.popleft()
                if not bucket:
                    self._hits.pop(key, None)

    def clear(self) -> None:
        """Útil para pruebas: descarta todas las ventanas."""
        with self._lock:
            self._hits.clear()


LIMITER = RateLimiter()


def client_ip(request) -> str:
    """IP de la conexión. No se confía en X-Forwarded-For en este despliegue local."""
    try:
        return request.client.host if request.client else "desconocida"
    except AttributeError:
        return "desconocida"


def validate_ollama_url(value: str) -> str:
    """Solo permite el Ollama local; bloquea SSRF a metadata/red interna."""
    parsed = urlparse((value or "").strip())
    if parsed.scheme != "http":
        raise ValueError("La URL de Ollama debe usar http:// y apuntar a localhost")
    if parsed.username or parsed.password:
        raise ValueError("La URL de Ollama no puede incluir usuario/contraseña")
    host = (parsed.hostname or "").lower()
    if host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("La URL de Ollama debe apuntar a localhost/127.0.0.1")
    if (parsed.port or 11434) != 11434:
        raise ValueError("El puerto de Ollama debe ser 11434")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("La URL de Ollama no puede incluir ruta, query ni fragmento")
    host = f"[{host}]" if host == "::1" else host
    return f"http://{host}:11434"


def validate_model_name(value: str) -> str:
    model = (value or "").strip()
    if not _MODEL_NAME.fullmatch(model):
        raise ValueError("Nombre de modelo no válido (letras, números, _, ., : y -)")
    return model


def validate_password(value: str) -> str:
    if len(value) < 10 or len(value) > 128:
        raise ValueError("La contraseña debe tener entre 10 y 128 caracteres")
    if not _PASSWORD_LETTER.search(value) or not _PASSWORD_DIGIT.search(value):
        raise ValueError("La contraseña debe incluir letras y números")
    return value


def clean_text(value, field: str, max_len: int, required: bool = True) -> str:
    """Recorta, valida longitud y elimina caracteres de control."""
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"{field} debe ser texto")
    text = value.strip()
    if required and not text:
        raise ValueError(f"{field} no puede estar vacío")
    if len(text) > max_len:
        raise ValueError(f"{field} no puede superar {max_len} caracteres")
    if _CONTROL_CHARS.search(text):
        raise ValueError(f"{field} contiene caracteres de control no permitidos")
    return text


def validate_playbook(steps) -> list[dict]:
    """Acepta como máximo 20 pasos con texto y flag done booleanos."""
    if not isinstance(steps, list) or len(steps) > 20:
        raise ValueError("El playbook debe ser una lista de hasta 20 pasos")
    result = []
    for step in steps:
        if not isinstance(step, dict):
            raise ValueError("Cada paso del playbook debe ser un objeto")
        result.append(
            {
                "text": clean_text(step.get("text"), "texto del playbook", 300),
                "done": bool(step.get("done", False)),
            }
        )
    return result
