"""Playbooks locales por técnica MITRE, siempre con validación humana."""

DEFAULT = [
    "Verificar reputación e historial de {ip} en Context Memory",
    "Proponer contención según recomendación AI-SOC para aprobación humana",
    "Documentar hallazgos y exportar informe de cierre (.md)",
]

PLAYBOOKS = {
    "T1110": [
        "Verificar en auth.log si hubo un 'Accepted password' previo desde {ip}",
        "Proponer bloqueo perimetral de {ip} por 24 h para aprobación del supervisor",
        "Confirmar que PasswordAuthentication esté deshabilitado en sshd_config",
    ],
    "T1190": [
        "Inspeccionar el payload HTTP y confirmar la respuesta del WAF",
        "Proponer bloqueo de User-Agent 'sqlmap' e IP {ip} para aprobación humana",
        "Notificar a AppSec para auditar el endpoint afectado",
    ],
    "T1059.001": [
        "Decodificar el Base64 del parámetro -EncodedCommand en entorno aislado",
        "Proponer aislamiento del host en EDR para aprobación del supervisor",
        "Revisar Run/RunOnce y tareas programadas en busca de persistencia",
    ],
    "T1078": [
        "Validar con el titular la actividad fuera de horario habitual",
        "Proponer verificación MFA adicional para aprobación humana",
        "Documentar la justificación y cerrar como legítima si se confirma",
    ],
}


def build_playbook(code: str, ip: str, done=()):
    """Devuelve los pasos del playbook; ``done`` son índices ya completados."""
    texts = PLAYBOOKS.get(code, DEFAULT)
    completados = set(done)
    return [
        {"text": text.format(ip=ip or "el origen"), "done": index in completados}
        for index, text in enumerate(texts)
    ]
