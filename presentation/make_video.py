"""Arma un video narrado con capturas reales del AI-SOC Assistant.

Usa ffmpeg local y voz masculina neural en español (edge-tts) solo para generar
el archivo de video. La aplicación SOC sigue siendo 100% local.
"""

import asyncio
import subprocess
import tempfile
import wave
from pathlib import Path

import edge_tts

ROOT = Path(__file__).resolve().parent
FFMPEG = Path(
    r"C:\Users\Andres\AppData\Local\Temp\opencode\video-tools"
    r"\imageio_ffmpeg\binaries\ffmpeg-win-x86_64-v9.0.2.exe"
)
VOICE = "es-ES-AlvaroNeural"
RATE = "+5%"
OUTPUT = ROOT / "AI-SOC-Assistant-Presentacion.mp4"
WIDTH, HEIGHT = 3840, 2160
CROP_W, CROP_H = 800, 450

# Ventana 16:9 centrada en el panel del que habla cada narración.
CROPS = {
    "01-login.png": (100, 125),
    "02-dashboard.png": (100, 0),
    "03-ingesta.png": (92, 134),
    "04-investigaciones.png": (200, 180),
    "05-modal.png": (92, 134),
    "06-askai.png": (200, 250),
    "07-threat-intelligence.png": (200, 213),
    "08-context-memory.png": (200, 168),
    "09-informes.png": (200, 155),
    "10-configuracion.png": (200, 87),
    "11-gobernanza.png": (200, 143),
}

SLIDES = [
    (
        "01-login.png",
        "Bienvenido. AI SOC Assistant es una plataforma local de operaciones de "
        "seguridad nivel uno. Se abre en el navegador y pide acceso con un usuario "
        "local. No hay cuentas externas ni servicios pagos: usuarios, sesiones e "
        "incidentes viven en SQLite. El analista L1 puede ingestar, investigar y "
        "cerrar casos. El supervisor, además, aprueba contenciones y administra la "
        "configuración. El botón Salir cierra la sesión y queda registrado.",
    ),
    (
        "02-dashboard.png",
        "Este es el dashboard. Los indicadores no son datos de ejemplo: eventos, "
        "incidentes, críticos y tiempo medio de respuesta se calculan desde la base "
        "SQLite. Los botones de período permiten ver veinticuatro horas, siete días, "
        "treinta días o todo el histórico. Las barras horarias usan la hora real "
        "extraída del log al momento de la ingesta, no una estimación del texto. La "
        "dona muestra la distribución por categoría. Los deltas aparecen con un "
        "guion porque todavía no hay histórico suficiente; el sistema no inventa "
        "comparaciones.",
    ),
    (
        "03-ingesta.png",
        "El botón Ingestar Log abre el formulario de ingesta. Aquí se pega un log "
        "crudo o se elige una muestra, se indica la fuente y se envía. El backend "
        "correlaciona la técnica MITRE, la severidad, la dirección IP y la fecha real "
        "del evento. Si el mismo log ya fue procesado, responde con un error 409 y no "
        "crea un incidente duplicado. Cada ingesta queda registrada en la auditoría "
        "con el usuario de la sesión.",
    ),
    (
        "04-investigaciones.png",
        "En Investigaciones se ve la cola L1 con severidad, técnica MITRE, activo "
        "afectado y estado. Desde cada fila se puede asignar el caso, proponer un "
        "aislamiento e inspeccionar el detalle. Los cambios de estado y asignación "
        "quedan auditados. La identidad del analista sale de la sesión: la cabecera "
        "X Analyst ya no puede suplantarlo.",
    ),
    (
        "05-modal.png",
        "Al inspeccionar un incidente se abre el detalle completo: mapa MITRE, "
        "playbook, evidencia cruda y la fecha real del evento tomada del syslog. "
        "Desde aquí se puede consultar a la IA, proponer una contención o marcar el "
        "caso como resuelto. La contención siempre queda como propuesta pendiente; "
        "nunca se ejecuta automáticamente.",
    ),
    (
        "06-askai.png",
        "El asistente usa Ollama local cuando está disponible y, si no lo está, "
        "aplica un motor heurístico que consulta directamente la base. Las respuestas "
        "se construyen con los datos reales de SQLite y también se registran en "
        "auditoría. El asistente sugiere y explica, pero no toma decisiones ni "
        "ejecuta acciones.",
    ),
    (
        "07-threat-intelligence.png",
        "Threat Intelligence muestra el catálogo MITRE ATTACK detectado y un buscador "
        "de indicadores de compromiso. Las técnicas, fuerza bruta, explotación de "
        "aplicaciones públicas, PowerShell y cuentas válidas, aparecen con su táctica "
        "y descripción. El botón Consultar Reputación cruza el indicador contra los "
        "activos y patrones locales, sin consultar servicios externos.",
    ),
    (
        "08-context-memory.png",
        "Context Memory es el inventario de activos críticos, subredes confiables y "
        "notas que alimentan al asistente. Se pueden registrar nuevos activos con "
        "criticidad, rol, segmento y reputación. Esta memoria local da contexto a las "
        "respuestas de IA y permite priorizar según el activo afectado.",
    ),
    (
        "09-informes.png",
        "En Informes se genera el reporte ejecutivo de turno directamente en el "
        "servidor, consolidando incidentes, métricas y recomendaciones desde SQLite. "
        "Se puede descargar en Markdown con los botones de informe generado y reporte "
        "completo. La firma humana queda pendiente: el reporte apoya la presentación, "
        "no reemplaza la validación del analista.",
    ),
    (
        "10-configuracion.png",
        "En Configuración el supervisor ajusta el endpoint y modelo de Ollama, el "
        "umbral de fuerza bruta SSH y el modo de contención, que siempre es propuesta "
        "con validación humana. También puede cambiar su contraseña local. Para un "
        "analista L1 estos controles aparecen deshabilitados y el backend los rechaza, "
        "así que la interfaz no es el único control.",
    ),
    (
        "11-gobernanza.png",
        "Por último, Gobernanza muestra la bitácora y las acciones propuestas. El "
        "botón Actualizar refresca ambos paneles. Ingesta, consultas, cambios, inicios "
        "de sesión y decisiones quedan registrados con actor y fecha. Solo un "
        "supervisor puede aprobar o rechazar una contención, y el sistema devuelve los "
        "pasos manuales a aplicar. El humano valida cierres, contención y decisiones: "
        "el programa no bloquea direcciones IP ni deshabilita cuentas. Eso es AI SOC "
        "Assistant: local, auditable y siempre con validación humana.",
    ),
]


def wav_duration(path: Path) -> float:
    with wave.open(str(path), "rb") as handle:
        return handle.getnframes() / float(handle.getframerate())


def main() -> None:
    if not FFMPEG.exists():
        raise SystemExit(f"No se encontró ffmpeg en {FFMPEG}")

    with tempfile.TemporaryDirectory(prefix="soc-video-") as tmp:
        work = Path(tmp)
        clips = []

        for index, (image_name, narration) in enumerate(SLIDES, 1):
            mp3_path = work / f"voice_{index:02d}.mp3"
            wav_path = work / f"voice_{index:02d}.wav"
            clip_path = work / f"clip_{index:02d}.mp4"

            asyncio.run(
                edge_tts.Communicate(
                    narration, VOICE, rate=RATE, pitch="+0Hz"
                ).save(str(mp3_path))
            )
            subprocess.run(
                [
                    str(FFMPEG),
                    "-y",
                    "-loglevel",
                    "error",
                    "-i",
                    str(mp3_path),
                    str(wav_path),
                ],
                check=True,
            )

            voice_duration = wav_duration(wav_path)
            duration = voice_duration + 0.7
            fade_out = max(0.1, duration - 0.35)
            audio_out = max(0.1, duration - 0.3)

            audio_filter = (
                "apad,atrim=duration="
                f"{duration:.3f},afade=t=in:st=0:d=0.2,"
                f"afade=t=out:st={audio_out:.3f}:d=0.3"
            )
            crop_x, crop_y = CROPS[image_name]
            filter_complex = (
                f"crop={CROP_W}:{CROP_H}:{crop_x}:{crop_y},"
                f"scale={WIDTH}:{HEIGHT}:flags=lanczos,"
                "unsharp=7:7:0.5:7:7:0,setsar=1,"
                f"fade=t=in:st=0:d=0.35,fade=t=out:st={fade_out:.3f}:d=0.35[v];"
                f"[1:a]{audio_filter}[a]"
            )

            subprocess.run(
                [
                    str(FFMPEG),
                    "-y",
                    "-loglevel",
                    "error",
                    "-loop",
                    "1",
                    "-framerate",
                    "24",
                    "-i",
                    str(ROOT / image_name),
                    "-i",
                    str(wav_path),
                    "-filter_complex",
                    filter_complex,
                    "-map",
                    "[v]",
                    "-map",
                    "[a]",
                    "-t",
                    f"{duration:.3f}",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "veryfast",
                    "-tune",
                    "stillimage",
                    "-crf",
                    "20",
                    "-pix_fmt",
                    "yuv420p",
                    "-r",
                    "24",
                    "-c:a",
                    "aac",
                    "-b:a",
                    "192k",
                    str(clip_path),
                ],
                check=True,
            )
            clips.append(clip_path)
            print(f"[{index:02d}/{len(SLIDES)}] {image_name}: {duration:.1f}s")

        list_path = work / "concat.txt"
        list_path.write_text(
            "\n".join(f"file '{path.as_posix()}'" for path in clips),
            encoding="utf-8",
        )
        subprocess.run(
            [
                str(FFMPEG),
                "-y",
                "-loglevel",
                "error",
                "-f",
                "concat",
                "-safe",
                "0",
                "-i",
                str(list_path),
                "-c",
                "copy",
                "-movflags",
                "+faststart",
                str(OUTPUT),
            ],
            check=True,
        )

    size_mb = OUTPUT.stat().st_size / (1024 * 1024)
    print(f"Listo: {OUTPUT} ({size_mb:.1f} MB)")


if __name__ == "__main__":
    main()
