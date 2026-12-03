"""Demo en video: cómo se ve cuando salta una alerta en el AI-SOC Assistant.

Capturas reales de la app local, voz masculina neural en español y ffmpeg local.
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
RATE = "+8%"
OUTPUT = ROOT / "DEMO-Alerta-Salta.mp4"
WIDTH, HEIGHT = 3840, 2160
CROP_W, CROP_H = 800, 450

SLIDES = [
    (
        "alerta-01-bandeja.png",
        (100, 200),
        "Así se ve la bandeja de investigaciones pendientes antes de que llegue algo nuevo.",
    ),
    (
        "alerta-02-ingesta.png",
        (92, 134),
        "El analista pega un log crudo y presiona Analizar y Guardar en DB.",
    ),
    (
        "alerta-03-salta.png",
        (100, 200),
        "Y salta la alerta: el motor la clasifica como crítica, la guarda en SQLite y la coloca arriba de la lista.",
    ),
    (
        "alerta-04-detalle.png",
        (100, 50),
        "Al abrirla aparece el detalle completo: técnica MITRE, evidencia, recomendación y playbook.",
    ),
    (
        "alerta-05-propuesta.png",
        (100, 150),
        "La IA propone la contención, pero queda pendiente de aprobación humana. Nunca bloquea nada por su cuenta.",
    ),
]


def wav_duration(path: Path) -> float:
    with wave.open(str(path), "rb") as handle:
        return handle.getnframes() / float(handle.getframerate())


def main() -> None:
    if not FFMPEG.exists():
        raise SystemExit(f"No se encontró ffmpeg en {FFMPEG}")

    with tempfile.TemporaryDirectory(prefix="soc-alerta-") as tmp:
        work = Path(tmp)
        clips = []

        for index, (image_name, (crop_x, crop_y), narration) in enumerate(SLIDES, 1):
            mp3_path = work / f"voice_{index:02d}.mp3"
            wav_path = work / f"voice_{index:02d}.wav"
            clip_path = work / f"clip_{index:02d}.mp4"

            asyncio.run(
                edge_tts.Communicate(narration, VOICE, rate=RATE, pitch="+0Hz").save(
                    str(mp3_path)
                )
            )
            subprocess.run(
                [str(FFMPEG), "-y", "-loglevel", "error", "-i", str(mp3_path), str(wav_path)],
                check=True,
            )

            duration = wav_duration(wav_path) + 0.7
            fade_out = max(0.1, duration - 0.35)
            audio_out = max(0.1, duration - 0.3)

            filter_complex = (
                f"crop={CROP_W}:{CROP_H}:{crop_x}:{crop_y},"
                f"scale={WIDTH}:{HEIGHT}:flags=lanczos,"
                "unsharp=7:7:0.5:7:7:0,setsar=1,"
                f"fade=t=in:st=0:d=0.35,fade=t=out:st={fade_out:.3f}:d=0.35[v];"
                "[1:a]apad,atrim=duration="
                f"{duration:.3f},afade=t=in:st=0:d=0.2,"
                f"afade=t=out:st={audio_out:.3f}:d=0.3[a]"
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
            "\n".join(f"file '{path.as_posix()}'" for path in clips), encoding="utf-8"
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
