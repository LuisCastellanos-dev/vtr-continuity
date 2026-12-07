"""
H4b — Carrusel de difusión por audio con minimodem (sin emisión de radio).

Cadena completa en el laboratorio:

    payload → build_broadcast (manifiesto .vtrc v2 Ed25519 + ML-DSA-65
    + fragmentos de 222 B) → una línea base64 por frame → minimodem --tx
    (WAV, Bell 202 a 1200 baud por defecto) → [pérdida y ruido simulados]
    → minimodem --rx → BroadcastReceiver → ReplayStateStore

No transmite por radio: genera y decodifica archivos WAV. Las líneas que
minimodem decodifica mal se descartan como frames mal formados; los
fragmentos que no coinciden con el manifiesto se rechazan.

Requiere minimodem en el PATH (apt install minimodem; pkg install minimodem).

Uso, desde la raíz del repositorio:

    python3 scripts/audio_carousel.py
    python3 scripts/audio_carousel.py --payload-size 8192 --loss 0.1 --cycles 4
    python3 scripts/audio_carousel.py --noise 0.3 --seed 7 --keep-wav /tmp/carrusel
    python3 scripts/audio_carousel.py --encrypt 3   # sobre H5 para 3 destinatarios
    python3 scripts/audio_carousel.py --loss 0.1 --repair-ratio 0   # sin FEC

Referencia: docs/VTR-CONT-BCAST-000.md (H4)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import wave
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.broadcast import (  # noqa: E402
    DEFAULT_REPAIR_RATIO,
    MANIFEST_FLAG,
    BroadcastReceiver,
    build_broadcast,
)
from core.dtn_fragmenter import FRAME_SIZE  # noqa: E402
from core.replay_state import ReplayStateStore  # noqa: E402
from crypto_layer.envelope import generate_recipient_keypair, open_envelope, seal_envelope  # noqa: E402
from crypto_layer.vtrc_v2 import OVERHEAD_SIZE, generate_hybrid_keypair  # noqa: E402

LINE_PREFIX = "VTR "
NODE = bytes.fromhex("0102030405060708")


def add_noise(path: Path, amplitude: float, rng: random.Random) -> None:
    """Suma ruido blanco uniforme de amplitud relativa `amplitude` al WAV de 16 bits."""
    with wave.open(str(path)) as w:
        params = w.getparams()
        frames = w.readframes(w.getnframes())
    if params.sampwidth != 2:
        raise SystemExit("se esperaba WAV de 16 bits")
    n = len(frames) // 2
    samples = struct.unpack(f"<{n}h", frames)
    peak = max(1, max(abs(s) for s in samples))
    scale = amplitude * peak
    noisy = [max(-32768, min(32767, int(s + rng.uniform(-scale, scale)))) for s in samples]
    with wave.open(str(path), "wb") as w:
        w.setparams(params)
        w.writeframes(struct.pack(f"<{n}h", *noisy))


def wav_seconds(path: Path) -> float:
    with wave.open(str(path)) as w:
        return w.getnframes() / w.getframerate()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--payload-size", type=int, default=4096)
    ap.add_argument("--cycles", type=int, default=3, help="vueltas máximas del carrusel")
    ap.add_argument("--loss", type=float, default=0.0, help="probabilidad de perder cada frame")
    ap.add_argument("--noise", type=float, default=0.0, help="ruido relativo al pico del WAV")
    ap.add_argument("--baud", type=int, default=1200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--keep-wav", type=Path, default=None)
    ap.add_argument("--encrypt", type=int, default=0, metavar="N",
                    help="cifra el payload para N destinatarios (sobre X25519 + ML-KEM-768, H5)")
    ap.add_argument("--repair-ratio", type=float, default=None,
                    help="paquetes de reparación RaptorQ por paquete fuente (0 = sin FEC; "
                         "por defecto el de core.broadcast)")
    args = ap.parse_args()

    if shutil.which("minimodem") is None:
        print("minimodem no está instalado (apt install minimodem)", file=sys.stderr)
        return 2
    logging.disable(logging.CRITICAL)
    rng = random.Random(args.seed)
    workdir = Path(tempfile.mkdtemp(prefix="vtr-audio-"))

    private, public = generate_hybrid_keypair()
    plaintext = rng.randbytes(args.payload_size)
    recipients = [generate_recipient_keypair() for _ in range(args.encrypt)]
    payload = (seal_envelope(plaintext, [pub for _, pub in recipients])
               if recipients else plaintext)
    ratio = DEFAULT_REPAIR_RATIO if args.repair_ratio is None else args.repair_ratio
    frags = build_broadcast(payload, node_id=NODE, counter=1, private_key=private,
                            data_bundle_id=1, repair_ratio=ratio)
    n_manifest = sum(1 for f in frags if f.bundle_id & MANIFEST_FLAG and not f.is_ghost)
    n_data = sum(1 for f in frags if not f.bundle_id & MANIFEST_FLAG and not f.is_ghost)
    n_ghost = sum(1 for f in frags if f.is_ghost)

    db = workdir / "replay.db"
    ReplayStateStore.initialize(db, window_back=64, new_receiver=True).close()
    receiver = BroadcastReceiver(public, ReplayStateStore(db))

    delivered_cycle = None
    total_audio = 0.0
    total_sent = 0
    delivered = None
    for cycle in range(1, args.cycles + 1):
        sent = [f for f in frags if rng.random() >= args.loss]
        total_sent += len(sent)
        text = workdir / f"cycle{cycle}.txt"
        text.write_text("".join(LINE_PREFIX + base64.b64encode(f.to_bytes()).decode() + "\n"
                                for f in sent))
        wav = workdir / f"cycle{cycle}.wav"
        with text.open("rb") as fin:
            subprocess.run(["minimodem", "--tx", str(args.baud), "-f", str(wav)],
                           stdin=fin, check=True)
        if args.noise > 0:
            add_noise(wav, args.noise, rng)
        total_audio += wav_seconds(wav)
        decoded = subprocess.run(["minimodem", "--rx", str(args.baud), "-q", "-f", str(wav)],
                                 capture_output=True, check=False).stdout
        for line in decoded.decode("ascii", errors="replace").splitlines():
            if not line.startswith(LINE_PREFIX):
                receiver.stats["malformed"] += 1
                continue
            try:
                raw = base64.b64decode(line[len(LINE_PREFIX):], validate=True)
            except ValueError:
                receiver.stats["malformed"] += 1
                continue
            out = receiver.ingest(raw)
            if out is not None and delivered is None:
                delivered, delivered_cycle = out, cycle
        if delivered is not None:
            break

    ok = delivered is not None and hashlib.sha256(delivered).digest() == hashlib.sha256(payload).digest()
    if ok and recipients:
        ok = all(open_envelope(delivered, priv) == plaintext for priv, _ in recipients)
    result = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "payload_bytes": args.payload_size,
        "recipients": args.encrypt,
        "envelope_overhead_bytes": len(payload) - len(plaintext),
        "baud": args.baud,
        "loss": args.loss,
        "noise": args.noise,
        "seed": args.seed,
        "repair_ratio": ratio,
        "frame_bytes": FRAME_SIZE,
        "frames_per_cycle": {"manifest": n_manifest, "data": n_data, "ghost": n_ghost},
        "signature_overhead_bytes": OVERHEAD_SIZE,
        "manifest_share_of_real_frames": round(n_manifest / (n_manifest + n_data), 3),
        "frames_sent": total_sent,
        "audio_seconds": round(total_audio, 1),
        "delivered_in_cycle": delivered_cycle,
        "payload_sha256_match": ok,
        "receiver_stats": receiver.stats,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if args.keep_wav:
        args.keep_wav.mkdir(parents=True, exist_ok=True)
        for f in workdir.glob("cycle*.wav"):
            shutil.copy(f, args.keep_wav / f.name)
    shutil.rmtree(workdir, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
