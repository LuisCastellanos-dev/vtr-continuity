"""
Prueba de humo de H4b: el carrusel completo pasa por minimodem (WAV) y el
receptor entrega el payload. Se omite si minimodem no está instalado.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "audio_carousel.py"

pytestmark = pytest.mark.skipif(shutil.which("minimodem") is None,
                                reason="minimodem no está instalado")


def _run(*args):
    out = subprocess.run([sys.executable, str(SCRIPT), *args],
                         capture_output=True, text=True, timeout=300)
    return out.returncode, json.loads(out.stdout)


def test_clean_channel_delivers_in_first_cycle():
    code, result = _run("--payload-size", "1024", "--cycles", "1")
    assert code == 0
    assert result["delivered_in_cycle"] == 1
    assert result["payload_sha256_match"] is True


def test_frame_loss_without_fec_needs_later_cycles():
    code, result = _run("--payload-size", "1024", "--loss", "0.2", "--cycles", "6", "--seed", "3",
                        "--repair-ratio", "0")
    assert code == 0
    assert result["payload_sha256_match"] is True
    assert result["delivered_in_cycle"] > 1


def test_frame_loss_with_fec_delivered():
    code, result = _run("--payload-size", "1024", "--loss", "0.2", "--cycles", "6", "--seed", "3")
    assert code == 0
    assert result["payload_sha256_match"] is True
    assert result["delivered_in_cycle"] == 1


def test_encrypted_payload_opened_by_recipients():
    code, result = _run("--payload-size", "1024", "--encrypt", "2", "--cycles", "1")
    assert code == 0
    assert result["recipients"] == 2
    assert result["envelope_overhead_bytes"] == 8 + 2 * 1176 + 12 + 16
    assert result["payload_sha256_match"] is True
