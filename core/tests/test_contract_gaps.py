"""
vtr-continuity — Brechas en contratos compartidos por todos los transportes
core/tests/test_contract_gaps.py

Mismo esquema que core/tests/test_broadcast_gaps.py: cada prueba marcada
con xfail(strict=True) describe un comportamiento requerido que el código
actual todavía no cumple; las pruebas sin marca son controles.

  G10    el counter de EncryptedBundle no está autenticado (cerrada en P2.1)
  G10-b  quien tiene la llave simétrica puede volver a cifrar con otro counter
  G11    paquetes no autenticados mueven la ventana antirreplay (cerrada en P2.1)
  G12  el formato .vtrc no declara su suite criptográfica

Referencia: docs/VTR-CONT-BCAST-000.md §3.1

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import dataclasses
import secrets
import struct

import pytest

from core.crypto_transport import CryptoTransport, NodeRegistry, NonceCounter
from crypto_layer.ed25519_sign import generate_keypair
from crypto_layer.vtrc_bundle import VtrcBundle, build_bundle, parse_bundle

NODE = bytes.fromhex("0102030405060708")


@pytest.fixture
def link(tmp_path):
    """Emisor y receptor con la misma llave simétrica y de firma."""
    key = CryptoTransport.generate_symmetric_key()
    signing_key = CryptoTransport.generate_keypair()
    registry = NodeRegistry()
    tx = CryptoTransport(signing_key, key, NODE, registry,
                         nonce_counter=NonceCounter(NODE, tmp_path / "nonce.db"))
    rx = CryptoTransport(signing_key, key, NODE, registry)
    return tx, rx


# ---------------------------------------------------------------- G10

class TestCounterBinding:
    def test_control_plain_replay_rejected(self, link):
        tx, rx = link
        bundle = tx.pack({"v": 1})
        assert rx.unpack(bundle).verified is True
        assert rx.unpack(bundle).verified is False

    def test_replay_with_edited_counter_rejected(self, link):
        tx, rx = link
        bundle = tx.pack({"v": 1})
        assert rx.unpack(bundle).verified is True
        edited = dataclasses.replace(bundle, counter=bundle.counter + 1)
        assert rx.unpack(edited).verified is False


    @pytest.mark.xfail(strict=True, reason=(
        "G10-b: quien tiene la llave simétrica compartida puede volver a "
        "cifrar un contenido firmado legítimo con un nonce y un counter "
        "nuevos; la firma no cubre el counter (pendiente de Q-05 / P2.7)"))
    def test_reencrypted_replay_by_key_holder_rejected(self, link):
        tx, rx = link
        bundle = tx.pack({"v": 1})
        assert rx.unpack(bundle).verified is True
        compressed = tx.decrypt(bundle.ciphertext, bundle.nonce)
        new_counter = bundle.counter + 1
        nonce = struct.pack(">Q", new_counter) + bundle.nonce[8:16] + secrets.token_bytes(8)
        ciphertext = tx._box.encrypt(compressed, nonce=nonce).ciphertext
        replayed = dataclasses.replace(
            bundle, ciphertext=ciphertext, nonce=nonce, counter=new_counter)
        assert rx.unpack(replayed).verified is False


# ---------------------------------------------------------------- G11

class TestVerifyBeforeRecord:
    def test_control_forged_packet_rejected(self, link):
        tx, rx = link
        good = tx.pack({"v": 0})
        forged = dataclasses.replace(
            good, ciphertext=b"\x00" * len(good.ciphertext), counter=good.counter + 10)
        assert rx.unpack(forged).verified is False

    def test_forged_packets_do_not_shift_window(self, link):
        tx, rx = link
        legit = [tx.pack({"v": i}) for i in range(2)]
        assert rx.unpack(legit[0]).verified is True
        base = legit[0].counter
        for step in range(1, 31):
            forged = dataclasses.replace(
                legit[0], ciphertext=b"\x00" * len(legit[0].ciphertext),
                counter=base + 10 * step)
            rx.unpack(forged)
        assert rx.unpack(legit[1]).verified is True


# ---------------------------------------------------------------- G12

class TestCryptographicSuite:
    def test_control_v1_bundle_roundtrip(self):
        private_key, _public_key = generate_keypair()
        raw = build_bundle(NODE, 1, b"payload", private_key)
        assert parse_bundle(raw).counter == 1

    @pytest.mark.xfail(strict=True, reason=(
        "G12: el bundle .vtrc fija la firma como Ed25519 de 64 bytes y no "
        "declara su suite criptográfica; cambiar de algoritmo obliga a "
        "romper el formato"))
    def test_bundle_declares_its_suite(self):
        assert "suite" in {f.name for f in dataclasses.fields(VtrcBundle)}
