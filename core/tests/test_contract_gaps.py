"""
vtr-continuity — Brechas en contratos compartidos por todos los transportes
core/tests/test_contract_gaps.py

Mismo esquema que core/tests/test_broadcast_gaps.py: cada prueba marcada
con xfail(strict=True) describe un comportamiento requerido que el código
actual todavía no cumple; las pruebas sin marca son controles.

  G10    el counter de EncryptedBundle no está autenticado (cerrada en P2.1)
  G10-b  quien tenía la llave simétrica podía volver a cifrar con otro
         counter (cerrada en H2: la firma cubre node_id, counter y época)
  G11    paquetes no autenticados mueven la ventana antirreplay (cerrada en P2.1)
  G12  el formato .vtrc no declaraba su suite criptográfica (cerrada en
       H3 con .vtrc v2; v1 congelado)
  G2   un receptor reiniciado aceptaba de nuevo tráfico capturado
       (medida en P2.5, cerrada en H1 con ReplayStateStore)
  G17  tras 10 o más frames perdidos seguidos el receptor rechazaba para
       siempre el tráfico legítimo (cerrada en P2.5-b)
  G15  los metadatos de .vtrc son maleables: variantes equivalentes del
       JSON verifican con la misma firma (P1-ter)
  G16  CounterVerificationStore lanza OverflowError con counter >= 2**63
       en lugar de rechazar (P1-ter)

Referencia: docs/VTR-CONT-BCAST-000.md §3.1

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import dataclasses
import secrets
import struct

import pytest

from core.crypto_transport import (
    COUNTER_WINDOW_BACK,
    CryptoTransport,
    NodeRegistry,
    NonceCounter,
    ReplayWindow,
)
from core.replay_state import ReplayStateStore
from crypto_layer.ed25519_sign import generate_keypair
from crypto_layer import vtrc_bundle
from crypto_layer.vtrc_bundle import (
    CounterVerificationStore,
    VtrcBundle,
    build_bundle,
    parse_bundle,
    verify_bundle,
)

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


@pytest.fixture
def live(tmp_path):
    """Como `link`, más una fábrica de receptores: crear uno nuevo con las
    mismas llaves equivale a reiniciar el receptor."""
    key = CryptoTransport.generate_symmetric_key()
    signing_key = CryptoTransport.generate_keypair()
    registry = NodeRegistry()
    tx = CryptoTransport(signing_key, key, NODE, registry,
                         nonce_counter=NonceCounter(NODE, tmp_path / "nonce.db"))
    return tx, (lambda: CryptoTransport(signing_key, key, NODE, registry))


@pytest.fixture
def persistent_live(tmp_path):
    """Como `live`, pero cada receptor abre el mismo ReplayStateStore (H1):
    reiniciar el receptor conserva su estado antirreplay."""
    key = CryptoTransport.generate_symmetric_key()
    signing_key = CryptoTransport.generate_keypair()
    registry = NodeRegistry()
    tx = CryptoTransport(signing_key, key, NODE, registry,
                         nonce_counter=NonceCounter(NODE, tmp_path / "nonce.db"))
    db = tmp_path / "replay.db"
    ReplayStateStore.initialize(db, window_back=COUNTER_WINDOW_BACK, new_receiver=True).close()
    return tx, (lambda: CryptoTransport(signing_key, key, NODE, registry,
                                        replay_store=ReplayStateStore(db)))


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


    def test_reencrypted_replay_by_key_holder_rejected(self, link):
        # G10-b, cerrada en H2: la firma cubre node_id, counter y la época
        # de la llave de grupo.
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


class TestSignedFrameContext:
    """H2: qué cubre la firma de cada frame."""

    @staticmethod
    def _reencrypt(box, compressed, counter, node_hash):
        nonce = struct.pack(">Q", counter) + node_hash + secrets.token_bytes(8)
        return box.encrypt(compressed, nonce=nonce).ciphertext, nonce

    def test_member_cannot_reuse_other_nodes_content_with_new_counter(self, live):
        # Q06-T14: un miembro del grupo toma un frame firmado por el nodo y
        # lo vuelve a cifrar con un counter que el receptor no ha visto.
        tx, new_receiver = live
        rx = new_receiver()
        frame = tx.pack({"v": "orig"})
        compressed = tx.decrypt(frame.ciphertext, frame.nonce)
        future = frame.counter + 50
        ciphertext, nonce = self._reencrypt(tx._box, compressed, future, frame.nonce[8:16])
        forged = dataclasses.replace(frame, ciphertext=ciphertext, nonce=nonce, counter=future)
        assert rx.unpack(forged).verified is False
        assert rx.unpack(frame).verified is True

    def test_frame_signed_under_other_group_key_rejected(self, tmp_path):
        signing_key = CryptoTransport.generate_keypair()
        key_a = CryptoTransport.generate_symmetric_key()
        key_b = CryptoTransport.generate_symmetric_key()
        registry = NodeRegistry()
        tx_a = CryptoTransport(signing_key, key_a, NODE, registry,
                               nonce_counter=NonceCounter(NODE, tmp_path / "n.db"))
        rx_b = CryptoTransport(signing_key, key_b, NODE, registry)
        frame = tx_a.pack({"v": 1})
        compressed = tx_a.decrypt(frame.ciphertext, frame.nonce)
        # Quien tiene ambas llaves mueve el contenido firmado al grupo B.
        ciphertext = rx_b._box.encrypt(compressed, nonce=frame.nonce).ciphertext
        moved = dataclasses.replace(frame, ciphertext=ciphertext)
        assert rx_b.unpack(moved).verified is False

    def test_v1_signature_over_content_only_rejected(self, link):
        # Sin degradación: una firma que solo cubre el contenido (formato
        # anterior a H2) ya no verifica.
        tx, rx = link
        frame = tx.pack({"v": 1})
        compressed = tx.decrypt(frame.ciphertext, frame.nonce)
        v1 = dataclasses.replace(frame, signature=tx.sign(compressed))
        assert rx.unpack(v1).verified is False

    def test_control_legit_frames_still_verify(self, link):
        tx, rx = link
        frames = [tx.pack({"v": i}) for i in range(5)]
        assert all(rx.unpack(f).verified for f in frames)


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

    def test_bundle_declares_its_suite(self):
        # G12, cerrada en H3 con .vtrc v2. v1 (VtrcBundle) queda congelado
        # para Q-02 / USB y sigue sin suite.
        from crypto_layer.vtrc_v2 import VtrcBundleV2
        assert "suite" in {f.name for f in dataclasses.fields(VtrcBundleV2)}
        assert "suite" not in {f.name for f in dataclasses.fields(VtrcBundle)}


# ---------------------------------------------------------------- G2 / G17 (P2.5)

class TestLiveReplayAcrossRestart:
    def test_control_replay_rejected_in_same_process(self, live):
        tx, new_receiver = live
        rx = new_receiver()
        captured = [tx.pack({"v": i}) for i in range(5)]
        assert all(rx.unpack(b).verified for b in captured)
        assert not any(rx.unpack(b).verified for b in captured)

    def test_replay_rejected_after_receiver_restart_end_to_end(self, persistent_live):
        # G2, cerrada en H1 con ReplayStateStore.
        tx, new_receiver = persistent_live
        rx = new_receiver()
        captured = [tx.pack({"v": i}) for i in range(20)]
        assert all(rx.unpack(b).verified for b in captured)
        restarted = new_receiver()
        assert not any(restarted.unpack(b).verified for b in captured)
        assert restarted.unpack(tx.pack({"v": "legit"})).verified is True

    def test_old_replay_after_restart_rejected_with_store(self, persistent_live):
        tx, new_receiver = persistent_live
        rx = new_receiver()
        old = tx.pack({"v": 0})
        assert rx.unpack(old).verified is True
        restarted = new_receiver()
        assert restarted.unpack(old).verified is False
        after = [tx.pack({"v": i}) for i in range(200)]
        assert sum(restarted.unpack(b).verified for b in after) == 200

    def test_control_in_memory_receiver_forgets_after_restart(self, live):
        # Sin replay_store, el receptor sigue en memoria: es el modo que G2
        # describía y que un receptor real no debe usar.
        tx, new_receiver = live
        rx = new_receiver()
        captured = [tx.pack({"v": i}) for i in range(5)]
        assert all(rx.unpack(b).verified for b in captured)
        assert all(new_receiver().unpack(b).verified for b in captured)

    def test_store_and_window_are_exclusive(self, tmp_path):
        db = tmp_path / "r.db"
        ReplayStateStore.initialize(db, window_back=5, new_receiver=True).close()
        with pytest.raises(ValueError, match="excluyentes"):
            CryptoTransport(CryptoTransport.generate_keypair(),
                            CryptoTransport.generate_symmetric_key(), NODE, NodeRegistry(),
                            replay_window=ReplayWindow(), replay_store=ReplayStateStore(db))

    def test_old_replay_after_restart_does_not_block_legit_traffic(self, live):
        # M3. Cerrada con G17 en P2.5-b: el frame viejo todavía se acepta
        # tras el reinicio (G2), pero ya no bloquea el tráfico legítimo.
        tx, new_receiver = live
        old = tx.pack({"v": 0})
        for i in range(20):
            tx.pack({"v": i})                 # tráfico que el atacante no necesita
        restarted = new_receiver()
        restarted.unpack(old)
        assert restarted.unpack(tx.pack({"v": "legit"})).verified is True


class TestLiveReceiverRecoversFromLoss:
    @staticmethod
    def _after_loss(tx, rx, lost):
        assert rx.unpack(tx.pack({"v": "first"})).verified is True
        for i in range(lost):
            tx.pack({"v": i})                 # frames que no llegaron
        return [rx.unpack(tx.pack({"v": f"after-{i}"})).verified for i in range(5)]

    def test_control_recovers_after_9_lost(self, link):
        tx, rx = link
        assert all(self._after_loss(tx, rx, 9))

    def test_recovers_after_10_lost(self, link):
        # G17, cerrada en P2.5-b.
        tx, rx = link
        assert all(self._after_loss(tx, rx, 10))


class TestForwardJumpContract:
    """P2.5-b, pruebas de aceptación G17-T01..T10."""

    @pytest.mark.parametrize("lost", [10, 11, 100, 1000],
                             ids=["T01-10", "T02-11", "T03-100", "T03-1000"])
    def test_recovers_after_burst_loss(self, live, lost):
        tx, new_receiver = live
        rx = new_receiver()
        assert rx.unpack(tx.pack({"v": "first"})).verified is True
        for i in range(lost):
            tx.pack({"v": i})
        after = [tx.pack({"v": f"after-{i}"}) for i in range(200)]
        assert sum(rx.unpack(b).verified for b in after) == 200

    def test_t04_large_authenticated_jump_logged(self, live, caplog):
        tx, new_receiver = live
        rx = new_receiver()
        rx.unpack(tx.pack({"v": 0}))
        for i in range(50):
            tx.pack({"v": i})
        with caplog.at_level("WARNING", logger="core.crypto_transport"):
            assert rx.unpack(tx.pack({"v": "jump"})).verified is True
        assert "anomalía" in caplog.text

    def test_t05_unauthenticated_jump_rejected_state_intact(self, live):
        tx, new_receiver = live
        rx = new_receiver()
        good = tx.pack({"v": 0})
        assert rx.unpack(good).verified is True
        before = (dict(rx._replay._last), {k: set(v) for k, v in rx._replay._seen.items()})
        forged = dataclasses.replace(
            good, ciphertext=b"\x00" * len(good.ciphertext), counter=good.counter + 10_000)
        assert rx.unpack(forged).verified is False
        after = (dict(rx._replay._last), {k: set(v) for k, v in rx._replay._seen.items()})
        assert after == before
        assert rx.unpack(tx.pack({"v": 1})).verified is True

    def test_t06_replay_within_window_rejected(self, live):
        tx, new_receiver = live
        rx = new_receiver()
        frames = [tx.pack({"v": i}) for i in range(5)]
        assert all(rx.unpack(f).verified for f in frames)
        assert rx.unpack(frames[3]).verified is False

    def test_t07_replay_behind_window_rejected_after_jump(self, live):
        tx, new_receiver = live
        rx = new_receiver()
        old = tx.pack({"v": "old"})
        assert rx.unpack(old).verified is True
        for i in range(100):
            tx.pack({"v": i})
        assert rx.unpack(tx.pack({"v": "new"})).verified is True
        assert rx.unpack(old).verified is False

    def test_t08_counter_near_numeric_limit(self):
        rw = ReplayWindow()
        top = 2**64 - 1
        assert rw.check_and_record(NODE, top - 1) is True
        assert rw.check_and_record(NODE, top) is True
        assert rw.check_and_record(NODE, top) is False
        assert rw.check_and_record(NODE, top - 1) is False

    def test_t09_huge_jump_keeps_state_bounded(self):
        rw = ReplayWindow(window_back=5, window_forward=10)
        for c in range(1, 51):
            assert rw.check_and_record(NODE, c) is True
        assert rw.check_and_record(NODE, 2**63) is True
        assert rw._seen[NODE] == {2**63}
        assert rw.check_and_record(NODE, 50) is False
        for c in range(2**63 - 5, 2**63):
            assert rw.check_and_record(NODE, c) is True
        assert len(rw._seen[NODE]) <= 6


# ---------------------------------------------------------------- G15 (P1-ter)

def _with_metadata_bytes(raw: bytes, metadata: bytes) -> bytes:
    """Mismo bundle firmado con otros bytes de metadatos; la firma no cambia."""
    hs = vtrc_bundle.HEADER_SIZE
    fields = list(struct.unpack(
        vtrc_bundle._HEADER_STRUCT_NO_SIG, raw[:hs - vtrc_bundle.SIGNATURE_SIZE]))
    signature = raw[hs - vtrc_bundle.SIGNATURE_SIZE:hs]
    payload = raw[hs:hs + fields[4]]
    fields[5] = len(metadata)
    return (struct.pack(vtrc_bundle._HEADER_STRUCT_NO_SIG, *fields)
            + signature + payload + metadata)


class TestMetadataMalleability:
    @pytest.fixture
    def signed(self):
        private_key, public_key = generate_keypair()
        raw = build_bundle(NODE, 5, b"payload", private_key,
                           metadata={"a": 1, "b": "x"}, created_at_hint=1000.0)
        return raw, public_key

    def test_control_original_verifies(self, signed):
        raw, public_key = signed
        assert verify_bundle(raw, public_key) is True

    def test_control_changed_metadata_content_rejected(self, signed):
        raw, public_key = signed
        assert verify_bundle(_with_metadata_bytes(raw, b'{"a":2,"b":"x"}'), public_key) is False

    @pytest.mark.xfail(strict=True, reason=(
        "G15: verify_bundle vuelve a serializar el JSON parseado en lugar de "
        "verificar los bytes recibidos; variantes equivalentes verifican con "
        "la misma firma"))
    @pytest.mark.parametrize("variant", [
        b'{"b":"x","a":1}',
        b'{ "a" : 1 , "b" : "x" }',
        b'{"a":1,"b":"\\u0078"}',
        b'{"a":1,"a":1,"b":"x"}',
    ], ids=["orden", "espacios", "escape", "clave-duplicada"])
    def test_non_canonical_metadata_rejected(self, signed, variant):
        raw, public_key = signed
        mutated = _with_metadata_bytes(raw, variant)
        assert mutated != raw
        assert verify_bundle(mutated, public_key) is False


# ---------------------------------------------------------------- G16 (P1-ter)

class TestCounterRepresentation:
    @pytest.fixture
    def store(self, tmp_path):
        return CounterVerificationStore(db_path=tmp_path / "seen.db")

    def test_control_max_signed_counter_accepted(self, store):
        assert store.check_and_record(NODE, 2**63 - 1) is True

    @pytest.mark.xfail(strict=True, raises=OverflowError, reason=(
        "G16: .vtrc admite counter hasta 2**64-1 pero CounterVerificationStore "
        "lo guarda como INTEGER de SQLite con signo y lanza OverflowError en "
        "lugar de rechazar"))
    @pytest.mark.parametrize("counter", [2**63, 2**64 - 1], ids=["2^63", "2^64-1"])
    def test_out_of_range_counter_rejected_without_exception(self, store, counter):
        assert store.check_and_record(NODE, counter) is False
