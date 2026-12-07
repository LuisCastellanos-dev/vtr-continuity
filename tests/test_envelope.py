"""
Pruebas de H5 — sobre cifrado X25519 + ML-KEM-768 (crypto_layer/envelope.py).

La garantía que se prueba es que un sobre alterado, ajeno o degradado
nunca entrega contenido, sin importar en qué paso se detecta (ML-KEM tiene
rechazo implícito).
"""

from __future__ import annotations

import hashlib
import secrets
import struct

import pytest

from core.broadcast import BroadcastReceiver, build_broadcast
from core.replay_state import ReplayStateStore
from crypto_layer import envelope as env
from crypto_layer.envelope import (
    HEAD_SIZE,
    RECIPIENT_ENTRY_SIZE,
    EnvelopeError,
    RecipientPublicKey,
    combine_kek,
    generate_recipient_keypair,
    open_envelope,
    seal_envelope,
)
from crypto_layer.vtrc_v2 import generate_hybrid_keypair

NODE = bytes.fromhex("0102030405060708")


@pytest.fixture(scope="module")
def alice():
    return generate_recipient_keypair()


@pytest.fixture(scope="module")
def bob():
    return generate_recipient_keypair()


def _entry_offset(index: int) -> int:
    return HEAD_SIZE + index * RECIPIENT_ENTRY_SIZE


class TestSealOpen:
    def test_each_recipient_opens(self, alice, bob):
        payload = secrets.token_bytes(3000)
        sealed = seal_envelope(payload, [alice[1], bob[1]])
        assert open_envelope(sealed, alice[0]) == payload
        assert open_envelope(sealed, bob[0]) == payload

    def test_size(self, alice, bob):
        payload = b"x" * 100
        sealed = seal_envelope(payload, [alice[1], bob[1]])
        assert RECIPIENT_ENTRY_SIZE == 16 + 32 + 1088 + 40 == 1176
        assert len(sealed) == HEAD_SIZE + 2 * 1176 + 12 + 100 + 16

    def test_non_recipient_cannot_open(self, alice):
        outsider = generate_recipient_keypair()
        sealed = seal_envelope(b"secreto", [alice[1]])
        with pytest.raises(EnvelopeError, match="no está dirigido"):
            open_envelope(sealed, outsider[0])

    def test_non_recipient_with_forged_id_cannot_open(self, alice):
        outsider = generate_recipient_keypair()
        sealed = bytearray(seal_envelope(b"secreto", [alice[1]]))
        sealed[HEAD_SIZE:HEAD_SIZE + 16] = outsider[1].recipient_id()
        with pytest.raises(EnvelopeError):
            open_envelope(bytes(sealed), outsider[0])

    def test_ciphertext_does_not_contain_plaintext(self, alice):
        payload = b"TEXTO-PLANO-RECONOCIBLE" * 10
        assert payload[:23] not in seal_envelope(payload, [alice[1]])


class TestTamperingNeverDelivers:
    @pytest.mark.parametrize("region,offset", [
        ("ecdh_ct", 16 + 1),
        ("mlkem_ct", 16 + 32 + 1),          # rechazo implícito de ML-KEM
        ("wrapped", 16 + 32 + 1088 + 1),
    ])
    def test_recipient_entry_tampering(self, alice, region, offset):
        sealed = bytearray(seal_envelope(b"payload", [alice[1]]))
        sealed[_entry_offset(0) + offset] ^= 0x01
        with pytest.raises(EnvelopeError):
            open_envelope(bytes(sealed), alice[0])

    @pytest.mark.parametrize("where", ["nonce", "ciphertext", "tag"])
    def test_body_tampering(self, alice, where):
        sealed = bytearray(seal_envelope(b"payload" * 10, [alice[1]]))
        body = _entry_offset(1)
        idx = {"nonce": body, "ciphertext": body + 12 + 3, "tag": len(sealed) - 1}[where]
        sealed[idx] ^= 0x01
        with pytest.raises(EnvelopeError):
            open_envelope(bytes(sealed), alice[0])

    def test_header_is_authenticated_by_gcm(self, alice, bob):
        # Quitar un destinatario cambia el AAD: el otro ya no puede abrir.
        sealed = seal_envelope(b"payload", [alice[1], bob[1]])
        head = bytearray(sealed[:HEAD_SIZE])
        head[7] = 1
        stripped = bytes(head) + sealed[_entry_offset(0):_entry_offset(1)] + sealed[_entry_offset(2):]
        with pytest.raises(EnvelopeError):
            open_envelope(stripped, alice[0])

    @pytest.mark.parametrize("field,value", [(4, 2), (5, 0x02), (6, 0x02)],
                             ids=["version", "kem_suite", "aead"])
    def test_unknown_version_or_suite_rejected(self, alice, field, value):
        sealed = bytearray(seal_envelope(b"payload", [alice[1]]))
        sealed[field] = value
        with pytest.raises(EnvelopeError):
            open_envelope(bytes(sealed), alice[0])

    @pytest.mark.parametrize("cut", [1, 20, 1200])
    def test_truncated_rejected(self, alice, cut):
        sealed = seal_envelope(b"payload", [alice[1]])
        with pytest.raises(EnvelopeError):
            open_envelope(sealed[:-cut], alice[0])


class TestHybridCombiner:
    def test_kek_depends_on_both_shares(self):
        a, b, ct, pk = (secrets.token_bytes(32) for _ in range(4))
        base = combine_kek(a, b, ct, pk)
        assert combine_kek(bytes(32), b, ct, pk) != base     # sin la parte ML-KEM
        assert combine_kek(a, bytes(32), ct, pk) != base     # sin la parte X25519
        assert combine_kek(a, b, bytes(32), pk) != base
        assert combine_kek(a, b, ct, bytes(32)) != base

    def test_combiner_layout_matches_rfc9980_structure(self):
        a, b, ct, pk = (bytes([i]) * 32 for i in range(4))
        expected = hashlib.sha3_256(a + b + ct + pk + b"\x01" + env.DOM_SEP
                                    + bytes([len(env.DOM_SEP)])).digest()
        assert combine_kek(a, b, ct, pk) == expected

    def test_wrong_x25519_half_rejected(self, alice):
        # Destinatario con la misma llave ML-KEM pero otra X25519: no abre.
        other = generate_recipient_keypair()[0]
        mixed = env.RecipientPrivateKey(other.x25519, alice[0].ml_kem_768)
        sealed = seal_envelope(b"payload", [alice[1]])
        forged = bytearray(sealed)
        forged[HEAD_SIZE:HEAD_SIZE + 16] = mixed.public().recipient_id()
        with pytest.raises(EnvelopeError):
            open_envelope(bytes(forged), mixed)


class TestInputs:
    def test_rejects_bad_recipient_lists(self, alice):
        with pytest.raises(EnvelopeError):
            seal_envelope(b"x", [])
        with pytest.raises(EnvelopeError):
            seal_envelope(b"x", [alice[1], alice[1]])
        with pytest.raises(EnvelopeError):
            seal_envelope("x", [alice[1]])

    def test_rejects_bad_magic_and_short(self, alice):
        sealed = seal_envelope(b"x", [alice[1]])
        with pytest.raises(EnvelopeError):
            open_envelope(b"XXXX" + sealed[4:], alice[0])
        with pytest.raises(EnvelopeError):
            open_envelope(b"VT", alice[0])
        zero = struct.pack(env._HEAD, env.MAGIC, 1, 1, 1, 0) + bytes(40)
        with pytest.raises(EnvelopeError):
            open_envelope(zero, alice[0])

    def test_recipient_id_is_stable(self, alice):
        _, public = alice
        assert RecipientPublicKey(public.x25519, public.ml_kem_768).recipient_id() == \
            public.recipient_id()


class TestOverBroadcast:
    def test_signed_broadcast_of_envelope(self, alice, tmp_path):
        sender_private, sender_public = generate_hybrid_keypair()
        payload = secrets.token_bytes(2000)
        sealed = seal_envelope(payload, [alice[1]])
        frags = build_broadcast(sealed, node_id=NODE, counter=1, private_key=sender_private,
                                data_bundle_id=4)
        store = ReplayStateStore.initialize(tmp_path / "r.db", window_back=64, new_receiver=True)
        rx = BroadcastReceiver(sender_public, store)
        out = [p for p in (rx.ingest(f.to_bytes()) for f in frags) if p is not None]
        assert out == [sealed]
        assert open_envelope(out[0], alice[0]) == payload
        store.close()
