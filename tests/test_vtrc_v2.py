"""
Pruebas de H3 — .vtrc v2 con firma híbrida Ed25519 + ML-DSA-65.

Cubre: ida y vuelta, tamaños, manipulación de cada región, degradación
(una sola firma válida), mezcla de llaves, separación v1/v2, suite
esperada, rango del counter (G16), bytes de metadatos recibidos (G15),
suite declarada (G12) y admisión con ReplayStateStore.
"""

from __future__ import annotations

import dataclasses
import json
import struct

import pytest

from core.replay_state import ReplayStateStore, admit_vtrc_v2
from crypto_layer import ed25519_sign, vtrc_v2
from crypto_layer.vtrc_bundle import build_bundle, verify_bundle
from crypto_layer.vtrc_v2 import (
    HEADER_SIZE,
    MLDSA65_SIGNATURE_SIZE,
    OVERHEAD_SIZE,
    SUITE_ED25519_MLDSA65,
    HybridPublicKey,
    VtrcBundleV2,
    VtrcV2Error,
    build_bundle_v2,
    generate_hybrid_keypair,
    parse_bundle_v2,
    verify_bundle_v2,
)

NODE = bytes.fromhex("0102030405060708")


@pytest.fixture(scope="module")
def keys():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def other_keys():
    return generate_hybrid_keypair()


def _signed_raw(private, header_fields, payload, metadata_bytes):
    """Construye un v2 firmado a mano, para casos que build_bundle_v2 no genera."""
    header = struct.pack(vtrc_v2._HEADER_STRUCT, *header_fields)
    message = vtrc_v2.SIGNING_DOMAIN + header + payload + metadata_bytes
    return (header + ed25519_sign.sign(message, private.ed25519)
            + private.ml_dsa_65.sign(message, vtrc_v2.MLDSA_CONTEXT)
            + payload + metadata_bytes)


def _header(counter=5, payload=b"p", metadata=b"", suite=SUITE_ED25519_MLDSA65, version=2):
    return (b"VTRC", version, suite, NODE, counter, len(payload), len(metadata), 1)


class TestRoundTrip:
    def test_build_parse_verify(self, keys):
        private, public = keys
        raw = build_bundle_v2(NODE, 7, b"payload", private, metadata={"purpose": "t"},
                              created_at_hint=1000)
        assert verify_bundle_v2(raw, public) is True
        b = parse_bundle_v2(raw)
        assert (b.node_id, b.counter, b.payload, b.metadata, b.created_at_hint) == \
            (NODE, 7, b"payload", {"purpose": "t"}, 1000)
        assert b.suite == SUITE_ED25519_MLDSA65 and b.format_version == 2

    def test_sizes(self, keys):
        private, _ = keys
        raw = build_bundle_v2(NODE, 1, b"", private)
        assert HEADER_SIZE == 36
        assert OVERHEAD_SIZE == 36 + 64 + 3309 == len(raw)
        b = parse_bundle_v2(raw)
        assert len(b.ed25519_signature) == 64
        assert len(b.ml_dsa_65_signature) == MLDSA65_SIGNATURE_SIZE == 3309

    def test_g12_bundle_declares_suite(self):
        assert "suite" in {f.name for f in dataclasses.fields(VtrcBundleV2)}


class TestTampering:
    @pytest.mark.parametrize("offset", [
        4,                       # format_version
        6,                       # node_id
        14,                      # counter
        HEADER_SIZE + 1,         # firma Ed25519
        HEADER_SIZE + 64 + 1,    # firma ML-DSA-65
        OVERHEAD_SIZE,           # payload
        -1,                      # metadatos
    ], ids=["version", "node_id", "counter", "ed25519", "ml-dsa", "payload", "metadata"])
    def test_any_byte_flip_rejected(self, keys, offset):
        private, public = keys
        raw = bytearray(build_bundle_v2(NODE, 5, b"payload", private, metadata={"a": 1}))
        raw[offset] ^= 0x01
        assert verify_bundle_v2(bytes(raw), public) is False

    @pytest.mark.parametrize("variant", [
        b'{"b":"x","a":1}',
        b'{ "a" : 1 , "b" : "x" }',
        b'{"a":1,"b":"\\u0078"}',
        b'{"a":1,"a":1,"b":"x"}',
    ], ids=["orden", "espacios", "escape", "clave-duplicada"])
    def test_g15_equivalent_metadata_bytes_rejected(self, keys, variant):
        private, public = keys
        raw = build_bundle_v2(NODE, 5, b"payload", private, metadata={"a": 1, "b": "x"})
        fields = list(struct.unpack(vtrc_v2._HEADER_STRUCT, raw[:HEADER_SIZE]))
        original_metadata = raw[OVERHEAD_SIZE + fields[5]:]
        fields[6] = len(variant)
        mutated = (struct.pack(vtrc_v2._HEADER_STRUCT, *fields)
                   + raw[HEADER_SIZE:OVERHEAD_SIZE + fields[5]] + variant)
        assert variant != original_metadata
        assert verify_bundle_v2(mutated, public) is False


class TestNoDowngrade:
    def test_only_ed25519_valid_rejected(self, keys):
        private, public = keys
        raw = bytearray(build_bundle_v2(NODE, 5, b"payload", private))
        raw[HEADER_SIZE + 64:OVERHEAD_SIZE] = bytes(MLDSA65_SIGNATURE_SIZE)
        assert verify_bundle_v2(bytes(raw), public) is False

    def test_only_ml_dsa_valid_rejected(self, keys):
        private, public = keys
        raw = bytearray(build_bundle_v2(NODE, 5, b"payload", private))
        raw[HEADER_SIZE:HEADER_SIZE + 64] = bytes(64)
        assert verify_bundle_v2(bytes(raw), public) is False

    @pytest.mark.parametrize("mix", ["ed-ajena", "ml-ajena", "ambas-ajenas"])
    def test_wrong_or_mixed_keys_rejected(self, keys, other_keys, mix):
        private, public = keys
        _, other = other_keys
        raw = build_bundle_v2(NODE, 5, b"payload", private)
        candidate = {
            "ed-ajena": HybridPublicKey(other.ed25519, public.ml_dsa_65),
            "ml-ajena": HybridPublicKey(public.ed25519, other.ml_dsa_65),
            "ambas-ajenas": other,
        }[mix]
        assert verify_bundle_v2(raw, candidate) is False

    def test_unexpected_suite_rejected(self, keys):
        private, public = keys
        raw = build_bundle_v2(NODE, 5, b"payload", private)
        assert verify_bundle_v2(raw, public, expected_suite=0x02) is False

    def test_unknown_suite_id_rejected_even_if_signed(self, keys):
        private, public = keys
        raw = _signed_raw(private, _header(suite=0x7F), b"p", b"")
        assert verify_bundle_v2(raw, public) is False
        with pytest.raises(VtrcV2Error, match="suite"):
            parse_bundle_v2(raw)


class TestVersionSeparation:
    def test_v1_bundle_not_accepted_as_v2(self, keys):
        ed_private, _ = ed25519_sign.generate_keypair()
        _, public = keys
        v1 = build_bundle(NODE, 5, b"payload", ed_private)
        assert verify_bundle_v2(v1, public) is False

    def test_v2_bundle_not_accepted_as_v1(self, keys):
        private, public = keys
        raw = build_bundle_v2(NODE, 5, b"payload", private)
        try:
            ok = verify_bundle(raw, public.ed25519)
        except Exception:
            ok = False
        assert ok is False

    def test_v2_header_with_version_1_rejected(self, keys):
        private, public = keys
        raw = _signed_raw(private, _header(version=1), b"p", b"")
        assert verify_bundle_v2(raw, public) is False


class TestContractLimits:
    @pytest.mark.parametrize("counter", [0, -1, 2**63, 2**64 - 1, True])
    def test_g16_build_rejects_out_of_range_counter(self, keys, counter):
        private, _ = keys
        with pytest.raises(VtrcV2Error):
            build_bundle_v2(NODE, counter, b"p", private)

    def test_g16_signed_out_of_range_counter_rejected(self, keys):
        private, public = keys
        raw = _signed_raw(private, _header(counter=2**63), b"p", b"")
        assert verify_bundle_v2(raw, public) is False
        with pytest.raises(VtrcV2Error):
            parse_bundle_v2(raw)

    def test_counter_max_accepted(self, keys):
        private, public = keys
        raw = build_bundle_v2(NODE, 2**63 - 1, b"p", private)
        assert verify_bundle_v2(raw, public) is True

    @pytest.mark.parametrize("metadata", [
        b'{"a":1,"a":2}', b"[1,2]", b"\xff\xfe", b"{no json",
    ], ids=["duplicada", "no-objeto", "no-utf8", "no-json"])
    def test_signed_invalid_metadata_rejected(self, keys, metadata):
        private, public = keys
        raw = _signed_raw(private, _header(metadata=metadata), b"p", metadata)
        assert verify_bundle_v2(raw, public) is False

    @pytest.mark.parametrize("cut", [1, 100, OVERHEAD_SIZE])
    def test_truncated_rejected(self, keys, cut):
        private, public = keys
        raw = build_bundle_v2(NODE, 5, b"payload", private)
        assert verify_bundle_v2(raw[:-cut], public) is False

    def test_trailing_bytes_rejected(self, keys):
        private, public = keys
        raw = build_bundle_v2(NODE, 5, b"payload", private)
        assert verify_bundle_v2(raw + b"\x00", public) is False

    @pytest.mark.parametrize("kwargs", [
        {"node_id": b"\x01" * 7}, {"node_id": "x" * 8}, {"payload": "texto"},
    ])
    def test_build_rejects_bad_inputs(self, keys, kwargs):
        private, _ = keys
        args = {"node_id": NODE, "counter": 1, "payload": b"p"} | kwargs
        with pytest.raises(VtrcV2Error):
            build_bundle_v2(args["node_id"], args["counter"], args["payload"], private)

    def test_build_rejects_oversized_metadata(self, keys):
        private, _ = keys
        with pytest.raises(VtrcV2Error):
            build_bundle_v2(NODE, 1, b"p", private, metadata={"x": "a" * 70_000})

    def test_parse_rejects_bad_magic(self, keys):
        private, _ = keys
        raw = b"XXXX" + build_bundle_v2(NODE, 1, b"p", private)[4:]
        with pytest.raises(VtrcV2Error, match="magic"):
            parse_bundle_v2(raw)

    def test_non_bytes_rejected(self, keys):
        _, public = keys
        assert verify_bundle_v2("no-bytes", public) is False

    def test_empty_metadata_parses_as_empty_dict(self, keys):
        private, _ = keys
        assert parse_bundle_v2(build_bundle_v2(NODE, 1, b"p", private)).metadata == {}


class TestKeysAndAdmission:
    def test_key_id_stable_and_distinct(self, keys, other_keys):
        _, public = keys
        _, other = other_keys
        assert public.key_id() == HybridPublicKey(public.ed25519, public.ml_dsa_65).key_id()
        assert public.key_id() != other.key_id()
        assert len(public.key_id()) == 16

    def test_admit_late_bundle_once(self, keys, tmp_path):
        private, public = keys
        store = ReplayStateStore.initialize(tmp_path / "b.db", window_back=64, new_receiver=True)
        late = build_bundle_v2(NODE, 3, b"late", private)
        assert admit_vtrc_v2(build_bundle_v2(NODE, 5, b"x", private), public, store) is not None
        assert admit_vtrc_v2(late, public, store) is not None
        assert admit_vtrc_v2(late, public, store) is None
        store.close()

    def test_admit_rejects_v1_and_bad_signature_without_state(self, keys, tmp_path):
        private, public = keys
        store = ReplayStateStore.initialize(tmp_path / "b.db", window_back=64, new_receiver=True)
        ed_private, _ = ed25519_sign.generate_keypair()
        assert admit_vtrc_v2(build_bundle(NODE, 5, b"x", ed_private), public, store) is None
        raw = bytearray(build_bundle_v2(NODE, 5, b"x", private))
        raw[-1] ^= 0x01
        assert admit_vtrc_v2(bytes(raw), public, store) is None
        assert store._conn.execute("SELECT COUNT(*) FROM scopes").fetchone()[0] == 0
        store.close()

    def test_metadata_is_canonical_json(self, keys):
        private, _ = keys
        raw = build_bundle_v2(NODE, 1, b"p", private, metadata={"b": 2, "a": 1})
        assert raw[OVERHEAD_SIZE + 1:] == json.dumps({"a": 1, "b": 2}, separators=(",", ":")).encode()


class TestEncodedLength:
    def test_encoded_length_from_header(self, keys):
        private, _ = keys
        raw = build_bundle_v2(NODE, 1, b"payload", private, metadata={"a": 1})
        assert vtrc_v2.encoded_length(raw[:HEADER_SIZE]) == len(raw)

    @pytest.mark.parametrize("header", [b"VTRC", b"XXXX" + bytes(32)], ids=["corto", "magic"])
    def test_encoded_length_rejects_bad_header(self, header):
        with pytest.raises(VtrcV2Error):
            vtrc_v2.encoded_length(header)
