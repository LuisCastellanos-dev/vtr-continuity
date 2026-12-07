"""
crypto_layer/vtrc_v2.py — Formato .vtrc v2 con firma híbrida (H3).

Cierra, para v2, tres brechas del formato v1 (docs/VTR-CONT-BCAST-000.md):
  G12  v1 no declara su suite criptográfica: v2 lleva `suite_id`, cubierto
       por las dos firmas.
  G15  v1 verifica un JSON de metadatos vuelto a serializar: v2 firma y
       verifica los bytes recibidos tal cual.
  G16  v1 admite counter hasta 2**64-1 aunque el almacén guarda hasta
       2**63-1: v2 limita el counter a 1 … 2**63-1 al construir y al leer.

v1 (crypto_layer/vtrc_bundle.py) no cambia: Q-02 y el camino USB están
congelados. Un bundle v1 nunca se acepta como v2 ni al revés; el receptor
elige explícitamente qué verificador usa. No hay degradación automática.

Formato (orden fijo, big-endian):

    HEADER (36 bytes)
        magic           4   b"VTRC"
        format_version  1   2
        suite_id        1   0x01 = Ed25519 + ML-DSA-65
        node_id         8
        counter         8   1 … 2**63-1
        payload_length  4
        metadata_length 2
        created_at_hint 8   informativo; nunca para antirreplay (Q-02)
    SIGNATURES (longitudes fijas por suite)
        ed25519         64
        ml_dsa_65       3309  (FIPS 204)
    PAYLOAD             payload_length bytes
    METADATA            metadata_length bytes, objeto JSON UTF-8

Mensaje firmado por ambas firmas:

    b"VTRC-v2-SIG:" || HEADER || PAYLOAD || METADATA

ML-DSA-65 usa además el contexto FIPS 204 b"VTRC-v2". Verificar exige que
las DOS firmas sean válidas y que la suite sea la que el receptor espera.

Dependencias: PyNaCl (Ed25519, vía ed25519_sign) y cryptography >= 49
(ML-DSA-65; las ruedas incluyen su propio OpenSSL).

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import hashlib
import json
import struct
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

from crypto_layer import ed25519_sign
from crypto_layer.errors import CryptoError

MAGIC = b"VTRC"
FORMAT_VERSION = 2
SUITE_ED25519_MLDSA65 = 0x01

ED25519_SIGNATURE_SIZE = 64
MLDSA65_SIGNATURE_SIZE = 3309
MLDSA65_PUBLIC_KEY_SIZE = 1952
SIGNATURES_SIZE = ED25519_SIGNATURE_SIZE + MLDSA65_SIGNATURE_SIZE

_HEADER_STRUCT = ">4sBB8sQIHQ"
HEADER_SIZE = struct.calcsize(_HEADER_STRUCT)          # 36
OVERHEAD_SIZE = HEADER_SIZE + SIGNATURES_SIZE          # 3409

COUNTER_MIN = 1
COUNTER_MAX = 2**63 - 1
MAX_PAYLOAD_SIZE = 64 * 1024 * 1024
MAX_METADATA_SIZE = 2**16 - 1

SIGNING_DOMAIN = b"VTRC-v2-SIG:"
MLDSA_CONTEXT = b"VTRC-v2"


class VtrcV2Error(ValueError):
    """Bundle v2 mal formado o fuera de contrato."""


@dataclass(frozen=True)
class HybridPublicKey:
    ed25519: bytes
    ml_dsa_65: bytes

    def key_id(self) -> bytes:
        """Identificador de la llave híbrida (ámbito de ReplayStateStore)."""
        return hashlib.sha256(b"VTRC-v2-KEY:" + self.ed25519 + self.ml_dsa_65).digest()[:16]


@dataclass(frozen=True)
class HybridPrivateKey:
    ed25519: bytes
    ml_dsa_65: MLDSA65PrivateKey


@dataclass(frozen=True)
class VtrcBundleV2:
    suite: int
    node_id: bytes
    counter: int
    payload: bytes
    metadata: dict[str, Any]
    created_at_hint: int
    ed25519_signature: bytes
    ml_dsa_65_signature: bytes
    format_version: int = FORMAT_VERSION


def generate_hybrid_keypair() -> tuple[HybridPrivateKey, HybridPublicKey]:
    ed_private, ed_public = ed25519_sign.generate_keypair()
    ml_private = MLDSA65PrivateKey.generate()
    return (HybridPrivateKey(ed_private, ml_private),
            HybridPublicKey(ed_public, ml_private.public_key().public_bytes_raw()))


def _check_counter(counter: Any) -> None:
    if not isinstance(counter, int) or isinstance(counter, bool) \
            or not COUNTER_MIN <= counter <= COUNTER_MAX:
        raise VtrcV2Error("counter debe ser int en 1 … 2**63-1")


def _decode_metadata(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}

    def no_duplicates(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise VtrcV2Error("metadatos con claves duplicadas")
        return dict(pairs)

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VtrcV2Error(f"metadatos no son JSON UTF-8: {exc}") from exc
    if not isinstance(value, dict):
        raise VtrcV2Error("metadatos deben ser un objeto JSON")
    return value


def build_bundle_v2(
    node_id: bytes,
    counter: int,
    payload: bytes,
    private_key: HybridPrivateKey,
    metadata: dict[str, Any] | None = None,
    created_at_hint: int | None = None,
) -> bytes:
    if not isinstance(node_id, bytes) or len(node_id) != 8:
        raise VtrcV2Error("node_id debe ser bytes de longitud 8")
    _check_counter(counter)
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD_SIZE:
        raise VtrcV2Error("payload inválido o demasiado grande")
    metadata_bytes = (json.dumps(metadata, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False).encode("utf-8")
                      if metadata else b"")
    if len(metadata_bytes) > MAX_METADATA_SIZE:
        raise VtrcV2Error("metadatos demasiado grandes")
    hint = int(time.time()) if created_at_hint is None else int(created_at_hint)
    header = struct.pack(_HEADER_STRUCT, MAGIC, FORMAT_VERSION, SUITE_ED25519_MLDSA65,
                         node_id, counter, len(payload), len(metadata_bytes), hint)
    message = SIGNING_DOMAIN + header + payload + metadata_bytes
    ed_signature = ed25519_sign.sign(message, private_key.ed25519)
    ml_signature = private_key.ml_dsa_65.sign(message, MLDSA_CONTEXT)
    return header + ed_signature + ml_signature + payload + metadata_bytes


def _split(raw: bytes) -> tuple[tuple, bytes, bytes, bytes, bytes, bytes]:
    if not isinstance(raw, bytes) or len(raw) < OVERHEAD_SIZE:
        raise VtrcV2Error("bundle más corto que el encabezado y las firmas")
    header = raw[:HEADER_SIZE]
    fields = struct.unpack(_HEADER_STRUCT, header)
    magic, version, suite, _node, _counter, payload_len, metadata_len, _hint = fields
    if magic != MAGIC:
        raise VtrcV2Error("magic inválido")
    if version != FORMAT_VERSION:
        raise VtrcV2Error(f"format_version={version}; este verificador solo acepta v2")
    if suite != SUITE_ED25519_MLDSA65:
        raise VtrcV2Error(f"suite_id desconocido: {suite:#04x}")
    if len(raw) != OVERHEAD_SIZE + payload_len + metadata_len:
        raise VtrcV2Error("longitud total no coincide con el encabezado")
    pos = HEADER_SIZE
    ed_signature = raw[pos:pos + ED25519_SIGNATURE_SIZE]
    pos += ED25519_SIGNATURE_SIZE
    ml_signature = raw[pos:pos + MLDSA65_SIGNATURE_SIZE]
    pos += MLDSA65_SIGNATURE_SIZE
    payload = raw[pos:pos + payload_len]
    metadata = raw[pos + payload_len:]
    return fields, header, ed_signature, ml_signature, payload, metadata


def encoded_length(header: bytes) -> int:
    """Longitud total de un bundle v2 a partir de su encabezado (sin verificar)."""
    if len(header) < HEADER_SIZE:
        raise VtrcV2Error("encabezado incompleto")
    fields = struct.unpack(_HEADER_STRUCT, header[:HEADER_SIZE])
    if fields[0] != MAGIC or fields[1] != FORMAT_VERSION:
        raise VtrcV2Error("no es un bundle v2")
    return OVERHEAD_SIZE + fields[5] + fields[6]


def parse_bundle_v2(raw: bytes) -> VtrcBundleV2:
    """Parseo estructural; NO verifica firmas. Usar verify_bundle_v2 antes."""
    fields, _header, ed_signature, ml_signature, payload, metadata = _split(raw)
    _magic, _version, suite, node_id, counter, _pl, _ml, hint = fields
    _check_counter(counter)
    return VtrcBundleV2(suite=suite, node_id=node_id, counter=counter, payload=payload,
                        metadata=_decode_metadata(metadata), created_at_hint=hint,
                        ed25519_signature=ed_signature, ml_dsa_65_signature=ml_signature)


def verify_bundle_v2(raw: bytes, public_key: HybridPublicKey,
                     expected_suite: int = SUITE_ED25519_MLDSA65) -> bool:
    """True solo si la suite es la esperada y AMBAS firmas son válidas."""
    try:
        fields, header, ed_signature, ml_signature, payload, metadata = _split(raw)
        if fields[2] != expected_suite:
            return False
        _check_counter(fields[4])
        message = SIGNING_DOMAIN + header + payload + metadata
        if not ed25519_sign.verify(message, ed_signature, public_key.ed25519):
            return False
        MLDSA65PublicKey.from_public_bytes(public_key.ml_dsa_65).verify(
            ml_signature, message, MLDSA_CONTEXT)
        _decode_metadata(metadata)
        return True
    except (VtrcV2Error, InvalidSignature, CryptoError, ValueError, TypeError):
        return False
