"""
vtr-continuity — Core
core/broadcast.py

Difusión unidireccional con manifiesto firmado (H4) y FEC RaptorQ (G3).

Emisor:
  - El payload se codifica con RaptorQ (RFC 6330, crate `raptorq`,
    Apache-2.0) en paquetes de 212 B, uno por fragmento: los paquetes
    fuente más ceil(k × repair_ratio) de reparación. Cualquier conjunto de
    unos k paquetes reconstruye el payload.
  - Un manifiesto lista el SHA-256 de cada paquete y el del payload
    completo. Viaja dentro de un .vtrc v2 (Ed25519 + ML-DSA-65), una sola
    firma híbrida por objeto, y también se codifica con RaptorQ (relleno a
    un múltiplo del símbolo; MANIFEST_REPAIR_RATIO fijo, así el receptor
    deduce k a partir del número de fragmentos).

Receptor:
  - Manifiesto: alimenta el decodificador con cada fragmento nuevo; al
    decodificar, verifica el .vtrc v2. Si no verifica, descarta todo y
    espera otra vuelta.
  - Datos: cada fragmento se compara con su hash del manifiesto antes de
    entrar al decodificador (G7). Antes del manifiesto, búfer acotado.
  - Payload decodificado: se comprueba su SHA-256 y solo entonces se
    registra el counter del manifiesto en ReplayStateStore.

Límites: el decodificador del manifiesto recibe fragmentos sin autenticar;
uno falso hace fallar la firma y obliga a esperar otra vuelta (negación de
servicio equivalente a interferencia, nunca contenido aceptado). Un solo
emisor por receptor (G9).

Referencia: docs/VTR-CONT-BCAST-000.md (G3, G7, H4, FEC)

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import hashlib
import logging
import math
import struct
from dataclasses import dataclass, field
from typing import Any

import raptorq

from core.dtn_fragmenter import MAX_FRAGMENTS, PAYLOAD_MAX, Fragment, GhostScheduler

from core.replay_state import ReplayStateStore, admit_vtrc_v2
from crypto_layer.vtrc_v2 import (
    HEADER_SIZE as VTRC_HEADER_SIZE,
    HybridPrivateKey,
    HybridPublicKey,
    VtrcV2Error,
    build_bundle_v2,
    encoded_length,
    parse_bundle_v2,
    verify_bundle_v2,
)

logger = logging.getLogger(__name__)

MANIFEST_FLAG = 0x8000                  # bit alto del bundle_id: manifiesto
MANIFEST_MAGIC = b"VTRM"
MANIFEST_VERSION = 2
_MANIFEST_HEAD = ">4sBHI32sB"           # magic, versión, data_bundle_id, data_len, data_sha256, n
MANIFEST_HEAD_SIZE = struct.calcsize(_MANIFEST_HEAD)    # 44
MANIFEST_ENTRY_SIZE = 32                # SHA-256 completo de cada paquete

# raptorq redondea el símbolo a múltiplo de 8 y agrega 4 B de PayloadID
# (RFC 6330): con mtu = 212, símbolo de 208 B y paquete de 212 B, que cabe
# en los 216 B útiles de un fragmento.
PACKET_SIZE = 212
SYMBOL_SIZE = 208
DEFAULT_REPAIR_RATIO = 0.25
MANIFEST_REPAIR_RATIO = 0.25


def repair_count(k: int, ratio: float) -> int:
    return math.ceil(k * ratio)


def manifest_source_count(n: int) -> int | None:
    """k tal que k + repair_count(k, MANIFEST_REPAIR_RATIO) == n."""
    for k in range(1, n + 1):
        if k + repair_count(k, MANIFEST_REPAIR_RATIO) == n:
            return k
    return None


def _payload_id_ok(frag: Fragment) -> bool:
    """PayloadID de RFC 6330: bloque fuente 0 y ESI igual al índice del fragmento.

    El decodificador de raptorq entra en pánico (excepción de Rust, no
    Exception) con un número de bloque fuera de rango; por eso se valida
    antes de pasarle un paquete sin autenticar.
    """
    return frag.data[0] == 0 and int.from_bytes(frag.data[1:4], "big") == frag.frag_index


def _decode_safely(decoder: Any, packet: bytes) -> tuple[bool, bytes | None]:
    """(ok, resultado). ok=False si el decodificador rechazó el paquete."""
    try:
        return True, decoder.decode(packet)
    except BaseException as exc:          # incluye PanicException de pyo3
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        logger.warning("[broadcast] paquete rechazado por el decodificador: %s", type(exc).__name__)
        return False, None


def fragment_digest(frag: Fragment) -> bytes:
    """Hash de un fragmento de datos: cabecera relevante + bytes útiles."""
    head = struct.pack(">HBBB", frag.bundle_id, frag.frag_index,
                       frag.total_frags, frag.payload_size)
    return hashlib.sha256(b"VTRM-FRAG:" + head + frag.data[:frag.payload_size]).digest()


def _encode(bundle_id: int, data: bytes, ratio: float) -> list[Fragment]:
    k = math.ceil(len(data) / SYMBOL_SIZE)
    n = k + repair_count(k, ratio)
    if not 1 <= n <= MAX_FRAGMENTS:
        raise ValueError(f"objeto de {len(data)} B requiere {n} fragmentos (máximo {MAX_FRAGMENTS})")
    packets = raptorq.Encoder.with_defaults(data, PACKET_SIZE).get_encoded_packets(n - k)
    if len(packets) != n or any(len(p) != PACKET_SIZE for p in packets):
        raise ValueError("RaptorQ produjo paquetes inesperados")
    return [Fragment(bundle_id=bundle_id, frag_index=i, total_frags=n,
                     payload_size=PACKET_SIZE, flags=0, data=p.ljust(PAYLOAD_MAX, b"\x00"))
            for i, p in enumerate(packets)]


@dataclass(frozen=True)
class Manifest:
    data_bundle_id: int
    data_len: int
    data_sha256: bytes
    digests: tuple[bytes, ...]            # uno por paquete, en orden de frag_index

    def encode(self) -> bytes:
        return struct.pack(_MANIFEST_HEAD, MANIFEST_MAGIC, MANIFEST_VERSION,
                           self.data_bundle_id, self.data_len, self.data_sha256,
                           len(self.digests)) + b"".join(self.digests)

    @classmethod
    def decode(cls, raw: bytes) -> "Manifest":
        if len(raw) < MANIFEST_HEAD_SIZE:
            raise ValueError("manifiesto demasiado corto")
        magic, version, bid, data_len, digest, n = struct.unpack(
            _MANIFEST_HEAD, raw[:MANIFEST_HEAD_SIZE])
        if magic != MANIFEST_MAGIC or version != MANIFEST_VERSION:
            raise ValueError("manifiesto con magic o versión desconocidos")
        if bid & MANIFEST_FLAG:
            raise ValueError("data_bundle_id con bit de manifiesto")
        if n == 0 or len(raw) != MANIFEST_HEAD_SIZE + n * MANIFEST_ENTRY_SIZE:
            raise ValueError("longitud del manifiesto no coincide")
        k = math.ceil(data_len / SYMBOL_SIZE)
        if data_len == 0 or k > n:
            raise ValueError("data_len no coincide con el número de paquetes")
        digests = tuple(raw[MANIFEST_HEAD_SIZE + i * 32:MANIFEST_HEAD_SIZE + (i + 1) * 32]
                        for i in range(n))
        return cls(bid, data_len, digest, digests)


def build_broadcast(
    payload: bytes,
    *,
    node_id: bytes,
    counter: int,
    private_key: HybridPrivateKey,
    data_bundle_id: int,
    repair_ratio: float = DEFAULT_REPAIR_RATIO,
    ghosts: GhostScheduler | None = None,
) -> list[Fragment]:
    """Fragmentos de una vuelta del carrusel: manifiesto primero, luego datos."""
    if not 0 <= data_bundle_id < MANIFEST_FLAG:
        raise ValueError("data_bundle_id debe estar en 0 … 0x7FFF")
    if not isinstance(payload, bytes) or not payload:
        raise ValueError("payload debe ser bytes no vacíos")
    if repair_ratio < 0:
        raise ValueError("repair_ratio no puede ser negativo")
    data_frags = _encode(data_bundle_id, payload, repair_ratio)
    manifest = Manifest(data_bundle_id, len(payload), hashlib.sha256(payload).digest(),
                        tuple(fragment_digest(f) for f in data_frags))
    signed = build_bundle_v2(node_id, counter, manifest.encode(), private_key,
                             metadata={"type": "broadcast-manifest"})
    padded = signed.ljust(math.ceil(len(signed) / SYMBOL_SIZE) * SYMBOL_SIZE, b"\x00")
    manifest_frags = _encode(data_bundle_id | MANIFEST_FLAG, padded, MANIFEST_REPAIR_RATIO)
    frames = manifest_frags + data_frags
    if ghosts is None:
        return frames
    out: list[Fragment] = []
    for frag in frames:
        out.append(frag)
        if ghosts.should_inject():
            out.append(ghosts.make_ghost(frag.bundle_id))
    return out


@dataclass
class _Pending:
    manifest_seen: set[int] = field(default_factory=set)
    manifest_decoder: Any = None
    manifest_raw: bytes | None = None
    manifest: Manifest | None = None
    data_seen: dict[int, Fragment] = field(default_factory=dict)
    data_decoder: Any = None


class BroadcastReceiver:
    """Receptor de carrusel con manifiesto firmado y FEC. Estado en memoria."""

    def __init__(self, public_key: HybridPublicKey, store: ReplayStateStore, *,
                 max_unverified_frames: int = 2 * MAX_FRAGMENTS) -> None:
        self._public_key = public_key
        self._store = store
        self._max_unverified = max_unverified_frames
        self._pending: dict[int, _Pending] = {}
        self.stats = {"frames": 0, "malformed": 0, "ghosts": 0, "manifest_rejected": 0,
                      "fragment_rejected": 0, "buffer_full": 0, "duplicate_object": 0,
                      "delivered": 0}

    def _unverified_count(self) -> int:
        return sum(len(p.manifest_seen) + (len(p.data_seen) if p.manifest is None else 0)
                   for p in self._pending.values())

    def ingest(self, raw_frame: bytes) -> bytes | None:
        """Procesa un frame; devuelve el payload si este frame completó un objeto."""
        self.stats["frames"] += 1
        try:
            frag = Fragment.from_bytes(raw_frame)
        except ValueError:
            self.stats["malformed"] += 1
            return None
        if frag.is_ghost:
            self.stats["ghosts"] += 1
            return None
        data_id = frag.bundle_id & ~MANIFEST_FLAG
        pending = self._pending.setdefault(data_id, _Pending())
        if frag.bundle_id & MANIFEST_FLAG:
            return self._ingest_manifest(data_id, pending, frag)
        if pending.manifest is None:
            if frag.frag_index not in pending.data_seen:
                if self._unverified_count() >= self._max_unverified:
                    self.stats["buffer_full"] += 1
                else:
                    pending.data_seen[frag.frag_index] = frag
            return None
        return self._accept_data(data_id, pending, frag)

    def _reset_manifest(self, pending: _Pending) -> None:
        pending.manifest_seen = set()
        pending.manifest_decoder = None
        self.stats["manifest_rejected"] += 1

    def _ingest_manifest(self, data_id: int, pending: _Pending, frag: Fragment) -> bytes | None:
        if pending.manifest is not None or frag.frag_index in pending.manifest_seen:
            return None
        k = manifest_source_count(frag.total_frags)
        if frag.payload_size != PACKET_SIZE or k is None or not _payload_id_ok(frag):
            self.stats["malformed"] += 1
            return None
        if self._unverified_count() >= self._max_unverified:
            self.stats["buffer_full"] += 1
            return None
        if pending.manifest_decoder is None:
            pending.manifest_decoder = raptorq.Decoder.with_defaults(k * SYMBOL_SIZE, PACKET_SIZE)
        pending.manifest_seen.add(frag.frag_index)
        ok, padded = _decode_safely(pending.manifest_decoder, frag.data[:PACKET_SIZE])
        if not ok:
            self._reset_manifest(pending)
            return None
        if padded is None:
            return None
        try:
            raw = padded[:encoded_length(padded[:VTRC_HEADER_SIZE])]
        except VtrcV2Error:
            self._reset_manifest(pending)
            return None
        if any(padded[len(raw):]) or not verify_bundle_v2(raw, self._public_key):
            self._reset_manifest(pending)
            logger.warning("[broadcast] manifiesto %d no verifica; se espera otra vuelta", data_id)
            return None
        try:
            manifest = Manifest.decode(parse_bundle_v2(raw).payload)
        except ValueError:
            self._reset_manifest(pending)
            return None
        if manifest.data_bundle_id != data_id:
            self._reset_manifest(pending)
            return None
        pending.manifest_raw, pending.manifest = raw, manifest
        pending.data_decoder = raptorq.Decoder.with_defaults(manifest.data_len, PACKET_SIZE)
        buffered = list(pending.data_seen.values())
        pending.data_seen = {}
        result = None
        for f in buffered:
            if data_id not in self._pending:
                break
            result = self._accept_data(data_id, pending, f) or result
        return result

    def _accept_data(self, data_id: int, pending: _Pending, frag: Fragment) -> bytes | None:
        manifest = pending.manifest
        if frag.frag_index in pending.data_seen:
            return None
        if frag.total_frags != len(manifest.digests) or frag.frag_index >= len(manifest.digests) \
                or fragment_digest(frag) != manifest.digests[frag.frag_index] \
                or not _payload_id_ok(frag):
            self.stats["fragment_rejected"] += 1
            return None
        pending.data_seen[frag.frag_index] = frag
        ok, payload = _decode_safely(pending.data_decoder, frag.data[:PACKET_SIZE])
        if not ok or payload is None:
            return None
        raw = pending.manifest_raw
        del self._pending[data_id]
        if len(payload) != manifest.data_len \
                or hashlib.sha256(payload).digest() != manifest.data_sha256:
            self.stats["fragment_rejected"] += 1
            return None
        if admit_vtrc_v2(raw, self._public_key, self._store) is None:
            self.stats["duplicate_object"] += 1
            return None
        self.stats["delivered"] += 1
        return payload
