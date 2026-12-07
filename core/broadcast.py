"""
vtr-continuity — Core
core/broadcast.py

Difusión unidireccional con manifiesto firmado (H4a).

Emisor: el payload se fragmenta tal cual (datos). Un manifiesto lista el
SHA-256 de cada fragmento de datos y el del payload completo; el
manifiesto viaja dentro de un .vtrc v2 (Ed25519 + ML-DSA-65) y también se
fragmenta. Hay una sola firma híbrida por objeto difundido: la del
manifiesto. El carrusel emite manifiesto y datos y se repite.

Receptor:
  - Fragmentos del manifiesto (bundle_id con MANIFEST_FLAG): se juntan;
    al completarse se verifica el .vtrc v2. Si la verificación falla se
    descarta ese manifiesto completo y se espera la siguiente vuelta.
  - Fragmentos de datos: antes de tener el manifiesto se guardan en un
    búfer acotado; con el manifiesto verificado, cada fragmento se compara
    con su hash y los que no coinciden se descartan (G7). Un fragmento
    falso ya no bloquea al legítimo.
  - Datos completos: se comprueba el SHA-256 del payload y solo entonces
    se registra el counter del manifiesto en ReplayStateStore
    (admit_vtrc_v2). Registrar al final evita consumir el counter de un
    objeto que nunca se completó; repetir el carrusel no entrega dos veces.

Límites conocidos: sin FEC (G3), un fragmento perdido espera a la
siguiente vuelta; un emisor que puede transmitir puede negar el servicio
(equivalente a interferencia), pero no hacer aceptar contenido falso.

Referencia: docs/VTR-CONT-BCAST-000.md (G7, H4)

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import hashlib
import logging
import struct
from dataclasses import dataclass, field

from core.dtn_fragmenter import MAX_FRAGMENTS, PAYLOAD_MAX, BundleFragmenter, Fragment
from core.replay_state import ReplayStateStore, admit_vtrc_v2
from crypto_layer.vtrc_v2 import (
    HybridPrivateKey,
    HybridPublicKey,
    build_bundle_v2,
    parse_bundle_v2,
    verify_bundle_v2,
)

logger = logging.getLogger(__name__)

MANIFEST_FLAG = 0x8000                  # bit alto del bundle_id: manifiesto
MANIFEST_MAGIC = b"VTRM"
MANIFEST_VERSION = 1
_MANIFEST_HEAD = ">4sBHI32sB"           # magic, versión, data_bundle_id, data_len, data_sha256, n
_MANIFEST_ENTRY = ">B32s"               # payload_size, sha256 del fragmento
MANIFEST_HEAD_SIZE = struct.calcsize(_MANIFEST_HEAD)    # 44
MANIFEST_ENTRY_SIZE = struct.calcsize(_MANIFEST_ENTRY)  # 33


def fragment_digest(frag: Fragment) -> bytes:
    """Hash de un fragmento de datos: cabecera relevante + bytes útiles."""
    head = struct.pack(">HBBB", frag.bundle_id, frag.frag_index,
                       frag.total_frags, frag.payload_size)
    return hashlib.sha256(b"VTRM-FRAG:" + head + frag.data[:frag.payload_size]).digest()


@dataclass(frozen=True)
class Manifest:
    data_bundle_id: int
    data_len: int
    data_sha256: bytes
    entries: tuple[tuple[int, bytes], ...]   # (payload_size, digest) por índice

    def encode(self) -> bytes:
        out = struct.pack(_MANIFEST_HEAD, MANIFEST_MAGIC, MANIFEST_VERSION,
                          self.data_bundle_id, self.data_len, self.data_sha256,
                          len(self.entries))
        return out + b"".join(struct.pack(_MANIFEST_ENTRY, s, d) for s, d in self.entries)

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
        entries = tuple(
            struct.unpack(_MANIFEST_ENTRY, raw[MANIFEST_HEAD_SIZE + i * MANIFEST_ENTRY_SIZE:
                                               MANIFEST_HEAD_SIZE + (i + 1) * MANIFEST_ENTRY_SIZE])
            for i in range(n))
        if sum(s for s, _ in entries) != data_len:
            raise ValueError("data_len no coincide con los fragmentos")
        return cls(bid, data_len, digest, entries)


def build_broadcast(
    payload: bytes,
    *,
    node_id: bytes,
    counter: int,
    private_key: HybridPrivateKey,
    data_bundle_id: int,
    fragmenter: BundleFragmenter | None = None,
) -> list[Fragment]:
    """Fragmentos de una vuelta del carrusel: manifiesto primero, luego datos."""
    if not 0 <= data_bundle_id < MANIFEST_FLAG:
        raise ValueError("data_bundle_id debe estar en 0 … 0x7FFF")
    # Por defecto, fragmentos de tamaño fijo (PAYLOAD_MAX): medido en H4-opt,
    # reduce ≈ 37 % los frames de un objeto de 4 KiB frente a tamaños
    # aleatorios, sin cambiar el formato ni lo que se firma.
    fragmenter = fragmenter or BundleFragmenter(min_payload=PAYLOAD_MAX,
                                                max_payload=PAYLOAD_MAX)
    data_frags = fragmenter.fragment(data_bundle_id, payload)
    real = [f for f in data_frags if not f.is_ghost]
    manifest = Manifest(
        data_bundle_id=data_bundle_id,
        data_len=len(payload),
        data_sha256=hashlib.sha256(payload).digest(),
        entries=tuple((f.payload_size, fragment_digest(f)) for f in real),
    )
    signed = build_bundle_v2(node_id, counter, manifest.encode(), private_key,
                             metadata={"type": "broadcast-manifest"})
    manifest_frags = fragmenter.fragment(data_bundle_id | MANIFEST_FLAG, signed)
    return manifest_frags + data_frags


@dataclass
class _Pending:
    manifest_frags: dict[int, Fragment] = field(default_factory=dict)
    manifest_raw: bytes | None = None
    manifest: Manifest | None = None
    data_frags: dict[int, Fragment] = field(default_factory=dict)


class BroadcastReceiver:
    """Receptor de carrusel con manifiesto firmado. Estado de reensamblado en memoria."""

    def __init__(
        self,
        public_key: HybridPublicKey,
        store: ReplayStateStore,
        *,
        max_unverified_frames: int = 2 * MAX_FRAGMENTS,
        fragmenter: BundleFragmenter | None = None,
    ) -> None:
        self._public_key = public_key
        self._store = store
        self._max_unverified = max_unverified_frames
        self._fragmenter = fragmenter or BundleFragmenter()
        self._pending: dict[int, _Pending] = {}
        self.stats = {"frames": 0, "malformed": 0, "ghosts": 0, "manifest_rejected": 0,
                      "fragment_rejected": 0, "buffer_full": 0, "duplicate_object": 0,
                      "delivered": 0}

    def _unverified_count(self) -> int:
        return sum(len(p.manifest_frags) + (len(p.data_frags) if p.manifest is None else 0)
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
        return self._ingest_data(data_id, pending, frag)

    def _ingest_manifest(self, data_id: int, pending: _Pending, frag: Fragment) -> bytes | None:
        if pending.manifest is not None or frag.frag_index in pending.manifest_frags:
            return None
        if self._unverified_count() >= self._max_unverified:
            self.stats["buffer_full"] += 1
            return None
        pending.manifest_frags[frag.frag_index] = frag
        if len(pending.manifest_frags) < frag.total_frags:
            return None
        frags = list(pending.manifest_frags.values())
        pending.manifest_frags = {}
        try:
            raw = self._fragmenter.reassemble(frags)
        except ValueError:
            self.stats["manifest_rejected"] += 1
            return None
        if not verify_bundle_v2(raw, self._public_key):
            self.stats["manifest_rejected"] += 1
            logger.warning("[broadcast] manifiesto %d no verifica; se espera otra vuelta", data_id)
            return None
        try:
            manifest = Manifest.decode(parse_bundle_v2(raw).payload)
        except ValueError:
            self.stats["manifest_rejected"] += 1
            return None
        if manifest.data_bundle_id != data_id:
            self.stats["manifest_rejected"] += 1
            return None
        pending.manifest_raw, pending.manifest = raw, manifest
        buffered = list(pending.data_frags.values())
        pending.data_frags = {}
        result = None
        for f in buffered:
            result = self._accept_data(data_id, pending, f) or result
        return result

    def _ingest_data(self, data_id: int, pending: _Pending, frag: Fragment) -> bytes | None:
        if pending.manifest is None:
            if frag.frag_index in pending.data_frags:
                return None
            if self._unverified_count() >= self._max_unverified:
                self.stats["buffer_full"] += 1
                return None
            pending.data_frags[frag.frag_index] = frag
            return None
        return self._accept_data(data_id, pending, frag)

    def _accept_data(self, data_id: int, pending: _Pending, frag: Fragment) -> bytes | None:
        manifest = pending.manifest
        if frag.frag_index in pending.data_frags:
            return None
        if frag.frag_index >= len(manifest.entries) \
                or frag.total_frags != len(manifest.entries):
            self.stats["fragment_rejected"] += 1
            return None
        size, digest = manifest.entries[frag.frag_index]
        if frag.payload_size != size or fragment_digest(frag) != digest:
            self.stats["fragment_rejected"] += 1
            return None
        pending.data_frags[frag.frag_index] = frag
        if len(pending.data_frags) < len(manifest.entries):
            return None
        payload = self._fragmenter.reassemble(list(pending.data_frags.values()))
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
