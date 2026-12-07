"""
vtr-continuity — Core
core/replay_state.py

Estado antirreplay persistente compartido por los transportes (H1).

Cierra G2 (el receptor en vivo olvidaba lo aceptado al reiniciar) y G1
(la difusión necesita aceptar bundles fuera de orden). Q-02 y el camino
USB (`CounterVerificationStore`) no se tocan.

Contratos:
  - Solo se llama con contadores ya autenticados: CryptoTransport.unpack()
    después de descifrar, ligar el counter al nonce y verificar la firma;
    admit_vtrc() después de verify_bundle().
  - Ámbito = (transporte, node_id, signing_key_id, encryption_key_epoch).
    Un ámbito nunca se borra: reactivar una llave recupera su estado.
  - Por ámbito: `top` (mayor aceptado) y `floor` (nunca baja). Se acepta un
    counter no visto con counter > floor; floor = top - window_back - 1,
    igual que ReplayWindow. Un salto hacia adelante se acepta y, si supera
    el umbral, se registra como anomalía (G17).
  - La base nunca se crea al abrirla: initialize() es explícito y distingue
    un receptor nuevo de uno que perdió su estado.
  - Base ausente, corrupta o de otro esquema: excepción al abrir.
  - Error de escritura: no se admite.
  - Comprobación y registro en una transacción BEGIN IMMEDIATE.

Referencias: docs/VTR-CONT-BCAST-000.md (G1, G2, H1); Q-04 y Q-06 quedan
como historial del diseño.

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import hashlib
import logging
import sqlite3
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
COUNTER_MIN = 1
COUNTER_MAX = 2**63 - 1                 # dominio de INTEGER en SQLite (G16)
DEFAULT_ANOMALY_JUMP = 10               # mismo umbral que COUNTER_WINDOW_FORWARD

# .vtrc no se cifra: su contexto de cifrado se declara explícitamente.
NO_ENCRYPTION_EPOCH = bytes(16)


class ReplayStateError(Exception):
    """El estado antirreplay no se puede usar; la admisión no arranca."""


class ReplayStateMissing(ReplayStateError):
    pass


class ReplayStateCorrupt(ReplayStateError):
    pass


class ReplayStateIncompatible(ReplayStateError):
    pass


def signing_key_id(public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()[:16]


def encryption_key_epoch(symmetric_key: bytes) -> bytes:
    """Identificador derivado del material de la llave, con separación de dominio."""
    return hashlib.sha256(b"VTR-ENC-KEY-EPOCH-v1" + symmetric_key).digest()[:16]


@dataclass(frozen=True)
class ReplayScope:
    transport: str
    node_id: bytes
    signing_key_id: bytes
    encryption_key_epoch: bytes

    def encode(self) -> bytes:
        parts = (self.transport.encode("utf-8"), self.node_id,
                 self.signing_key_id, self.encryption_key_epoch)
        if not self.transport or not all(isinstance(p, bytes) and p for p in parts):
            raise ValueError("ReplayScope incompleto")
        return b"".join(struct.pack(">H", len(p)) + p for p in parts)


_SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE scopes (
    scope BLOB PRIMARY KEY,
    top   INTEGER NOT NULL,
    floor INTEGER NOT NULL
);
CREATE TABLE seen (
    scope   BLOB NOT NULL,
    counter INTEGER NOT NULL,
    PRIMARY KEY (scope, counter)
) WITHOUT ROWID;
"""


class ReplayStateStore:
    """Ventana antirreplay persistente por ámbito (SQLite, WAL, synchronous=FULL)."""

    @classmethod
    def initialize(
        cls,
        db_path: Path | str,
        *,
        window_back: int,
        new_receiver: bool,
        floors: Mapping[ReplayScope, int] | None = None,
        anomaly_jump: int = DEFAULT_ANOMALY_JUMP,
    ) -> "ReplayStateStore":
        """
        Crea la base. Acción explícita del operador; nunca ocurre al abrir.

        new_receiver=True: receptor que nunca aceptó tráfico; puede empezar
        vacío. new_receiver=False: receptor que perdió su estado; exige un
        piso por ámbito (contador máximo que pudo haber aceptado), para no
        rehabilitar transmisiones antiguas.
        """
        path = Path(db_path)
        if path.exists():
            raise FileExistsError(f"{path} ya existe; no se sobrescribe estado antirreplay")
        if not isinstance(window_back, int) or isinstance(window_back, bool) or window_back < 0:
            raise ValueError("window_back debe ser int >= 0")
        if not new_receiver and not floors:
            raise ValueError(
                "receptor que perdió su estado: se requiere un piso por ámbito "
                "(new_receiver=False sin floors)")
        if new_receiver and floors:
            raise ValueError("un receptor nuevo no tiene pisos previos")
        for scope, floor in (floors or {}).items():
            scope.encode()
            if not isinstance(floor, int) or isinstance(floor, bool) \
                    or not 0 <= floor <= COUNTER_MAX:
                raise ValueError("cada piso debe ser int en 0 … 2**63-1")

        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("BEGIN;" + _SCHEMA + "COMMIT;")
            conn.execute("BEGIN")
            meta = {
                "schema_version": str(SCHEMA_VERSION),
                "window_back": str(window_back),
                "anomaly_jump": str(anomaly_jump),
                "init_mode": "NEW" if new_receiver else "REBASELINE",
                "created_at": str(int(time.time())),
            }
            conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", meta.items())
            conn.executemany(
                "INSERT INTO scopes (scope, top, floor) VALUES (?, ?, ?)",
                [(s.encode(), f, f) for s, f in (floors or {}).items()])
            conn.execute("COMMIT")
        finally:
            conn.close()
        logger.warning("[replay_state] base inicializada (%s): %s",
                       "receptor nuevo" if new_receiver else "re-baseline", path)
        return cls(path)

    def __init__(self, db_path: Path | str) -> None:
        self._path = Path(db_path)
        if not self._path.is_file():
            raise ReplayStateMissing(
                f"{self._path} no existe; inicializar con ReplayStateStore.initialize()")
        try:
            conn = sqlite3.connect(str(self._path), isolation_level=None,
                                   check_same_thread=False, timeout=30.0)
            if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ReplayStateCorrupt(f"{self._path}: integrity check falló")
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            conn.execute("PRAGMA synchronous=FULL")
            sync = conn.execute("PRAGMA synchronous").fetchone()[0]
            meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        except sqlite3.DatabaseError as exc:
            raise ReplayStateCorrupt(f"{self._path}: {exc}") from exc
        if mode.lower() != "wal" or sync != 2:
            conn.close()
            raise ReplayStateCorrupt(f"{self._path}: journal_mode={mode} synchronous={sync}")
        if meta.get("schema_version") != str(SCHEMA_VERSION):
            conn.close()
            raise ReplayStateIncompatible(
                f"{self._path}: schema_version={meta.get('schema_version')!r}, "
                f"se esperaba {SCHEMA_VERSION}")
        try:
            self._window_back = int(meta["window_back"])
            self._anomaly_jump = int(meta["anomaly_jump"])
        except (KeyError, ValueError) as exc:
            conn.close()
            raise ReplayStateCorrupt(f"{self._path}: meta incompleta") from exc
        self._conn = conn
        self._lock = threading.Lock()

    @property
    def window_back(self) -> int:
        return self._window_back

    def close(self) -> None:
        self._conn.close()

    def state(self, scope: ReplayScope) -> tuple[int, int] | None:
        row = self._conn.execute(
            "SELECT top, floor FROM scopes WHERE scope = ?", (scope.encode(),)).fetchone()
        return None if row is None else (row[0], row[1])

    def check_and_record(self, scope: ReplayScope, counter: int) -> bool:
        """
        True si el counter se acepta y queda registrado. Sin excepción para
        rechazos; un error de escritura devuelve False (no se admite).
        """
        if not isinstance(counter, int) or isinstance(counter, bool) \
                or not COUNTER_MIN <= counter <= COUNTER_MAX:
            logger.warning("[replay_state] counter fuera de rango: %r", counter)
            return False
        key = scope.encode()
        with self._lock:
            conn = self._conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT top, floor FROM scopes WHERE scope = ?", (key,)).fetchone()
                top, floor = row if row else (0, 0)
                if counter <= floor:
                    conn.execute("ROLLBACK")
                    logger.warning("[replay_state] counter=%d <= floor=%d", counter, floor)
                    return False
                if conn.execute("SELECT 1 FROM seen WHERE scope = ? AND counter = ?",
                                (key, counter)).fetchone():
                    conn.execute("ROLLBACK")
                    logger.warning("[replay_state] counter=%d ya aceptado", counter)
                    return False
                if top > 0 and counter > top + self._anomaly_jump:
                    logger.warning(
                        "[replay_state] anomalía: salto de %d contadores (top=%d, counter=%d); "
                        "aceptado", counter - top, top, counter)
                new_top = max(top, counter)
                new_floor = max(floor, new_top - self._window_back - 1)
                conn.execute("INSERT INTO seen (scope, counter) VALUES (?, ?)", (key, counter))
                conn.execute(
                    "INSERT INTO scopes (scope, top, floor) VALUES (?, ?, ?) "
                    "ON CONFLICT(scope) DO UPDATE SET top = excluded.top, floor = excluded.floor",
                    (key, new_top, new_floor))
                conn.execute("DELETE FROM seen WHERE scope = ? AND counter <= ?", (key, new_floor))
                conn.execute("COMMIT")
                return True
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                logger.error("[replay_state] error de escritura, no se admite: %s", exc)
                return False


def admit_vtrc(raw: bytes, public_key: bytes, store: ReplayStateStore,
               transport: str = "broadcast"):
    """
    Verifica un .vtrc y registra su counter en `store`. Devuelve el
    VtrcBundle si se admite, None si no. Nada se escribe si la firma falla.
    """
    from crypto_layer.vtrc_bundle import parse_bundle, verify_bundle

    if not verify_bundle(raw, public_key):
        return None
    bundle = parse_bundle(raw)
    scope = ReplayScope(transport, bundle.node_id, signing_key_id(public_key),
                        NO_ENCRYPTION_EPOCH)
    return bundle if store.check_and_record(scope, bundle.counter) else None


def admit_vtrc_v2(raw: bytes, public_key, store: ReplayStateStore,
                  transport: str = "broadcast"):
    """
    Como admit_vtrc() para .vtrc v2 (firma híbrida Ed25519 + ML-DSA-65).
    El ámbito usa el identificador de la llave híbrida. Un bundle v1 no
    se acepta por esta vía.
    """
    from crypto_layer.vtrc_v2 import parse_bundle_v2, verify_bundle_v2

    if not verify_bundle_v2(raw, public_key):
        return None
    bundle = parse_bundle_v2(raw)
    scope = ReplayScope(transport, bundle.node_id, public_key.key_id(), NO_ENCRYPTION_EPOCH)
    return bundle if store.check_and_record(scope, bundle.counter) else None
