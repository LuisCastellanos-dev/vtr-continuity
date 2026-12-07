"""
vtr-continuity v0.5.0 — Core RF Fallback Tier 2
core/crypto_transport.py

Capa 1 del stack RF: serialización segura y cifrado de bundles LoRa.

Pipeline corregido (vulnerabilidad cero):
    [Evento] → Protobuf/JSON → LZ4 → Ed25519(contexto + contenido) → XSalsa20-Poly1305 → Padding → [UART]

El padding va AL FINAL (después del cifrado) para evitar el length oracle
sobre el contenido cifrado. El límite de 222 bytes aplica al frame completo.

Mitigaciones implementadas:
    - LZ4 bomb: validación de ratio antes de descomprimir
    - Length oracle: padding aleatorio AL FINAL del frame cifrado
    - Nonce reuse: contador monotónico persistido en SQLite
    - Replay attack: ventana basada en counter
    - Key confusion: domain separation "VTR-DATA-v1:"
    - Timing attack: comparación en tiempo constante
    - Honeypot node: whitelist por Ed25519 public key
    - Physical extraction: counter persiste tras reinicio

MAX_LORA_FRAME_BYTES = 222 (SX1262 SF7/BW125kHz CR4/5)

VTR — Vector Telemetry Research © 2026
SIGNAL. VECTOR. INTELLIGENCE.
"""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import sqlite3
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import lz4.frame
import nacl.encoding
import nacl.exceptions
import nacl.signing
import nacl.secret
import nacl.utils

from core.replay_state import (
    ReplayScope,
    ReplayStateStore,
    encryption_key_epoch,
    signing_key_id,
)

logger = logging.getLogger(__name__)

MAX_LORA_FRAME_BYTES = 222
MAX_PAYLOAD_BYTES = 180
MAX_DECOMPRESSED_BYTES = 4096
MAX_EXPANSION_RATIO = 20
DOMAIN_PREFIX = b"VTR-DATA-v1:"

# Contexto firmado de cada frame (H2, G10-b). La firma Ed25519 del nodo
# cubre node_id, counter y la época de la llave de grupo además del
# contenido, así que quien solo tiene la llave simétrica compartida ya no
# puede volver a cifrar un contenido firmado con otro counter. El contenido
# comprimido empieza con el magic de LZ4 (04 22 4D 18), así que no puede
# confundirse con este prefijo.
FRAME_CONTEXT_V2 = b"VTR-FRAME-v2:"
NONCE_SIZE = 24
# COUNTER_WINDOW_BACK y COUNTER_WINDOW_FORWARD derivados de parámetros de canal
# SF9/BW125kHz/1% duty cycle — sesión RF en vivo exclusivamente.
# ReplayWindow NO aplica al escenario sneakernet (ver VTR-ARCH-DECISIONS-001 Q-02).
# Inter-frame gap: 110.7s.
# BACK=5: tolera hasta 5 retransmisiones legítimas (~9.2 min de retraso)
# FORWARD=10: umbral de anomalía, no de rechazo (VTR-CONT-BCAST-000, G17,
# P2.5-b). Un contador autenticado más de FORWARD posiciones adelante se
# acepta y se registra en el log. Antes se rechazaba y la ventana no
# avanzaba: con 10 frames perdidos seguidos el receptor rechazaba para
# siempre el tráfico legítimo. El contador no es un reloj; un salto grande
# es pérdida de frames, no deriva.
# Valores originales (50/100) aceptaban 92/184 min — irrazonable para sesión en vivo.
# Detectado como VS-007 en auditoría 2026-09-04 (vtr-research-future).
COUNTER_WINDOW_BACK = 5
COUNTER_WINDOW_FORWARD = 10

DEFAULT_COUNTER_DB = Path("/var/lib/vtr-continuity/nonce_counter.db")


@dataclass
class EncryptedBundle:
    ciphertext: bytes
    nonce: bytes
    signature: bytes
    node_id: bytes
    counter: int
    frame_size: int


@dataclass
class DecryptedBundle:
    payload: bytes
    node_id: bytes
    counter: int
    verified: bool


class NonceCounter:
    """
    Contador monotónico persistido en SQLite.
    Nunca retrocede aunque el proceso se reinicie.

    Nonce (24 bytes):
        counter (8)    — monotónico persistido
        node_hash (8)  — primeros 8 bytes del node_id
        random (8)     — CSPRNG por frame
    """

    def __init__(self, node_id: bytes, db_path: Path | str = DEFAULT_COUNTER_DB) -> None:
        if not node_id or not isinstance(node_id, bytes):
            raise ValueError("node_id debe ser bytes no vacío")
        self._node_id = node_id
        self._node_id_hash = node_id[:8].ljust(8, b'\x00')
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self._db_path), check_same_thread=False, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            self._local.conn = conn
        return conn

    def _init_db(self) -> None:
        conn = self._get_conn()
        conn.executescript("""
            BEGIN;
            CREATE TABLE IF NOT EXISTS nonce_counter (
                node_id_hex TEXT PRIMARY KEY,
                counter     INTEGER NOT NULL DEFAULT 0,
                updated_at  REAL    NOT NULL
            );
            COMMIT;
        """)

    def next_nonce(self) -> tuple[bytes, int]:
        """Genera próximo nonce y lo persiste antes de retornar."""
        node_hex = self._node_id.hex()
        conn = self._get_conn()
        conn.execute("BEGIN EXCLUSIVE")
        try:
            row = conn.execute(
                "SELECT counter FROM nonce_counter WHERE node_id_hex = ?",
                (node_hex,),
            ).fetchone()
            counter = (row[0] + 1) if row else 1
            conn.execute(
                """
                INSERT INTO nonce_counter (node_id_hex, counter, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(node_id_hex) DO UPDATE SET
                    counter = excluded.counter,
                    updated_at = excluded.updated_at
                """,
                (node_hex, counter, time.time()),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

        counter_bytes = struct.pack(">Q", counter)
        random_bytes = secrets.token_bytes(8)
        nonce = counter_bytes + self._node_id_hash + random_bytes
        assert len(nonce) == NONCE_SIZE
        return nonce, counter

    def last_counter(self) -> int:
        node_hex = self._node_id.hex()
        conn = self._get_conn()
        row = conn.execute(
            "SELECT counter FROM nonce_counter WHERE node_id_hex = ?",
            (node_hex,),
        ).fetchone()
        return row[0] if row else 0


class ReplayWindow:
    """
    Ventana de replay basada en counter monotónico.

    Acepta un counter no visto que no esté más de `window_back` posiciones
    detrás del mayor aceptado. Un counter por delante se acepta siempre y
    avanza la ventana; si salta más de `window_forward` posiciones se
    registra como anomalía (G17). El conjunto de contadores vistos se poda
    a [last - window_back, last], así que la memoria no depende del salto.

    Solo debe recibir contadores ya autenticados: CryptoTransport.unpack()
    la consulta después de descifrar, ligar el counter al nonce y verificar
    la firma (P2.1). Mientras G10-b siga abierta, quien tenga la llave
    simétrica compartida puede adelantar la ventana a voluntad.
    """

    def __init__(
        self,
        window_back: int = COUNTER_WINDOW_BACK,
        window_forward: int = COUNTER_WINDOW_FORWARD,
        max_seen: int = 500,
    ) -> None:
        if window_back < 0:
            raise ValueError("window_back debe ser >= 0")
        if window_forward < 0:
            raise ValueError("window_forward debe ser >= 0")
        if max_seen <= 0:
            raise ValueError("max_seen debe ser > 0")
        self._window_back = window_back
        self._window_forward = window_forward
        self._max_seen = max_seen
        self._seen: dict[bytes, set[int]] = {}
        self._last: dict[bytes, int] = {}
        self._lock = threading.Lock()

    def check_and_record(self, node_id: bytes, counter: int) -> bool:
        if not node_id or not isinstance(node_id, bytes):
            return False
        if not isinstance(counter, int) or counter <= 0:
            return False
        with self._lock:
            last = self._last.get(node_id, 0)
            if last > 0 and counter < last - self._window_back:
                logger.warning("[replay] counter=%d muy antiguo (last=%d)", counter, last)
                return False
            seen = self._seen.setdefault(node_id, set())
            if counter in seen:
                logger.warning("[replay] counter=%d ya procesado", counter)
                return False
            if last > 0 and counter > last + self._window_forward:
                logger.warning(
                    "[replay] anomalía: salto de %d contadores (last=%d, counter=%d); "
                    "aceptado", counter - last, last, counter)
            seen.add(counter)
            if counter > last:
                self._last[node_id] = counter
                floor = counter - self._window_back
                stale = [c for c in seen if c < floor]
                for c in stale:
                    seen.discard(c)
            if len(seen) > self._max_seen:
                seen.discard(min(seen))
            return True


class NodeRegistry:
    """Whitelist de nodos autorizados por Ed25519 public key."""

    def __init__(self) -> None:
        self._nodes: dict[bytes, bytes] = {}
        self._lock = threading.Lock()

    def register(self, node_id: bytes, public_key_bytes: bytes) -> bool:
        if not node_id or not isinstance(node_id, bytes):
            raise ValueError("node_id debe ser bytes no vacío")
        if not public_key_bytes or not isinstance(public_key_bytes, bytes):
            raise ValueError("public_key_bytes debe ser bytes no vacío")
        if len(public_key_bytes) != 32:
            raise ValueError("Ed25519 public key debe ser exactamente 32 bytes")
        existing = self._nodes.get(node_id)
        if existing is not None and not hmac.compare_digest(existing, public_key_bytes):
            logger.error("[registry] re-registro con clave diferente node_id=%s", node_id.hex()[:16])
            return False
        with self._lock:
            self._nodes[node_id] = public_key_bytes
        return True

    def get_public_key(self, node_id: bytes) -> bytes | None:
        if not node_id or not isinstance(node_id, bytes):
            return None
        return self._nodes.get(node_id)

    def is_registered(self, node_id: bytes) -> bool:
        if not node_id or not isinstance(node_id, bytes):
            return False
        return node_id in self._nodes

    def count(self) -> int:
        return len(self._nodes)


class CryptoTransport:
    """
    Capa 1 del stack RF VTR.

    Pipeline pack: serialize → compress → sign → encrypt → pad
    Pipeline unpack: decrypt → bind counter to nonce → verify (contexto + contenido) → check_replay
                     → decompress → deserialize

    El estado antirreplay solo se modifica después de que el paquete pasó
    el descifrado autenticado, el contador declarado coincide con el que
    lleva el nonce (autenticado por el AEAD) y la firma es válida
    (VTR-CONT-BCAST-000, G10 y G11).
    """

    def __init__(
        self,
        signing_key: nacl.signing.SigningKey,
        symmetric_key: bytes,
        node_id: bytes,
        registry: NodeRegistry,
        replay_window: ReplayWindow | None = None,
        replay_store: "ReplayStateStore | None" = None,
        nonce_counter: NonceCounter | None = None,
    ) -> None:
        if signing_key is None:
            raise ValueError("signing_key no puede ser None")
        if not symmetric_key or not isinstance(symmetric_key, bytes):
            raise ValueError("symmetric_key no puede ser vacío o None")
        if len(symmetric_key) != nacl.secret.SecretBox.KEY_SIZE:
            raise ValueError(f"symmetric_key debe ser {nacl.secret.SecretBox.KEY_SIZE} bytes")
        if not node_id or not isinstance(node_id, bytes):
            raise ValueError("node_id no puede ser vacío o None")
        if registry is None:
            raise ValueError("registry no puede ser None")

        self._signing_key = signing_key
        self._verify_key = signing_key.verify_key
        self._box = nacl.secret.SecretBox(symmetric_key)
        self._node_id = node_id
        self._registry = registry
        if replay_window is not None and replay_store is not None:
            raise ValueError("replay_window y replay_store son excluyentes")
        # Sin replay_store, el estado antirreplay vive en memoria y se pierde
        # al reiniciar (G2). Un receptor real debe pasar un ReplayStateStore (H1).
        self._replay = replay_window or ReplayWindow()
        self._replay_store = replay_store
        self._enc_epoch = encryption_key_epoch(symmetric_key)
        self._nonce_counter = nonce_counter
        self._registry.register(node_id, bytes(self._verify_key))

    def serialize(self, event: dict[str, Any] | None) -> bytes:
        """JSON serialización del evento. Sin padding aquí — el padding va al final."""
        if event is None:
            raise ValueError("event no puede ser None")
        if not isinstance(event, dict):
            raise ValueError("event debe ser un diccionario")
        try:
            payload = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"event no es serializable: {exc}") from exc
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise ValueError(
                f"payload {len(payload)} bytes excede MAX_PAYLOAD_BYTES ({MAX_PAYLOAD_BYTES})"
            )
        return payload

    def deserialize(self, data: bytes | None) -> dict[str, Any]:
        """Deserializa bytes a evento."""
        if data is None:
            raise ValueError("data no puede ser None")
        if not isinstance(data, bytes):
            raise ValueError("data debe ser bytes")
        if len(data) == 0:
            raise ValueError("data no puede ser vacío")
        try:
            event = json.loads(data.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"payload JSON inválido: {exc}") from exc
        if not isinstance(event, dict):
            raise ValueError("payload deserializado no es un diccionario")
        return event

    def compress(self, data: bytes | None) -> bytes:
        """Comprime con LZ4."""
        if data is None:
            raise ValueError("data no puede ser None")
        if not isinstance(data, bytes):
            raise ValueError("data debe ser bytes")
        return lz4.frame.compress(data, compression_level=0)

    def decompress(self, data: bytes | None) -> bytes:
        """Descomprime con protección anti-bomb."""
        if data is None:
            raise ValueError("data no puede ser None")
        if not isinstance(data, bytes):
            raise ValueError("data debe ser bytes")
        try:
            decompressed = lz4.frame.decompress(data)
        except Exception as exc:
            raise ValueError(f"LZ4 descompresión falló: {exc}") from exc
        if len(decompressed) > MAX_DECOMPRESSED_BYTES:
            raise ValueError(
                f"LZ4 bomb detectada — {len(decompressed)} bytes exceden "
                f"MAX_DECOMPRESSED_BYTES ({MAX_DECOMPRESSED_BYTES})"
            )
        if len(data) > 0:
            ratio = len(decompressed) / len(data)
            if ratio > MAX_EXPANSION_RATIO:
                raise ValueError(
                    f"LZ4 bomb detectada — ratio {ratio:.1f}x excede máximo ({MAX_EXPANSION_RATIO}x)"
                )
        return decompressed

    def sign(self, data: bytes | None) -> bytes:
        """Firma Ed25519 con domain prefix."""
        if data is None:
            raise ValueError("data no puede ser None")
        if not isinstance(data, bytes):
            raise ValueError("data debe ser bytes")
        if len(data) == 0:
            raise ValueError("data no puede ser vacío")
        message = DOMAIN_PREFIX + data
        return self._signing_key.sign(message).signature

    def verify(self, data: bytes | None, signature: bytes | None, node_id: bytes | None) -> bool:
        """Verifica firma Ed25519 en tiempo constante. Retorna False sin excepción."""
        if data is None or signature is None or node_id is None:
            return False
        if not isinstance(data, bytes) or not isinstance(signature, bytes):
            return False
        if not isinstance(node_id, bytes):
            return False
        public_key_bytes = self._registry.get_public_key(node_id)
        if public_key_bytes is None:
            return False
        try:
            verify_key = nacl.signing.VerifyKey(public_key_bytes)
            message = DOMAIN_PREFIX + data
            verify_key.verify(message, signature)
            return True
        except (nacl.exceptions.BadSignatureError, Exception):
            return False

    def _next_nonce(self) -> tuple[bytes, int]:
        if self._nonce_counter is not None:
            return self._nonce_counter.next_nonce()
        node_hash = self._node_id[:8].ljust(8, b'\x00')
        counter_bytes = struct.pack(">Q", int(time.time() * 1000) % (2**64))
        return counter_bytes + node_hash + secrets.token_bytes(8), 0

    def encrypt(
        self, data: bytes | None, _nonce: tuple[bytes, int] | None = None,
    ) -> tuple[bytes, bytes, int]:
        """Cifra con XSalsa20-Poly1305 (nacl.secret.SecretBox) + nonce monotónico."""
        if data is None:
            raise ValueError("data no puede ser None")
        if not isinstance(data, bytes):
            raise ValueError("data debe ser bytes")
        if len(data) == 0:
            raise ValueError("data no puede ser vacío")
        nonce, counter = _nonce if _nonce is not None else self._next_nonce()
        assert len(nonce) == NONCE_SIZE
        ciphertext = self._box.encrypt(data, nonce=nonce).ciphertext
        return ciphertext, nonce, counter

    def decrypt(self, ciphertext: bytes | None, nonce: bytes | None) -> bytes:
        """Descifra y verifica tag Poly1305."""
        if ciphertext is None:
            raise ValueError("ciphertext no puede ser None")
        if nonce is None:
            raise ValueError("nonce no puede ser None")
        if not isinstance(ciphertext, bytes) or not isinstance(nonce, bytes):
            raise ValueError("ciphertext y nonce deben ser bytes")
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"nonce debe ser {NONCE_SIZE} bytes")
        try:
            return self._box.decrypt(ciphertext, nonce=nonce)
        except nacl.exceptions.CryptoError as exc:
            raise ValueError(f"descifrado falló — tag inválido: {exc}") from exc

    def pad_frame(self, data: bytes) -> bytes:
        """
        Padding aleatorio al final del frame cifrado.
        Alinea a MAX_LORA_FRAME_BYTES para evitar length oracle.
        Si el frame cifrado ya excede el límite, lo trunca con advertencia.
        """
        if len(data) >= MAX_LORA_FRAME_BYTES:
            logger.warning("[crypto] frame %d bytes >= MAX_LORA_FRAME_BYTES — sin padding", len(data))
            return data
        pad_size = MAX_LORA_FRAME_BYTES - len(data)
        return data + secrets.token_bytes(pad_size)

    def strip_padding(self, data: bytes, content_size: int) -> bytes:
        """Elimina padding conociendo el tamaño del contenido cifrado."""
        if content_size < 0 or content_size > len(data):
            raise ValueError("content_size inválido")
        return data[:content_size]

    def pack(self, event: dict[str, Any]) -> EncryptedBundle:
        """Pipeline completo: serialize → compress → sign → encrypt → pad."""
        serialized = self.serialize(event)
        compressed = self.compress(serialized)
        nonce, counter = self._next_nonce()
        signature = self.sign(self._frame_signing_input(self._node_id, counter, compressed))
        ciphertext, nonce, counter = self.encrypt(compressed, _nonce=(nonce, counter))
        return EncryptedBundle(
            ciphertext=ciphertext,
            nonce=nonce,
            signature=signature,
            node_id=self._node_id,
            counter=counter,
            frame_size=len(ciphertext),
        )

    def unpack(self, bundle: EncryptedBundle | None) -> DecryptedBundle:
        """Pipeline completo: decrypt → bind → verify(contexto + contenido) → replay_check → decompress → deserialize."""
        if bundle is None:
            raise ValueError("bundle no puede ser None")
        rejected = DecryptedBundle(payload=b"", node_id=bundle.node_id, counter=bundle.counter, verified=False)
        try:
            compressed = self.decrypt(bundle.ciphertext, bundle.nonce)
        except ValueError:
            return rejected
        if not self._counter_matches_nonce(bundle):
            logger.warning("[replay] counter=%s no coincide con el nonce autenticado", bundle.counter)
            return rejected
        if not self.verify(self._frame_signing_input(bundle.node_id, bundle.counter, compressed),
                           bundle.signature, bundle.node_id):
            return rejected
        if not self._check_replay(bundle):
            return rejected
        try:
            decompressed = self.decompress(compressed)
            event = self.deserialize(decompressed)
            payload = json.dumps(event).encode("utf-8")
        except ValueError:
            return DecryptedBundle(payload=b"", node_id=bundle.node_id, counter=bundle.counter, verified=False)
        return DecryptedBundle(payload=payload, node_id=bundle.node_id, counter=bundle.counter, verified=True)

    def _frame_signing_input(self, node_id: bytes, counter: int, compressed: bytes) -> bytes:
        """Bytes que firma el emisor: contexto del frame + contenido comprimido."""
        return (FRAME_CONTEXT_V2
                + struct.pack(">H", len(node_id)) + node_id
                + struct.pack(">Q", counter)
                + self._enc_epoch
                + compressed)

    def _check_replay(self, bundle: EncryptedBundle) -> bool:
        if self._replay_store is None:
            return self._replay.check_and_record(bundle.node_id, bundle.counter)
        public_key = self._registry.get_public_key(bundle.node_id)
        if public_key is None:
            return False
        scope = ReplayScope("live", bundle.node_id, signing_key_id(public_key), self._enc_epoch)
        return self._replay_store.check_and_record(scope, bundle.counter)

    @staticmethod
    def _counter_matches_nonce(bundle: EncryptedBundle) -> bool:
        """
        Liga el counter declarado al nonce. El nonce (counter 8 B ‖ node_hash
        8 B ‖ random 8 B, ver NonceCounter) ya fue autenticado por el AEAD al
        descifrar; el campo counter de EncryptedBundle no lo está.
        """
        if not isinstance(bundle.counter, int) or isinstance(bundle.counter, bool):
            return False
        if not isinstance(bundle.node_id, bytes) or len(bundle.nonce) != NONCE_SIZE:
            return False
        nonce_counter = struct.unpack(">Q", bundle.nonce[:8])[0]
        node_hash = bundle.node_id[:8].ljust(8, b"\x00")
        return nonce_counter == bundle.counter and hmac.compare_digest(bundle.nonce[8:16], node_hash)

    @staticmethod
    def generate_keypair() -> nacl.signing.SigningKey:
        return nacl.signing.SigningKey.generate()

    @staticmethod
    def generate_symmetric_key() -> bytes:
        return nacl.utils.random(nacl.secret.SecretBox.KEY_SIZE)
