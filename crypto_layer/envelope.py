"""
crypto_layer/envelope.py — Sobre cifrado para destinatarios conocidos (H5).

Una llave de contenido aleatoria (32 B) cifra el payload una sola vez con
AES-256-GCM. Para cada destinatario, esa llave se envuelve con una KEK
derivada de un KEM híbrido X25519 + ML-KEM-768. La combinación sigue la
construcción de RFC 9980 §4.2 (PQC en OpenPGP), con separador de dominio
propio:

    KEK = SHA3-256( mlkemKeyShare || ecdhKeyShare || ecdhCipherText
                    || ecdhPublicKey || algId || domSep || len(domSep) )
    C   = AES-256 Key Wrap (RFC 3394)(KEK, llave de contenido)

ecdhCipherText es la llave pública efímera X25519; ecdhPublicKey, la del
destinatario. Romper un solo componente (X25519 o ML-KEM) no basta para
obtener la KEK.

Este módulo solo da confidencialidad. La autenticidad del emisor la da la
firma híbrida del .vtrc v2 que transporta el sobre (directamente o a
través del manifiesto de core/broadcast.py, que cubre el SHA-256 completo
del sobre). Abrir un sobre no autenticado no prueba quién lo envió.

ML-KEM tiene rechazo implícito: una encapsulación alterada no lanza
excepción, produce otro secreto. El error aparece al desenvolver (AES-KW
comprueba integridad) o al descifrar (GCM); en todos los casos open_envelope
falla y no devuelve contenido.

Formato (big-endian):
    magic "VTRE" (4) | versión 1 (1) | kem_suite 0x01 (1) | aead 0x01 (1)
    | n destinatarios (1)
    | n × [ recipient_id (16) | ecdh_ct (32) | mlkem_ct (1088) | wrapped (40) ]
    | nonce (12) | ciphertext + tag (len(payload) + 16)
El encabezado completo (todo lo anterior al nonce) es el AAD de GCM.

VTR — Vector Telemetry Research © 2026
"""

from __future__ import annotations

import hashlib
import secrets
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

MAGIC = b"VTRE"
VERSION = 1
KEM_SUITE_X25519_MLKEM768 = 0x01
AEAD_AES256GCM = 0x01
ALG_ID = bytes([KEM_SUITE_X25519_MLKEM768])
DOM_SEP = b"VTR-Continuity-KEM-v1"

RECIPIENT_ID_SIZE = 16
ECDH_CT_SIZE = 32
MLKEM_CT_SIZE = 1088
WRAPPED_SIZE = 40
RECIPIENT_ENTRY_SIZE = RECIPIENT_ID_SIZE + ECDH_CT_SIZE + MLKEM_CT_SIZE + WRAPPED_SIZE  # 1176
_HEAD = ">4sBBBB"
HEAD_SIZE = struct.calcsize(_HEAD)          # 8
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_RECIPIENTS = 255


class EnvelopeError(ValueError):
    """Sobre mal formado, no dirigido a este destinatario o que no se puede abrir."""


@dataclass(frozen=True)
class RecipientPublicKey:
    x25519: bytes
    ml_kem_768: bytes

    def recipient_id(self) -> bytes:
        return hashlib.sha256(b"VTRE-RCPT:" + self.x25519 + self.ml_kem_768).digest()[:16]


@dataclass(frozen=True)
class RecipientPrivateKey:
    x25519: X25519PrivateKey
    ml_kem_768: MLKEM768PrivateKey

    def public(self) -> RecipientPublicKey:
        return RecipientPublicKey(self.x25519.public_key().public_bytes_raw(),
                                  self.ml_kem_768.public_key().public_bytes_raw())


def generate_recipient_keypair() -> tuple[RecipientPrivateKey, RecipientPublicKey]:
    private = RecipientPrivateKey(X25519PrivateKey.generate(), MLKEM768PrivateKey.generate())
    return private, private.public()


def combine_kek(mlkem_share: bytes, ecdh_share: bytes, ecdh_ct: bytes,
                ecdh_public: bytes) -> bytes:
    """Combinador de RFC 9980 §4.2.1 con separador de dominio de VTR."""
    return hashlib.sha3_256(mlkem_share + ecdh_share + ecdh_ct + ecdh_public
                            + ALG_ID + DOM_SEP + bytes([len(DOM_SEP)])).digest()


def seal_envelope(payload: bytes, recipients: list[RecipientPublicKey]) -> bytes:
    if not isinstance(payload, bytes):
        raise EnvelopeError("payload debe ser bytes")
    if not 1 <= len(recipients) <= MAX_RECIPIENTS:
        raise EnvelopeError("se requiere entre 1 y 255 destinatarios")
    ids = [r.recipient_id() for r in recipients]
    if len(set(ids)) != len(ids):
        raise EnvelopeError("destinatarios repetidos")
    content_key = secrets.token_bytes(32)
    entries = []
    for rcpt, rid in zip(recipients, ids):
        ephemeral = X25519PrivateKey.generate()
        ecdh_ct = ephemeral.public_key().public_bytes_raw()
        ecdh_share = ephemeral.exchange(X25519PublicKey.from_public_bytes(rcpt.x25519))
        mlkem_share, mlkem_ct = MLKEM768PublicKey.from_public_bytes(rcpt.ml_kem_768).encapsulate()
        kek = combine_kek(mlkem_share, ecdh_share, ecdh_ct, rcpt.x25519)
        entries.append(rid + ecdh_ct + mlkem_ct + aes_key_wrap(kek, content_key))
    header = struct.pack(_HEAD, MAGIC, VERSION, KEM_SUITE_X25519_MLKEM768, AEAD_AES256GCM,
                         len(recipients)) + b"".join(entries)
    nonce = secrets.token_bytes(NONCE_SIZE)
    return header + nonce + AESGCM(content_key).encrypt(nonce, payload, header)


def open_envelope(envelope: bytes, private_key: RecipientPrivateKey) -> bytes:
    """Devuelve el payload o lanza EnvelopeError. Nunca devuelve contenido parcial."""
    if not isinstance(envelope, bytes) or len(envelope) < HEAD_SIZE:
        raise EnvelopeError("sobre demasiado corto")
    magic, version, kem_suite, aead, n = struct.unpack(_HEAD, envelope[:HEAD_SIZE])
    if magic != MAGIC or version != VERSION:
        raise EnvelopeError("magic o versión desconocidos")
    if kem_suite != KEM_SUITE_X25519_MLKEM768 or aead != AEAD_AES256GCM:
        raise EnvelopeError("suite no soportada")
    header_len = HEAD_SIZE + n * RECIPIENT_ENTRY_SIZE
    if n == 0 or len(envelope) < header_len + NONCE_SIZE + TAG_SIZE:
        raise EnvelopeError("longitud inconsistente")
    header = envelope[:header_len]
    public = private_key.public()
    my_id = public.recipient_id()
    for i in range(n):
        entry = header[HEAD_SIZE + i * RECIPIENT_ENTRY_SIZE:HEAD_SIZE + (i + 1) * RECIPIENT_ENTRY_SIZE]
        if entry[:RECIPIENT_ID_SIZE] != my_id:
            continue
        pos = RECIPIENT_ID_SIZE
        ecdh_ct = entry[pos:pos + ECDH_CT_SIZE]
        pos += ECDH_CT_SIZE
        mlkem_ct = entry[pos:pos + MLKEM_CT_SIZE]
        wrapped = entry[pos + MLKEM_CT_SIZE:]
        try:
            ecdh_share = private_key.x25519.exchange(X25519PublicKey.from_public_bytes(ecdh_ct))
            mlkem_share = private_key.ml_kem_768.decapsulate(mlkem_ct)
            kek = combine_kek(mlkem_share, ecdh_share, ecdh_ct, public.x25519)
            content_key = aes_key_unwrap(kek, wrapped)
            nonce = envelope[header_len:header_len + NONCE_SIZE]
            return AESGCM(content_key).decrypt(nonce, envelope[header_len + NONCE_SIZE:], header)
        except (InvalidUnwrap, InvalidTag, ValueError) as exc:
            raise EnvelopeError("no se pudo abrir el sobre") from exc
    raise EnvelopeError("el sobre no está dirigido a este destinatario")
