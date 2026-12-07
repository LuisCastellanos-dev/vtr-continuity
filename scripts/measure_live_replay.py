"""
P2.5 — Medición de G2 y G17 con CryptoTransport de extremo a extremo.

Mide, sin modificar código, qué acepta un receptor en vivo:
  M1  replay en el mismo proceso
  M2  replay de todo el tráfico capturado tras reiniciar el receptor
  M3  tráfico legítimo después de que un atacante reinyecta un frame viejo
      en un receptor recién reiniciado
  M4  tráfico legítimo después de perder k frames seguidos

Reiniciar el receptor = crear un CryptoTransport nuevo con las mismas
llaves. El emisor usa un NonceCounter persistente en un directorio
temporal. Uso, desde la raíz del repositorio:

    python3 scripts/measure_live_replay.py

Referencia: docs/VTR-CONT-BCAST-000.md (G2, G17, P2.5)
"""

from __future__ import annotations

import logging
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.crypto_transport import (  # noqa: E402
    COUNTER_WINDOW_BACK,
    COUNTER_WINDOW_FORWARD,
    CryptoTransport,
    NodeRegistry,
    NonceCounter,
)

NODE = bytes.fromhex("0102030405060708")
CAPTURED = 20
AFTER = 200


def main() -> None:
    logging.disable(logging.CRITICAL)
    with tempfile.TemporaryDirectory() as d:
        key = CryptoTransport.generate_symmetric_key()
        signing_key = CryptoTransport.generate_keypair()
        registry = NodeRegistry()
        tx = CryptoTransport(signing_key, key, NODE, registry,
                             nonce_counter=NonceCounter(NODE, Path(d) / "nonce.db"))

        def receiver() -> CryptoTransport:
            return CryptoTransport(signing_key, key, NODE, registry)

        def accepted(rx, bundles) -> int:
            return sum(rx.unpack(b).verified for b in bundles)

        print(f"ReplayWindow: back={COUNTER_WINDOW_BACK} forward={COUNTER_WINDOW_FORWARD}")

        captured = [tx.pack({"seq": i}) for i in range(CAPTURED)]
        rx = receiver()
        print(f"M0  legítimos aceptados                      {accepted(rx, captured)}/{CAPTURED}")
        print(f"M1  replay, mismo proceso                    {accepted(rx, captured)}/{CAPTURED}")
        print(f"M2  replay tras reiniciar (ascendente)       {accepted(receiver(), captured)}/{CAPTURED}")

        rx = receiver()
        rx.unpack(captured[0])
        legit = [tx.pack({"seq": f"legit-{i}"}) for i in range(AFTER)]
        print(f"M3  legítimos tras reinyectar counter={captured[0].counter} "
              f"(legítimo desde {legit[0].counter})  {accepted(rx, legit)}/{AFTER}")

        for lost in (COUNTER_WINDOW_FORWARD - 2, COUNTER_WINDOW_FORWARD - 1,
                     COUNTER_WINDOW_FORWARD, COUNTER_WINDOW_FORWARD + 1):
            rx = receiver()
            rx.unpack(tx.pack({"seq": "first"}))
            for i in range(lost):
                tx.pack({"seq": i})
            after = [tx.pack({"seq": f"after-{i}"}) for i in range(AFTER)]
            print(f"M4  perdidos={lost:2d} seguidos -> legítimos aceptados  {accepted(rx, after)}/{AFTER}")


if __name__ == "__main__":
    main()
