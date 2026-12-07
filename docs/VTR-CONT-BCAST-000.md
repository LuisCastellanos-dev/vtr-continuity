# VTR-CONT-BCAST-000 — Trazabilidad: difusión unidireccional sobre Continuity

Estado: P0 (trazabilidad) + P1 (pruebas de brecha) · Base: commit `fc99a1f` · Fecha: 2026-12-06

## 1. Origen y objetivo

El mecanismo de continuidad por *sneakernet* (una persona que traslada una memoria USB) depende de un traslado físico con riesgos propios: tiempo, pérdida o sustitución del medio, y el factor humano. La idea de esta línea surge de los programas que en los años ochenta se distribuían por radio y se grababan en cinta: un emisor transmite a muchos receptores sin sesión ni canal de retorno.

Objetivo: que un bundle `.vtrc` pueda distribuirse por un canal **unidireccional, intermitente y con pérdidas** (carrusel por radio) conservando integridad, autenticidad y protección contra repetición, y que el receptor declare con exactitud qué recibió, qué reconstruyó y qué verificó.

Pregunta de investigación: ¿es posible preservar la integridad, autenticidad y protección contra repetición de objetos operacionales por canales unidireccionales, intermitentes y con pérdidas, sin depender de conectividad IP?

Clasificación: E0 (hipótesis de diseño) hasta que las pruebas de §4 pasen con código real.

## 2. Lo que ya existe (leído en `fc99a1f`)

| Necesidad de la difusión | Pieza existente |
|---|---|
| Radio | `config/rf_config.yaml`: LoRa 915 MHz (ISM), SF9, BW 125 kHz; BLE mesh; sneakernet (64 MB) |
| Fragmentación | `core/dtn_fragmenter.py`: tramas de 222 B (6 de encabezado + 216 útiles), reordenamiento, descarte de duplicados, tramas fantasma con jitter, purga a 900 s |
| Contenedor independiente del medio | `crypto_layer/vtrc_bundle.py`: bundle `.vtrc` firmado (Ed25519), con `node_id` y contador, sin sesión |
| Antirreplay sin sesión | `CounterVerificationStore` (SQLite, estrictamente monótono) |
| Antirreplay con sesión | `ReplayWindow` en `core/crypto_transport.py` (memoria, ventana −5/+10) |
| Custodia | `core/custody_manager.py`: `PENDING`, `ACKED`, `FAILED`, `TRANSFER` |
| DTN | `rf_config.yaml` declara Bundle Protocol v7 (RFC 9171) |

`BundleFragmenter`, `FragmentStore` y `CounterVerificationStore` hoy solo se usan en pruebas: no hay una cadena de producción emisión → fragmentación → recepción → verificación.

## 3. Brechas

| # | Brecha | Efecto en difusión | Prueba (P1) |
|---|---|---|---|
| G1 | `CounterVerificationStore` rechaza todo contador ≤ máximo visto | Un bundle legítimo tardío o desordenado se pierde como si fuera replay | `test_late_unseen_counter_accepted` |
| G2 | `ReplayWindow` solo guarda en memoria lo ya visto | Tras reiniciar el receptor, acepta otra vez un contador ya procesado | `test_replay_rejected_after_receiver_restart` |
| G3 | Sin corrección de errores (FEC) | Perder un fragmento impide reconstruir hasta la siguiente repetición | `test_bundle_completes_with_one_fragment_lost` |
| G4 | Bundles incompletos se purgan a los 900 s | Un carrusel con periodo mayor nunca completa el bundle | `test_partial_bundle_survives_until_carousel_repeat` |
| G5 | `dtn.max_bundle_size_kb: 1024` contra una capacidad de 255 × 216 B = 55 080 B | Lo declarado no cabe en el fragmentador | `test_declared_dtn_limit_fits_fragmenter` |
| G6 | Los estados de custodia suponen acuse de recibo | Sin canal de retorno no existe `ACKED`; faltan estados del receptor | Diseño |
| G7 | Fragmentos sin autenticar; el primero en llegar gana | Un fragmento falso con el mismo índice bloquea al legítimo y envenena el bundle aunque el carrusel lo repita | `test_forged_fragment_does_not_poison_bundle` |
| G8 | Autenticidad frente a vigencia | Un receptor aislado no sabe si tiene la versión más reciente | Diseño |
| G9 | `bundle_id` de 16 bits sin ámbito por emisor | Dos emisores con el mismo `bundle_id` mezclarían fragmentos en un receptor común | Diseño |

Las pruebas están en `core/tests/test_broadcast_gaps.py`, marcadas `xfail(strict=True)`: mientras la brecha exista aparecen como XFAIL y el CI sigue en verde; cuando una corrección la cierre, la prueba pasa, `strict` la convierte en fallo y hay que quitar la marca. Cada prueba de brecha tiene a su lado un control que ya pasa y que las correcciones no deben romper.

## 4. Plan

| Fase | Contenido | Cierra |
|---|---|---|
| P0 | Este documento | — |
| P1 | Pruebas de brecha (`xfail` estrictas) | — |
| P2 | Antirreplay persistente con conjunto de contadores vistos y ventana; retención de parciales configurable por transporte; estados de recepción (`EMITTED`, `RECEIVED`, `RECONSTRUCTED`, `VERIFIED`, `CONFIRMED` solo con canal de retorno); límite de tamaño alineado con la configuración | G1, G2, G4, G5, G6 |
| P3 | Carrusel + FEC (Reed-Solomon sobre fragmentos) con nueva versión de formato de trama; deduplicación que no deje ganar al primer fragmento (p. ej., lista de hashes de fragmentos en un manifiesto firmado) | G3, G7, G9 |
| P4 | VTR-CONT-RF-001: bundle modulado en audio (WAV, `minimodem`) entre dos equipos del laboratorio, con pérdidas, duplicados, alteraciones y recepción tardía inyectados | Validación de la cadena |

Fuera de alcance por ahora: criptografía poscuántica (PyNaCl no ofrece ML-KEM/ML-DSA), recuperación semántica y registros alternativos (afectan seguridad funcional), mirrors, HF y bandas de radioaficionado.

## 5. Nota regulatoria

El camino de radio de Continuity es LoRa en la banda ISM de 915 MHz. Antes de cualquier transmisión al aire hay que verificar con el IFT las condiciones de esa banda en México; el `duty_cycle_percent: 1.0` del archivo de configuración es una convención europea y en la Región 2 la banda de 902–928 MHz se regula de otra forma. La fase P4 no transmite: usa archivos de audio.

## 6. Cómo reproducir

```sh
python3 -m pytest core/tests/test_broadcast_gaps.py -rxX -v
python3 -m pytest core/tests/test_broadcast_gaps.py --runxfail -q --tb=line   # muestra la aserción que falla en cada brecha
```
