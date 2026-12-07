# VTR-CONT-BCAST-000 — Trazabilidad: difusión unidireccional sobre Continuity

Estado: H1–H5 y FEC implementados y medidos por audio; brechas abiertas G9, G14, G18 (y G15/G16 en v1) · Inicio: commit `fc99a1f`, 2026-12-06 · Actualizado: 2026-12-07

## 1. Origen y objetivo

El mecanismo de continuidad por *sneakernet* (una persona que traslada una memoria USB) depende de un traslado físico con riesgos propios: tiempo, pérdida o sustitución del medio, y el factor humano. La idea de esta línea surge de los programas que en los años ochenta se distribuían por radio y se grababan en cinta: un emisor transmite a muchos receptores sin sesión ni canal de retorno.

Objetivo: que un bundle `.vtrc` pueda distribuirse por un canal **unidireccional, intermitente y con pérdidas** (carrusel por radio) conservando integridad, autenticidad y protección contra repetición, y que el receptor declare con exactitud qué recibió, qué reconstruyó y qué verificó.

Pregunta de investigación: ¿es posible preservar la integridad, autenticidad y protección contra repetición de objetos operacionales por canales unidireccionales, intermitentes y con pérdidas, sin depender de conectividad IP?

Clasificación: implementado y medido por audio en la terminal de referencia (H1–H5, FEC); sin prueba de radio real todavía.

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

`BundleFragmenter`, `FragmentStore` y `CounterVerificationStore` hoy solo se usan en pruebas: no hay una cadena de producción emisión → fragmentación → recepción → verificación. *(Al inicio de esta línea. Desde H4 la cadena existe en `core/broadcast.py`: emisión → manifiesto firmado → FEC → recepción → verificación → antirreplay.)*

## 3. Brechas

| # | Brecha | Efecto en difusión | Prueba (P1) |
|---|---|---|---|
| G1 | `CounterVerificationStore` rechaza todo contador ≤ máximo visto | Un bundle legítimo tardío o desordenado se pierde como si fuera replay | `test_late_unseen_counter_accepted` — **cerrada en H1** (`ReplayStateStore` en el camino de difusión; Q-02 sigue estricto) |
| G2 | `ReplayWindow` solo guarda en memoria lo ya visto | Tras reiniciar el receptor, acepta otra vez un contador ya procesado; medido en P2.5: todo el tráfico capturado se reacepta, y reinyectar un frame viejo bloquea después el tráfico legítimo | `test_replay_rejected_after_receiver_restart`; de extremo a extremo en `test_contract_gaps.py` (P2.5) — **cerrada en H1** (`ReplayStateStore`) |
| G3 | Sin corrección de errores (FEC) | Perder un fragmento impide reconstruir hasta la siguiente repetición | `test_bundle_completes_with_one_fragment_lost` — **cerrada en el camino de difusión** con RaptorQ (RFC 6330); `FragmentStore` sigue sin FEC |
| G4 | Bundles incompletos se purgan a los 900 s | Un carrusel con periodo mayor nunca completa el bundle; además, a 1 % de ciclo de trabajo, 900 s alcanzan para unos 8 frames | `test_partial_bundle_survives_until_carousel_repeat` — **cerrada en P2.3** |
| G5 | `dtn.max_bundle_size_kb: 1024` contra una capacidad de 255 × 216 B = 55 080 B; además, con el tamaño de fragmento aleatorio (64–216 B) la capacidad real dependía del azar (ver nota) | Lo declarado no cabe en el fragmentador, y entre 16 320 B y 55 080 B el mismo bundle podía fragmentarse o rechazarse | `test_declared_dtn_limit_fits_fragmenter` — **cerrada en P2.2** |
| G6 | Los estados de custodia suponen acuse de recibo | Sin canal de retorno no existe `ACKED`; faltan estados del receptor | Diseño |
| G7 | Fragmentos sin autenticar; el primero en llegar gana | Un fragmento falso con el mismo índice bloquea al legítimo y envenena el bundle aunque el carrusel lo repita | `test_forged_fragment_does_not_poison_bundle` — **cerrada en H4** en el camino de difusión (`BroadcastReceiver` compara cada fragmento con el manifiesto firmado); `FragmentStore` sigue sin autenticar |
| G8 | Autenticidad frente a vigencia | Un receptor aislado no sabe si tiene la versión más reciente | Diseño |
| G9 | `bundle_id` de 16 bits sin ámbito por emisor | Dos emisores con el mismo `bundle_id` mezclarían fragmentos en un receptor común | Diseño |

Nota sobre G5 (P2.2). La prueba de P1 usaba un fragmentador con tamaño fijo de 216 B, por lo que no veía el efecto del tamaño aleatorio. Con la configuración de producción, un bundle de 255 × 64 = 16 320 B o menos siempre cabía; uno de 40 000 B se rechazaba siempre y uno de 35 000 B se aceptaba en cerca del 85 % de los intentos. P2.2 fija la capacidad en 255 × 216 = 55 080 B: el fragmentador rechaza de entrada lo que excede ese tamaño y, solo cuando lo que falta ya no cabría en los frames restantes, sube el tamaño mínimo del siguiente fragmento. En bundles pequeños el tamaño sigue siendo aleatorio. `dtn.max_bundle_size_kb` queda en 53 (54 272 B), el mayor valor en KB que cabe; `rf.sneakernet.bundle_max_size_mb` no pasa por el fragmentador y no cambia.

Nota sobre G4 (P2.3). Con SF9, 125 kHz y 1 % de ciclo de trabajo, cada frame de 222 B ocupa unos 1.1 s en el aire y obliga a esperar 110.7 s antes del siguiente. Los 900 s por defecto solo alcanzan para unos 8 frames (1.1 a 1.7 KB), así que un bundle mayor no se completaba por LoRa ni siquiera sin pérdidas; un bundle de capacidad máxima (255 frames) tarda cerca de 7.8 h. P2.3 agrega `rf.lora.partial_bundles` con `retention_seconds` (12 h, contadas desde el primer fragmento, sin exceder `dtn.max_ttl_seconds`), `max_bundles` y `max_bytes`. Al llegar al límite se elimina el bundle parcial más antiguo (FIFO, como `storage.guardian`) y nunca el del fragmento que llega. `FragmentStore.from_config` falla si el transporte no declara su política. El valor por defecto de 900 s se conserva para quien construya el almacén sin configuración. Riesgo residual: mientras los fragmentos no estén autenticados (G7, G9), un emisor falso puede llenar el almacén y desplazar parciales legítimos; se resuelve en P3.

Nota sobre G2 y G17 (P2.5, medición). `scripts/measure_live_replay.py` usa `CryptoTransport` de extremo a extremo; reiniciar el receptor equivale a crear uno nuevo con las mismas llaves. Resultados:

| Medición | Resultado |
|---|---|
| M1. Replay de 20 frames en el mismo proceso | 0/20 aceptados |
| M2. Replay de los 20 frames tras reiniciar, en orden ascendente | 20/20 aceptados |
| M3. Tras reiniciar, el atacante reinyecta el frame con `counter=1`; después llegan 200 legítimos desde `counter=21` | 0/200 aceptados |
| M4. 8 o 9 frames perdidos seguidos | 200/200 legítimos aceptados después |
| M4. 10 u 11 frames perdidos seguidos | 0/200 legítimos aceptados después |

M2 y M3 son G2: un reinicio expone todo el tráfico capturado y, además, permite a quien no tiene ninguna llave bloquear el enlace reinyectando un solo frame viejo. M4 es G17 y no requiere atacante: el comentario de `COUNTER_WINDOW_FORWARD` lo justifica como tolerancia a "clock drift", pero el contador no es un reloj, y una racha de pérdidas en LoRa lo supera. G17 hace que la única recuperación sea reiniciar, que reabre G2.

Opciones para la decisión, sin implementar:

| Brecha | Opción | Comentario |
|---|---|---|
| G17 | Quitar el límite hacia adelante y registrar los saltos grandes como anomalía, como Q-04 §3.4 | Desde P2.1 el contador está ligado al nonce autenticado; solo quien tiene la llave simétrica produce un contador lejano, y ese actor ya puede falsificar (G10-b). El límite no protege contra nadie más y sí bloquea el enlace |
| G18 | `CustodyManager.ack()` marca `ACKED` con `verify_hash` opcional; no existe ACK autenticado en el transporte | Un ACK falso o de otro miembro del grupo puede liberar una custodia y perder el dato | Pendiente (P1-quater); cierre en el camino de red con P2.5-c (Q-06 §3.7) |
| G2 | A. Persistir la ventana por nodo con un piso no decreciente y falla explícita si el estado falta o está corrupto, reutilizando el diseño de Q-04 §3.4–§3.7 | Protege contra replay de terceros tras reinicio. Mientras G10-b siga abierto, no protege contra quien tiene la llave compartida |
| G2 | B. Llaves de sesión nuevas en cada arranque | Requiere un intercambio con canal de retorno; no aplica a enlaces unidireccionales |
| G2 | C. Aceptar G2 y deduplicar en la aplicación | Deja M3 (bloqueo con un frame viejo) sin resolver |

Propuesta: corregir G17 sola en un paso corto (P2.5-b) y decidir G2 con la opción A como Q-06, después de aprobar Q-04 para reutilizar su diseño.

Nota sobre G17 (P2.5-b). `ReplayWindow` ya no rechaza un contador autenticado por estar lejos hacia adelante: lo acepta, avanza la ventana y, si el salto supera `COUNTER_WINDOW_FORWARD`, lo registra como anomalía. El conjunto de contadores vistos se poda a `[last − window_back, last]`, así que la memoria no depende del tamaño del salto. Dos pruebas de `test_crypto_transport.py` exigían el rechazo del salto, es decir, fijaban G17; se reescribieron para exigir aceptación con anomalía y que lo que queda detrás de la ventana siga rechazado. Mediciones repetidas con `scripts/measure_live_replay.py`:

| Medición | Antes (`4e999a9`) | Después (P2.5-b) |
|---|---|---|
| M0. Legítimos | 20/20 | 20/20 |
| M1. Replay en el mismo proceso | 0/20 | 0/20 |
| M2. Replay tras reiniciar | 20/20 | 20/20 (G2 sigue abierta; Q-06) |
| M3. Legítimos tras reinyectar un frame viejo | 0/200 | 200/200 |
| M4. 10 y 11 frames perdidos seguidos | 0/200 | 200/200 |

Pruebas de aceptación G17-T01 a T10 en `TestForwardJumpContract` (`test_contract_gaps.py`): pérdidas de 10, 11, 100 y 1 000 frames; salto autenticado aceptado con anomalía; salto no autenticado rechazado con el estado intacto; replay dentro y detrás de la ventana rechazados; contador cerca de 2⁶⁴−1; salto a 2⁶³ con estado acotado. T10 son las pruebas de G10 y G11, que siguen pasando. Condición del revisor: mientras G10-b siga abierta, quien tenga la llave simétrica compartida puede adelantar la ventana a voluntad, así que la corrección no se aprueba para producción hasta cerrar G10-b.

Nota sobre H1. Tras la reorientación aprobada (H1–H5), Q-04 y Q-06 quedan como historial y se sustituyen por un solo `ReplayStateStore` en `core/replay_state.py`: SQLite en WAL con `synchronous=FULL` comprobados al abrir; ámbito `(transporte, node_id, signing_key_id, encryption_key_epoch)`, con `NO_ENCRYPTION_EPOCH` para `.vtrc`; `top` y un `floor` que nunca baja; base que no se crea al abrirla; `initialize()` explícito que exige pisos si el receptor perdió su estado; error de escritura sin admisión; `BEGIN IMMEDIATE`. `CryptoTransport` lo usa con `replay_store=`; `admit_vtrc()` verifica un `.vtrc` antes de registrar su contador. `scripts/measure_live_replay.py` mide ambos modos:

| Medición | Memoria | Persistente (H1) |
|---|---|---|
| M0. Legítimos | 20/20 | 20/20 |
| M1. Replay en el mismo proceso | 0/20 | 0/20 |
| M2. Replay tras reiniciar | 20/20 | **0/20** |
| M3. Legítimos tras reinyectar un frame viejo | 200/200 | 200/200 |
| M4. 8 a 11 frames perdidos seguidos | 200/200 | 200/200 |

Limitaciones registradas: sin `replay_store`, `CryptoTransport` sigue en memoria por compatibilidad con las pruebas existentes (un receptor real debe pasar el almacén); el tamaño de ventana de difusión (Q-04 §3.8) se fija en H4 con mediciones; G10-b sigue abierta (H2), así que en el transporte en vivo el contador sigue autenticado solo ante el grupo; custodia, recibos y recuperación por retos quedan diferidos; G14, G15, G16 y G18 siguen abiertas.

Nota sobre H2. `pack()` obtiene el nonce y el `counter` antes de firmar, y el nodo firma `VTR-FRAME-v2:` ‖ `node_id` ‖ `counter` ‖ época de la llave de grupo ‖ contenido comprimido. `unpack()` verifica lo mismo. Quien solo tiene la llave simétrica compartida ya no puede volver a cifrar un contenido firmado con otro `counter` ni moverlo a otra llave de grupo, y una firma que solo cubre el contenido (formato anterior) se rechaza. Cambia el formato de firma de los frames en vivo; no hay consumidores desplegados (`CryptoTransport` solo se usa en pruebas). También se corrige la documentación del módulo: el cifrado es XSalsa20-Poly1305 (`nacl.secret.SecretBox`), no XChaCha20-Poly1305. Con G10-b cerrada se cumple la condición de producción de P2.5-b (G17).

Nota sobre H3. `.vtrc` v2 añade `suite_id` (0x01 = Ed25519 + ML-DSA-65) al encabezado y firma dos veces el mismo mensaje, `VTRC-v2-SIG:` ‖ encabezado ‖ payload ‖ metadatos tal como se reciben; ML-DSA-65 usa además el contexto FIPS 204 `VTRC-v2`. Verificar exige la suite esperada y las dos firmas; una sola válida no basta, y un bundle v1 nunca se acepta como v2 ni al revés. El `counter` se limita a 1 … 2⁶³−1 y los metadatos deben ser un objeto JSON UTF-8 sin claves duplicadas. ML-DSA-65 viene de `cryptography` ≥ 49 (probado con 49.0 y 50.0), cuyas ruedas incluyen su propio OpenSSL, así que no depende del OpenSSL del sistema. Tamaño fijo por bundle: 36 B de encabezado + 64 B + 3 309 B de firmas = 3 409 B, unos 16 frames de 216 B. Tiempos orientativos en el entorno de desarrollo (no en hardware de campo): firmar ≈ 1 ms, verificar ≈ 0.3 ms. v1 no cambia (Q-02, USB congelado), así que G15 y G16 siguen abiertas solo en v1.

Nota sobre H4. El emisor fragmenta el payload tal cual y firma una sola vez un manifiesto (`.vtrc` v2, Ed25519 + ML-DSA-65) con el SHA-256 de cada fragmento y del payload completo; el manifiesto viaja en fragmentos con el bit alto del `bundle_id`. El receptor verifica el manifiesto, compara cada fragmento de datos con su hash (un fragmento falso se descarta y no bloquea al legítimo: G7), comprueba el hash del payload y solo entonces registra el `counter` del manifiesto en `ReplayStateStore`, así que repetir el carrusel o reiniciar no entrega dos veces. Antes de tener el manifiesto, los fragmentos se guardan en un búfer acotado. `scripts/audio_carousel.py` hace la cadena completa por audio sin emisión de radio: frames en base64 → `minimodem --tx` (Bell 202, 1 200 baud) → WAV → pérdida o ruido simulados → `minimodem --rx` → receptor. Mediciones en el entorno de desarrollo (semilla 1, sin frames fantasma en estas corridas):

| Corrida | Frames manifiesto / datos por vuelta | Audio total | Entregado en | SHA-256 |
|---|---|---|---|---|
| 4 KiB, canal limpio | 35 / 32 | 168 s | vuelta 1 | coincide |
| 4 KiB, 10 % de frames perdidos | 33 / 31 | 434 s | vuelta 3 | coincide |
| 4 KiB, ruido 0.5 | 34 / 30 | 161 s | vuelta 1 | coincide |
| 4 KiB, ruido 1.0 | 32 / 28 | 301 s | vuelta 2 (5 líneas mal decodificadas) | coincide |
| 16 KiB, canal limpio | 51 / 119 | 426 s | vuelta 1 | coincide |
| 4 KiB, ruido 2.0 | — | 444 s | no entregado (679 líneas ilegibles) | — |

Hallazgo: para objetos pequeños la firma híbrida domina el canal. Con 4 KiB, el manifiesto ocupa más frames que los datos (≈ 52 %), porque las firmas fijas suman 3 409 B y los fragmentos tienen tamaño aleatorio (64–216 B, ≈ 140 B en promedio). Con 16 KiB baja a ≈ 30 %. Opciones a medir antes de optimizar: agrupar varios objetos bajo un manifiesto, hashes truncados a 16 B, y fragmentos del manifiesto a tamaño fijo. Límites: el receptor guarda el reensamblado en memoria y acepta un solo emisor (G9 sigue abierta); sin FEC (G3), cada pérdida espera otra vuelta; el audio no es todavía una prueba de radio: el tiempo de aire real depende de la modulación y del ciclo de trabajo que se use.

Nota sobre H4-opt (VTR-CONT-MANIFEST-OPT-001). Se estimaron las tres optimizaciones propuestas y se adoptó solo la que no toca lo que se firma: fragmentos de tamaño fijo (216 B) para manifiesto y datos, ahora el valor por defecto de `build_broadcast()`. No cambia el formato, las firmas, el manifiesto ni el antirreplay; la integridad sigue dependiendo del SHA-256 completo de cada fragmento y del payload, y de la firma híbrida. Mediciones por audio (minimodem, 1 200 baud, mismo script y semillas):

| Payload | Frames por vuelta, aleatorio → fijo | Audio, aleatorio → fijo |
|---|---|---|
| 1 KiB | 31 → 22 | 78 s → 55 s (−29 %) |
| 4 KiB | 63 → 39 | 158 s → 98 s (−38 %) |
| 16 KiB | 167 → 104 | 419 s → 261 s (−38 %) |
| 4 KiB, 10 % de pérdida, 10 semillas | — | media 305 s → 194 s (−36 %); entregado en 1–3 vueltas en ambos casos; SHA-256 coincide en las 20 corridas |

Descartadas por ahora, con la estimación que lo justifica: hashes de 16 B ahorran solo 1–3 frames por objeto con fragmentos fijos y reducirían la resistencia del hash por fragmento, así que se mantienen los 32 B; agrupar varios objetos bajo un manifiesto ahorraría unos 16 frames por objeto adicional, pero exige identidad antirreplay por objeto y entrega independiente, y se evaluará cuando haya objetos pequeños frecuentes. Costo del cambio: el tamaño aleatorio dificultaba estimar el tamaño del payload contando frames; con tamaño fijo el número de frames lo revela con resolución de 216 B. Ocultar el tamaño queda a cargo de los frames fantasma (`GhostScheduler`), que siguen disponibles. `--random-sizes` en `scripts/audio_carousel.py` reproduce la línea base.

Nota sobre H5. `crypto_layer/envelope.py` cifra un objeto para destinatarios conocidos: una llave de contenido aleatoria cifra el payload una vez (AES-256-GCM, con todo el encabezado como AAD) y se envuelve para cada destinatario (AES-256 Key Wrap, RFC 3394) con una KEK de un KEM híbrido X25519 + ML-KEM-768. La KEK sigue el combinador de RFC 9980 §4.2.1 (SHA3-256 sobre ambas partes, la llave efímera X25519, la llave del destinatario, el identificador de suite y un separador de dominio propio, `VTR-Continuity-KEM-v1`). El sobre se transmite como payload de `build_broadcast()`, así que la firma híbrida del manifiesto cubre su SHA-256 completo: el sobre da confidencialidad y la firma da autenticidad; ninguna sustituye a la otra. Con el rechazo implícito de ML-KEM, una encapsulación alterada falla al desenvolver o al descifrar; las pruebas exigen que nunca se entregue contenido, sin importar dónde se detecte. Costo medido por audio (4 KiB, 1 200 baud, tamaño fijo): sin cifrar 39 frames y 97.8 s; 1 destinatario +1 212 B, 45 frames y 112.9 s; 3 destinatarios +3 564 B, 58 frames y 145.5 s. Cada destinatario adicional suma 1 176 B. Fuera de alcance: vincular las llaves de destinatario a `DeviceRegistry` y distribuir la llave de grupo de `CryptoTransport`, que usará este mismo mecanismo en una fase posterior. La reducción de H4-opt medida en la terminal de Luis con 4 KiB fue 153 → 97.8 s (−36.08 %); las cifras de la nota H4-opt son del entorno de desarrollo.

Nota sobre FEC (G3). `core/broadcast.py` codifica datos y manifiesto con RaptorQ (RFC 6330, paquete `raptorq`, Apache-2.0): paquetes de 212 B (símbolo de 208 B + 4 B de PayloadID), uno por fragmento, más `ceil(k × 0.25)` paquetes de reparación; cualquier conjunto de unos k paquetes reconstruye el objeto. Los paquetes de datos se comparan con su SHA-256 del manifiesto antes de entrar al decodificador; los del manifiesto no se pueden autenticar antes de decodificarlo, así que uno falso solo provoca que la firma falle y se espere otra vuelta. El receptor deduce k del manifiesto a partir del número de fragmentos, porque la tasa del manifiesto es fija. El formato del manifiesto pasa a la versión 2 (un SHA-256 por paquete, sin tamaño por entrada) y desaparecen los fragmentos de tamaño aleatorio, incompatibles con FEC; la línea base de tamaño aleatorio queda reproducible en `9a3b8bf`.

Hallazgo de esta fase: un paquete con número de bloque fuente fuera de rango hace entrar en pánico al decodificador de `raptorq` (excepción de Rust que no hereda de `Exception`), así que un solo frame falso podía tumbar el receptor. Ahora se valida el PayloadID (bloque 0 y ESI igual al índice del fragmento) antes de decodificar y cualquier excepción del decodificador se contiene; una prueba inyecta 300 paquetes basura sin que el receptor falle.

Mediciones por audio (4 KiB, 1 200 baud, 10 semillas por fila; tasa del manifiesto 0.25 elegida tras medir 0.25 y 0.5):

| Pérdida de frames | Sin FEC en datos | FEC 0.25 (por defecto) | Vueltas con FEC |
|---|---|---|---|
| 0 % | 125.4 s* | 130.4 s | 1 en las 10 |
| 5 % | 189.9 s* | 122.4 s | 1 en las 10 |
| 10 % | 216.2 s (terminal de Luis, manifiesto 0.25) | 128.4 s (terminal de Luis) | 1 en 9, 2 en 1 |
| 20 % | 300.0 s* | 165.6 s | 1 en 4, 2 en 6 |

\* Manifiesto con FEC 0.5 en esas corridas. Frente a H4-opt (39 frames, 97.8 s en canal limpio) la FEC cuesta unos 13 frames más por vuelta en un canal sin pérdidas, y con 10 % de pérdida reduce el tiempo medio a la entrega de 194 s a 128 s. El SHA-256 coincidió en todas las corridas. `repair_ratio=0` desactiva la FEC de los datos para enlaces sin pérdidas; la del manifiesto se mantiene.

### 3.1 Brechas en contratos compartidos por todos los transportes

Encontradas al verificar que un paquete no autenticado no pueda modificar el estado antirreplay. No dependen de la difusión: afectan al transporte en vivo (`CryptoTransport`), que hoy solo se instancia en pruebas, y al formato `.vtrc`.

| # | Brecha | Efecto | Prueba (P1-bis) |
|---|---|---|---|
| G10 | La firma de `CryptoTransport` cubre solo el contenido; el `counter` de `EncryptedBundle` no está autenticado ni ligado al nonce | Un paquete repetido con el `counter` editado pasa la ventana y se acepta como válido | `test_replay_with_edited_counter_rejected` — **cerrada en P2.1** |
| G10-b | La firma no cubre el `counter` | Quien tiene la llave simétrica compartida puede volver a cifrar un contenido firmado legítimo con un nonce y un `counter` nuevos | `test_reencrypted_replay_by_key_holder_rejected` — **cerrada en H2** (la firma cubre `node_id`, `counter` y la época de la llave de grupo) |
| G11 | `unpack()` registra el `counter` antes de descifrar y verificar | Paquetes falsos con contadores crecientes desplazan la ventana; el siguiente paquete legítimo se rechaza por antiguo | `test_forged_packets_do_not_shift_window` — **cerrada en P2.1** |
| G12 | `.vtrc` v1 fija la firma como Ed25519 de 64 bytes, sin identificador de suite | Cambiar de algoritmo obliga a romper el formato | `test_bundle_declares_its_suite` — **cerrada en H3** para `.vtrc` v2 (`suite_id` firmado); v1 congelado |
| G13 | Presupuesto de firma en RF | Con 216 B útiles por trama, una firma ML-DSA-44 (2 420 B) ocupa 12 tramas y una ML-DSA-87 (4 627 B) 22; Ed25519 (64 B) cabe en una | Diseño — medido en H4: con ML-DSA-65 el manifiesto firmado ocupa unos 31–35 frames para 4 KiB de datos (ver nota H4) |
| G14 | Contratos antirreplay separados para USB y difusión (Q04-D1, opción A) | Un mismo `.vtrc` puede aceptarse una vez por cada camino; un bundle capturado de la radio puede entregarse por USB | Se fija en P2.4 como Q04-T17: necesita `BroadcastReplayStore`, que aún no existe; cierre con Q-04.1 |
| G15 | `verify_bundle` reconstruye los metadatos desde el JSON parseado en lugar de usar los bytes recibidos | Variantes del mismo JSON (orden de claves, espacios, escapes, claves duplicadas) verifican con la misma firma: el formato es maleable en los metadatos | `test_non_canonical_metadata_rejected` (P1-ter, cuatro variantes) — **cerrada en H3** para v2 (se firman y verifican los bytes recibidos); sigue abierta en v1 (USB, congelado) |
| G16 | `.vtrc` admite `counter` hasta 2⁶⁴−1, pero `CounterVerificationStore` y `NonceCounter` lo guardan como `INTEGER` de SQLite con signo | Con `counter ≥ 2⁶³`, `check_and_record` lanza `OverflowError` en lugar de rechazar | `test_out_of_range_counter_rejected_without_exception` (P1-ter, 2⁶³ y 2⁶⁴−1) — v2 limita el `counter` a 1 … 2⁶³−1 (H3); sigue abierta en v1 |
| G17 | `ReplayWindow` rechaza un contador más de `COUNTER_WINDOW_FORWARD` (10) posiciones adelante y en ese caso no avanza | Con 10 frames perdidos seguidos (≈ 18 min a 110.7 s por frame) el receptor rechaza para siempre el tráfico legítimo; solo se recupera reiniciándolo, lo que reabre G2 | `test_recovers_after_10_lost` — **cerrada en P2.5-b** (aprobada para pruebas; para producción, condicionada al cierre de G10-b) |

Pruebas en `core/tests/test_contract_gaps.py`, con el mismo esquema `xfail(strict=True)` y un control por brecha.

Invariantes que ningún transporte puede debilitar:

| Invariante | Estado en `fc99a1f` |
|---|---|
| Verificar autenticidad antes de modificar el estado antirreplay | Se cumple desde P2.1 en `CryptoTransport` |
| El contador está ligado criptográficamente al contenido o al nonce | Ligado al nonce desde P2.1 y cubierto por la firma del nodo desde H2 |
| Si el estado antirreplay se corrompe, el receptor deja de aceptar y no reinicia la ventana en silencio | No definido |
| El ámbito de la ventana es emisor autenticado + generación de llave | Solo `node_id` (G9) |
| El objeto declara su suite criptográfica | No se cumple (G12) |

Las pruebas están en `core/tests/test_broadcast_gaps.py`, marcadas `xfail(strict=True)`: mientras la brecha exista aparecen como XFAIL y el CI sigue en verde; cuando una corrección la cierre, la prueba pasa, `strict` la convierte en fallo y hay que quitar la marca. Cada prueba de brecha tiene a su lado un control que ya pasa y que las correcciones no deben romper.

## 4. Plan

| Paso | Contenido | Cierra |
|---|---|---|
| P0 | Este documento | — |
| P1 | Pruebas de brecha de difusión (`test_broadcast_gaps.py`) | — |
| P1-bis | Pruebas de brecha de contratos compartidos (`test_contract_gaps.py`) | — |
| P2.1 | Descifrar, ligar el `counter` al nonce autenticado por el AEAD y verificar la firma antes de registrar el contador; sin cambio de formato | G10, G11 |
| P2.2 | Capacidad determinista del fragmentador (55 080 B) y límite declarado alineado, con valores frontera | G5 (cerrada) |
| P2.3 | Retención de parciales configurable por transporte, con límites de almacenamiento y expiración | G4 (cerrada) |
| P1-ter | Pruebas de brecha G15 y G16, `xfail(strict=True)`, sin corrección. G14 se fija en P2.4 (Q04-T17) | — |
| P2.4 | Sustituido por H1 | — |
| P2.5 | Medir G2 de extremo a extremo con `CryptoTransport` antes de decidir una corrección. Hecho: `scripts/measure_live_replay.py`; encontró G17 | — (medición) |
| P2.5-b | Quitar el límite hacia adelante de `ReplayWindow`; el umbral queda como indicador de anomalía. Condición de producción (cierre de G10-b) cumplida en H2 | G17 (cerrada) |
| Q-06 | Historial; G2 se resolvió con H1 | — |
| P1-quater | Prueba de brecha G18, `xfail(strict=True)` | — |
| H1 | `ReplayStateStore` (`core/replay_state.py`): estado antirreplay persistente compartido por difusión y en vivo | G1, G2 (cerradas) |
| H2 | Firma de `CryptoTransport` sobre contexto (`node_id`, `counter`, época de la llave de grupo) + contenido | G10-b (cerrada) |
| P2.6 | Estados de recepción (`EMITTED`, `RECEIVED`, `RECONSTRUCTED`, `VERIFIED`, `CONFIRMED` solo con canal de retorno) | G6 |
| Q-05 | Decisión de agilidad criptográfica: suite, épocas, política contra degradación, renovación de evidencia. Debe aprobarse antes de P2.7 | — |
| H3 | `.vtrc` v2 (`crypto_layer/vtrc_v2.py`): suite declarada, Ed25519 + ML-DSA-65 sobre los bytes recibidos, ambas obligatorias; `admit_vtrc_v2()` | G12, G15 (v2) |
| H4 | Manifiesto firmado y receptor de difusión (`core/broadcast.py`); carrusel por audio con minimodem (`scripts/audio_carousel.py`) | G7 (difusión) |
| H4-opt | Fragmentos de tamaño fijo por defecto en difusión; −36.08 % de tiempo de aire medido en la terminal de Luis (4 KiB) | — |
| H5 | Sobre cifrado X25519 + ML-KEM-768 para destinatarios conocidos (`crypto_layer/envelope.py`), transmitido con el manifiesto firmado | — |
| FEC | RaptorQ (RFC 6330) en datos y manifiesto de `core/broadcast.py`; tasa de reparación 0.25 por defecto | G3 (difusión) |
| P3 | Carrusel + FEC (Reed-Solomon sobre fragmentos) con nuevo formato de trama; manifiesto firmado con lista de hashes de fragmentos, que además amortiza el costo de firmas grandes en RF | G3, G7, G9, G13 |
| P4 | VTR-CONT-RF-001: bundle modulado en audio (WAV, `minimodem`) entre dos equipos del laboratorio | Validación de la cadena |

Disposición de G3, G7 y G9: diferidas a P3 porque requieren un formato de trama nuevo. Una brecha solo se considera cerrada cuando su prueba pasa y se retira la marca `xfail`.

Ningún cambio de algoritmo de firma se hace antes de Q-05. Sustituir Ed25519 por ECDSA P-384 no resuelve el riesgo cuántico y repetiría el problema de un algoritmo fijo en el formato.

Fuera de alcance por ahora: criptografía poscuántica (PyNaCl no ofrece ML-KEM/ML-DSA), recuperación semántica y registros alternativos (afectan seguridad funcional), mirrors, HF y bandas de radioaficionado.

## 5. Nota regulatoria

El camino de radio de Continuity es LoRa en la banda ISM de 915 MHz. Antes de cualquier transmisión al aire hay que verificar con el IFT las condiciones de esa banda en México; el `duty_cycle_percent: 1.0` del archivo de configuración es una convención europea y en la Región 2 la banda de 902–928 MHz se regula de otra forma. La fase P4 no transmite: usa archivos de audio.

## 6. Cómo reproducir

```sh
python3 -m pytest core/tests/test_broadcast_gaps.py core/tests/test_contract_gaps.py -rxX -v
python3 -m pytest core/tests/test_broadcast_gaps.py core/tests/test_contract_gaps.py --runxfail -q --tb=line   # muestra la aserción que falla en cada brecha
```
