# Decisión arquitectónica — Q-06: estado antirreplay persistente del transporte en vivo

> **Revisión 1.** Propuesta documental autorizada por el revisor tras
> P2.5. Sin código.
> **Origen:** brecha G2 (`docs/VTR-CONT-BCAST-000.md`), medida en P2.5.
> **Relación:** reutiliza los principios de Q-04
> (`docs/VTR-ARCH-DECISIONS-002.md`), no su admisión. No modifica Q-02 ni
> Q-04.

| Dimensión | Estado |
|---|---|
| Aprobación arquitectónica | En revisión |
| Evidencia | E0 — DESIGNED_NOT_TESTED |
| Implementación | NOT_IMPLEMENTED |
| Dependencias | P2.4 (primitivas de persistencia de Q-04); G10-b para garantías de producción |

---

## 1. Problema medido

`CryptoTransport` guarda los contadores aceptados en `ReplayWindow`, en
memoria. Medido en P2.5 con `scripts/measure_live_replay.py`:

| Medición | `4e999a9` | `3f192a7` (tras P2.5-b) |
|---|---|---|
| M0. Legítimos | 20/20 | 20/20 |
| M1. Replay en el mismo proceso | 0/20 | 0/20 |
| M2. Replay tras reiniciar el receptor | 20/20 | 20/20 |
| M3. Legítimos tras reinyectar un frame viejo | 0/200 | 200/200 |
| M4. 10 frames perdidos seguidos | 0/200 | 200/200 |

P2.5-b corrigió M3 y M4 (G17). M2 sigue: un reinicio del receptor vuelve
a aceptar todo el tráfico capturado. Eso es G2.

## 2. Hechos verificados en el código (`3f192a7`)

| Propiedad | Hecho | Consecuencia |
|---|---|---|
| Unidad de admisión | Frame `EncryptedBundle`: AEAD (XSalsa20-Poly1305, llave simétrica compartida) + firma Ed25519 del nodo sobre el contenido comprimido | Distinta del bundle `.vtrc` de Q-04 |
| Autoridad del contador | Desde P2.1, el `counter` debe coincidir con los primeros 8 bytes del nonce, que el AEAD autentica. La firma Ed25519 **no** cubre el `counter` (G10-b) | El contador está autenticado ante el grupo que comparte la llave simétrica, no ante el nodo individual |
| Autoridad del contenido | La firma Ed25519 por nodo sí cubre el contenido | El contenido es individual; el contador no |
| Entrega | `unpack()` devuelve `DecryptedBundle` al llamador; no guarda el contenido | La entrega es inmediata y en memoria |
| Canal de retorno | `CustodyManager` mantiene cada bundle en `PENDING` hasta un ACK y reintenta tras un timeout | El transporte en vivo, a diferencia de la difusión, tiene retorno |
| Integración | `CryptoTransport` solo se instancia en pruebas | La decisión puede fijar el contrato antes de que exista un consumidor real |

## 3. Decisión

**El transporte en vivo persiste su estado antirreplay con las mismas
primitivas que Q-04 y una política de admisión propia,
`LiveReplayStore`.** No se usa `BroadcastReplayStore`: la unidad de
admisión, la autoridad del contador y el modelo de entrega son distintos.

| Propiedad | Difusión (Q-04) | En vivo (Q-06) |
|---|---|---|
| Unidad de admisión | Bundle `.vtrc` | Frame `EncryptedBundle` |
| Autoridad del contador | Firma asimétrica del emisor | AEAD con llave de grupo (limitada por G10-b) |
| Canal de retorno | No | Sí (custodia, ACK) |
| Recepción fuera de orden | Ventana W | Ventana W |
| Reinicio silencioso del estado | Prohibido | Prohibido |
| Almacenamiento del contenido | `inbox` siempre | Según la clase de entrega (§3.5) |
| Rollback | Fuera de alcance | Fuera de alcance |

### 3.1 Primitivas compartidas y políticas separadas

Q-04 y Q-06 comparten un componente de persistencia, provisionalmente
`PersistentWindowState`, que P2.4 construye primero:

- base SQLite con tabla `meta` (`schema_version`, W, modo de baseline);
- `journal_mode=WAL` y `synchronous=FULL` comprobados al abrir;
- sin auto-creación: `initialize(path, baseline)` explícito;
- `ReplayStateMissing`, `ReplayStateCorrupt`, `ReplayStateIncompatible`,
  `ReplayStateDegraded`;
- por ámbito, `top` y `floor` permanentes, con `floor` no decreciente;
- transacción `BEGIN IMMEDIATE`.

Cada transporte tiene su propia base: el estado de difusión y el de en
vivo no se mezclan (Q06-I03, Q06-I09). La admisión, la clasificación de
resultados y la entrega son de cada política.

### 3.2 Ámbito (Q06-I03, Q06-I08)

```
scope = (transporte = "live", group_key_id, node_id, signing_key_id)
```

- `group_key_id`: primeros 16 bytes del SHA-256 de un identificador de la
  llave simétrica (no de la llave misma). Rotar la llave de grupo abre un
  ámbito nuevo; los frames cifrados con la anterior no descifran.
- `node_id` y `signing_key_id`: el nodo y la llave Ed25519 con que verificó
  la firma del contenido.

Mientras G10-b esté abierta, Q-06 **no** atribuye el contador al nodo
individual: cualquier miembro del grupo puede producir un frame con un
`counter` arbitrario para el `node_id` de otro, siempre que reutilice un
contenido firmado por ese nodo (Q06-I08). El ámbito protege contra
replay de terceros sin la llave de grupo, no contra miembros del grupo.

### 3.3 Admisión (Q06-I01)

Orden, sin excepciones:

1. Descifrar con la llave de grupo. Si falla: `INVALID`.
2. Comprobar que `counter` coincide con el nonce autenticado y que está
   en 1 … 2⁶³−1. Si no: `INVALID`.
3. Verificar la firma Ed25519 del contenido con la llave registrada de
   `node_id`. Si falla: `INVALID`.
4. En una transacción: clasificar contra `top`/`floor`/vistos y, si es
   `ACCEPTED`, registrar el contador y, según la clase (§3.5), guardar el
   contenido.

Nada se escribe antes del paso 4. Sin consulta previa de la ventana.

### 3.4 Ventana

Misma regla que Q-04 §3.4: `floor = max(floor, top − W)` en cada
aceptación; se acepta todo contador mayor que `floor` no visto; un salto
mayor que el umbral de anomalía (`COUNTER_WINDOW_FORWARD`) se acepta y se
registra, como dejó P2.5-b.

W por defecto es `COUNTER_WINDOW_BACK` (5), justificado hoy como 5
retransmisiones a 110.7 s. Con la cota de Q-04 §3.8, `T_max` en vivo es
el horizonte de reintento de la custodia, no `dtn.max_ttl_seconds`. Queda
como candidato E0 hasta declarar el horizonte de reintento.

### 3.5 Persistencia y entrega

El revisor pidió decidir qué pasa entre persistir el contador y entregar
el frame. Las dos fallas posibles:

| Orden | Falla entre ambos pasos | Efecto |
|---|---|---|
| Persistir contador, luego entregar | El proceso muere antes de entregar | Frame legítimo perdido; su reintento con el mismo contador da `DUPLICATE` |
| Entregar, luego persistir contador | El proceso muere antes de persistir | El mismo frame puede procesarse dos veces |

Q-06 no impone una sola garantía: cada frame se admite con una **clase de
entrega** declarada por el llamador.

| Clase | Uso | Mecanismo | Garantía |
|---|---|---|---|
| `CUSTODY` | Bundles bajo custodia (requieren ACK) | Contador y contenido en la misma transacción, en `inbox` acotada, como Q-04 §3.6 | Admisión como máximo una vez; procesamiento al menos una vez; un `DUPLICATE` con el contenido en `inbox` o ya procesado **re-envía el ACK** |
| `BEST_EFFORT` | Telemetría periódica que se reemplaza con la siguiente lectura | Se persiste solo el contador; luego se entrega | Como máximo una vez; un frame puede perderse si el proceso muere entre ambos pasos |

El re-ACK de `CUSTODY` resuelve la primera fila de la tabla: si el
receptor ya guardó el contenido, el reintento del emisor recibe su ACK y
la custodia se libera; no queda `PENDING` para siempre.

`BEST_EFFORT` acepta perder frames en un reinicio a cambio de no guardar
contenido. Un frame perdido así no es una brecha de seguridad: no hay
reaceptación.

Ninguna clase entrega antes de persistir el contador: la segunda fila de
la tabla (doble procesamiento) no ocurre.

### 3.6 Baseline y recuperación (Q06-I04, Q06-I05)

Mismos modos que Q-04 §3.7. Diferencia: el transporte en vivo tiene
retorno, así que un baseline `FRESH` puede obtenerse en línea. El
receptor envía un reto; el emisor responde con su contador actual dentro
de un contenido firmado con su llave Ed25519, que sí lo autentica
individualmente aunque el `counter` del frame no lo esté (G10-b). La
respuesta solo es válida para el reto enviado.

Sin baseline fresco, el estado queda `DEGRADED`, explícito y reportado.

### 3.7 Modo efímero

`ReplayWindow` en memoria se conserva solo como modo explícito para
pruebas: `CryptoTransport(..., replay_store=None)` deja de ser válido;
el modo en memoria exige `ephemeral=True` y se registra en el log al
construir. Un receptor de producción sin estado persistente no arranca.

### 3.8 Costo de escritura

`synchronous=FULL` fuerza escritura a disco en cada admisión. A la tasa de
LoRa (un frame cada 110.7 s) el costo es despreciable. En la terminal de
Luis, las pruebas de P2.5-b que empaquetan 1 000 frames, cada uno con un
`fsync` en `NonceCounter`, tardaron 224 s, contra unos 2 s en un sistema
de archivos temporal: el costo por escritura en ese disco es del orden de 0.1 a 0.2 s (estimación a partir del tiempo total, no medida por escritura). Un
transporte de mayor tasa (BLE) puede necesitar agrupar admisiones; queda
fuera de esta decisión y se medirá antes de adoptarlo.

## 4. Invariantes

| ID | Requisito | Cómo se cumple |
|---|---|---|
| Q06-I01 | Verificar antes de modificar el estado | Pasos 1–3 antes de la transacción (§3.3) |
| Q06-I02 | Conservar los contadores aceptados tras reiniciar | `PersistentWindowState`, WAL + `FULL` (§3.1) |
| Q06-I03 | Aislar el estado por contexto criptográfico y transporte | Base propia; `scope` con transporte, llave de grupo, nodo y llave de firma (§3.2) |
| Q06-I04 | Rechazar estados ausentes o corruptos | Errores explícitos al abrir (§3.1, §3.6) |
| Q06-I05 | No reinicializar la ventana en silencio | Sin auto-creación; `DEGRADED` explícito; modo efímero solo con bandera (§3.7) |
| Q06-I06 | Atomicidad ante admisiones concurrentes | `BEGIN IMMEDIATE` + `UNIQUE(scope, counter)` |
| Q06-I07 | Memoria y almacenamiento acotados | Vistos podados a `floor`; `inbox` de `CUSTODY` con límites; `BEST_EFFORT` sin contenido |
| Q06-I08 | No atribuir autenticidad individual al contador mientras G10-b siga abierta | `scope` y documentación (§3.2) |
| Q06-I09 | No modificar Q-02 ni Q-04 | Bases y políticas separadas; Q-02 congelado |

## 5. Evidencia exigida

| ID | Prueba | Resultado esperado |
|---|---|---|
| Q06-T01 | M0 | 20/20 |
| Q06-T02 | M1 | 0/20 |
| Q06-T03 | M2: replay tras reiniciar (nuevo proceso, misma base) | **0/20** (cierra G2) |
| Q06-T04 | M3 | 200/200 |
| Q06-T05 | M4 con 10, 11 y 100 perdidos | 200/200 |
| Q06-T06 | Frame con AEAD, contador o firma inválidos | `INVALID`; base idéntica byte a byte |
| Q06-T07 | Base borrada, truncada o con `schema_version` distinto | Error explícito; no arranca |
| Q06-T08 | `SIGKILL` antes y después del `COMMIT`, clase `CUSTODY` | Antes: reintento aceptado; después: reintento `DUPLICATE` con re-ACK |
| Q06-T09 | `SIGKILL` entre persistir y entregar, clase `BEST_EFFORT` | Frame perdido; reintento `DUPLICATE`; nunca procesado dos veces |
| Q06-T10 | Rotación de la llave de grupo | Ámbito nuevo; frames con la llave anterior `INVALID` |
| Q06-T11 | N admisiones concurrentes del mismo frame | Exactamente un `ACCEPTED` |
| Q06-T12 | `CryptoTransport` sin almacén persistente ni `ephemeral=True` | Error al construir |
| Q06-T13 | Diff de la implementación | Q-02, `.vtrc` y `BroadcastReplayStore` sin cambios |
| Q06-T14 | Miembro del grupo reutiliza contenido firmado de otro nodo con contador nuevo (G10-b) | Sigue `xfail(strict=True)` hasta P2.7 |

Como en Q-04, `SIGKILL` prueba atomicidad, no durabilidad física; el
corte de energía se prueba aparte en hardware.

## 6. Criterios de cierre de G2

| Medición | Actual (`3f192a7`) | Objetivo |
|---|---|---|
| M0 | 20/20 | 20/20 |
| M1 | 0/20 | 0/20 |
| M2 | 20/20 | 0/20 |
| M3 | 200/200 | 200/200 |
| M4 | 200/200 | 200/200 |

M2 requiere Q-06; M3 y M4 deben mantenerse con la persistencia activa,
porque `floor` y el umbral de anomalía interactúan.

## 7. Fuera de alcance

Protección contra rollback, cierre de G10-b (P2.7, tras Q-05),
deduplicación entre transportes (G14, Q-04.1) y agrupación de escrituras
para transportes de alta tasa.

## 8. Orden de trabajo propuesto

1. Aprobar Q-04 rev. 2 y Q-06.
2. P2.4: `PersistentWindowState` + `BroadcastReplayStore` (cierra G1).
3. P2.5-c: `LiveReplayStore` sobre las mismas primitivas (cierra G2).

## Historial

| Revisión | Cambios |
|---|---|
| 1 | Propuesta inicial, con Q06-I01..I09 del revisor, clases de entrega `CUSTODY`/`BEST_EFFORT` y criterios de cierre de G2 |
