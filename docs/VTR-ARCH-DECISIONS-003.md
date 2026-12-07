# Decisión arquitectónica — Q-06: estado antirreplay persistente del transporte en vivo

> **Historial.** Sustituido por H1 (`core/replay_state.py`, `ReplayStateStore`) tras la reorientación H1–H5. Se conserva como registro del diseño; no se amplía.

> **Revisión 2.** Atiende Q06-R01 a Q06-R06 de la revisión 1. Sin código.
> **Origen:** brecha G2 (`docs/VTR-CONT-BCAST-000.md`), medida en P2.5.
> **Relación:** reutiliza las primitivas de persistencia de Q-04
> (`docs/VTR-ARCH-DECISIONS-002.md`), no su admisión. No modifica Q-02 ni
> Q-04. No bloquea P2.4.

| Dimensión | Estado |
|---|---|
| Aprobación arquitectónica | CHANGES_REQUESTED (rev. 1) — rev. 2 en revisión |
| Evidencia | E0 — DESIGNED_NOT_TESTED |
| Implementación | NOT_IMPLEMENTED |
| Gate P2.5-c | BLOCKED |
| Dependencias | P2.4 (primitivas); G10-b para garantías de producción |

---

## 1. Problema medido

`CryptoTransport` guarda los contadores aceptados en `ReplayWindow`, en
memoria. Medido con `scripts/measure_live_replay.py`:

| Medición | `4e999a9` | `3f192a7` (tras P2.5-b) |
|---|---|---|
| M0. Legítimos | 20/20 | 20/20 |
| M1. Replay en el mismo proceso | 0/20 | 0/20 |
| M2. Replay tras reiniciar el receptor | 20/20 | 20/20 |
| M3. Legítimos tras reinyectar un frame viejo | 0/200 | 200/200 |
| M4. 10 frames perdidos seguidos | 0/200 | 200/200 |

M2 es G2: un reinicio del receptor vuelve a admitir transmisiones ya
aceptadas.

## 2. Hechos verificados en el código (`3f192a7`)

| Propiedad | Hecho | Consecuencia |
|---|---|---|
| Unidad de admisión | Frame `EncryptedBundle`: AEAD (XSalsa20-Poly1305, llave simétrica compartida) + firma Ed25519 del nodo sobre el contenido comprimido | Distinta del `.vtrc` de Q-04 |
| Autoridad del contador | Desde P2.1 el `counter` debe coincidir con los 8 primeros bytes del nonce, autenticado por el AEAD. La firma Ed25519 no lo cubre (G10-b) | Contador autenticado ante el grupo, no ante el nodo |
| Autoridad del contenido | La firma Ed25519 por nodo cubre el contenido | Todo campo dentro del contenido (clase de entrega, identidad de custodia, respuesta de baseline) queda autenticado por nodo |
| Reintentos | `pack()` pide un nonce nuevo a `NonceCounter` en cada llamada: **un reintento lleva un contador nuevo** | La identidad de custodia no puede ser el contador |
| Emisor sin `NonceCounter` | `encrypt()` pone `counter = 0` y un nonce derivado del reloj; desde P2.1 esos frames no pasan `_counter_matches_nonce` | Q-06 exige `NonceCounter` en el emisor |
| Custodia | `CustodyManager.grant(bundle_id, payload_hash)` usa `bundle_id` como `idempotency_key` estable; `ack(bundle_id, verify_hash=None)` marca `ACKED` y la comprobación del hash es **opcional**. No existe formato de ACK en el transporte ni autenticación del ACK | Nueva brecha **G18**: un ACK no autenticado puede liberar una custodia |
| Integración | `CryptoTransport` solo se instancia en pruebas | El contrato puede fijarse antes de que exista un consumidor real |

## 3. Decisión

**El transporte en vivo persiste su estado con las primitivas de Q-04 y
una política propia, `LiveReplayStore`. La custodia se registra aparte,
en `custody_receipts`, con su propio ciclo de vida.**

| Estado persistente | Responsabilidad | Ciclo de vida |
|---|---|---|
| Ventana antirreplay (`top`, `floor`, vistos) | Impedir que una transmisión ya aceptada vuelva a admitirse | Vistos podados a `floor`; `top`/`floor` permanentes por ámbito |
| `inbox` | Conservar contenido `CUSTODY` aceptado hasta procesarlo | Hasta que el consumidor lo marca procesado |
| `custody_receipts` | Demostrar que el receptor asumió la custodia | `custody_receipt_retention_seconds` (§3.6), independiente de la ventana |
| ACK | Comunicar al emisor ese compromiso | Mensaje firmado, derivado de un recibo vigente (§3.7) |

### 3.1 Primitivas compartidas

Como en rev. 1: `PersistentWindowState` (P2.4), con tabla `meta`, WAL +
`FULL` comprobados al abrir, sin auto-creación, errores explícitos y
`floor` no decreciente. Cada transporte tiene su propia base. No se crea
una biblioteca independiente hasta comprobar que P2.4 y P2.5-c comparten
contratos reales.

### 3.2 Ámbito y ciclo de vida de llaves (Q06-R05)

```
scope = (transport = "live", group_key_id, node_id, signing_key_id)
```

- `group_key_id = SHA-256("VTR-GROUP-KEY-ID-v1" ‖ llave simétrica)[:16]`.
  Se deriva del material de la llave con separación de dominio, no de un
  identificador asignado. Una llave existente no puede recibir otro
  identificador ni, por tanto, una ventana vacía.
- `signing_key_id = SHA-256(llave pública Ed25519)[:16]`, como Q-04.
- El estado de un ámbito nunca se borra: reactivar una llave anterior
  produce el mismo identificador y recupera su `top` y `floor`.
- `max_scopes` en `rf_config.yaml`. Los ámbitos solo se crean con frames
  autenticados por llaves registradas, así que su número está acotado por
  nodos registrados × llaves de grupo retenidas. Al alcanzar el límite,
  un ámbito nuevo da `STORAGE_FULL`; nunca se borra un ámbito existente
  para hacer espacio, porque reabriría replays.

Con G10-b abierta, el contador está autenticado ante el grupo: un miembro
puede reutilizar contenido firmado por otro nodo con un contador nuevo.
El ámbito protege contra terceros sin la llave de grupo, no contra
miembros. Los campos de custodia viajan dentro del contenido firmado y sí
quedan autenticados por nodo.

### 3.3 Admisión

`admit(frame)` no recibe la clase de entrega como parámetro: el llamador
local no puede cambiarla.

1. Descifrar con la llave de grupo. Si falla: `INVALID`.
2. Comprobar que `counter` coincide con el nonce autenticado y está en
   1 … 2⁶³−1. Si no: `INVALID`.
3. Verificar la firma Ed25519 del contenido con la llave registrada de
   `node_id`. Si falla: `INVALID`.
4. Leer el sobre del contenido (§3.4). Si falta o es inválido: `INVALID`.
5. En una transacción: clasificar contra la ventana, consultar
   `custody_receipts` si la clase es `CUSTODY`, y aplicar §3.5.

Nada se escribe antes del paso 5. Sin consulta previa de la ventana.

### 3.4 Clase de entrega e identidad de custodia (Q06-R02)

La clase la declara el emisor en un sobre dentro del contenido firmado:

| Campo del sobre | Propósito |
|---|---|
| `delivery_class` | `CUSTODY` o `BEST_EFFORT` |
| `custody_id` | Solo `CUSTODY`: el `bundle_id` (`idempotency_key`) de `CustodyManager`, estable entre reintentos |
| `content_digest` | SHA-256 del contenido de aplicación |
| `recipient_node_id` | Solo `CUSTODY`: el receptor al que se transfiere la custodia |

Como un reintento lleva un contador nuevo (§2), la identidad de custodia
es `(scope, custody_id)`, no `(scope, counter)`. El recibo persistente
liga:

| Campo del recibo | Propósito |
|---|---|
| `scope` | Contexto criptográfico |
| `custody_id` | Identidad estable de la custodia |
| `first_counter` | Transmisión con la que se aceptó |
| `content_digest` | Contenido autenticado |
| `delivery_class` | Siempre `CUSTODY` |
| `custody_status` | `HELD` (en `inbox`) o `PROCESSED` |
| `accepted_at`, `expires_at` | Retención (§3.6) |

Reglas:

- Un sobre `BEST_EFFORT` con `custody_id`, o un sobre `CUSTODY` sin él:
  `INVALID`.
- Un frame `BEST_EFFORT` nunca crea recibo ni recibe ACK. Como la clase
  está firmada por el emisor y `admit()` no la recibe del llamador, una
  transmisión no puede pasar de `BEST_EFFORT` a `CUSTODY` en un reintento.
  Si el emisor decide después poner el mismo contenido bajo custodia,
  firma un sobre `CUSTODY` nuevo: es un compromiso nuevo del emisor, no
  una elevación de la garantía de la transmisión anterior.
- Un `custody_id` ya recibido con **otro** `content_digest`:
  `CUSTODY_CONFLICT`, sin ACK, alarma. Nunca se confirma un contenido
  distinto del original.
- Un frame `CUSTODY` dirigido a otro `recipient_node_id`: `INVALID` para
  este receptor.

### 3.5 Resultados

| Resultado | Condición | Efecto |
|---|---|---|
| `ACCEPTED` | Transmisión nueva; si es `CUSTODY`, `custody_id` no visto | Se registra el contador; `CUSTODY`: contenido a `inbox` y recibo `HELD` en la misma transacción, luego ACK |
| `CUSTODY_DUPLICATE` | Transmisión nueva (contador nuevo); `custody_id` con recibo vigente y mismo digest | Se registra el contador; **no** se reprocesa; ACK reenviado desde el recibo |
| `DUPLICATE` | Contador ya visto en la ventana | Sin cambio; si es `CUSTODY` con recibo vigente, ACK reenviado |
| `TOO_OLD` | Contador `≤ floor` | Sin cambio; si es `CUSTODY` con recibo vigente, ACK reenviado sin readmitir (Q06-R01) |
| `CUSTODY_EXPIRED` | `CUSTODY` con recibo ya expirado | Sin admisión ni ACK; resultado explícito (§3.6) |
| `CUSTODY_CONFLICT` | §3.4 | Sin admisión ni ACK; alarma |
| `INVALID` | Pasos 1–4 | Sin cambio |
| `STORAGE_FULL` / `STORAGE_ERROR` | `inbox`, recibos o ámbitos llenos; error de escritura | `ROLLBACK`; sin admisión ni ACK |
| `STATE_ERROR` | Estado ausente, corrupto, incompatible o en recuperación | Sin cambio (§3.9) |

El ACK se emite solo después del `COMMIT` que crea o confirma el recibo.
Sin recibo durable no hay ACK.

### 3.6 Retención de recibos y fin de la custodia (Q06-R01)

El recibo sobrevive a la poda de la ventana: aunque el contador original
quede por debajo de `floor`, un reintento dentro del horizonte encuentra
el recibo y recibe su ACK sin readmitir ni reprocesar.

- `custody_receipt_retention_seconds` se declara en `rf_config.yaml` y
  debe ser **mayor** que el horizonte de reintentos del emisor (timeout
  de `CustodyManager` × reintentos máximos, más un margen). Una prueba
  verifica la desigualdad desde la configuración.
- Al expirar, el recibo se reduce a una marca mínima
  `(scope, custody_id, content_digest, expired)` mientras haya espacio,
  para responder `CUSTODY_EXPIRED` en lugar de admitir de nuevo.
- Si un reintento llega después de que incluso esa marca se eliminó, el
  receptor no puede distinguirlo de un bundle nuevo y lo admitiría: es un
  duplicado semántico fuera de contrato. Por eso la retención debe
  superar el horizonte del emisor, y el consumidor debe ser idempotente
  por `custody_id`.
- Del lado del emisor, una custodia sin ACK al agotar sus reintentos pasa
  a `FAILED`, estado que `CustodyManager` ya define como "requiere
  intervención". Q-06 no garantiza que una custodia termine si la
  comunicación sigue interrumpida: garantiza que no se confirma algo que
  no se recibió y que no se reprocesa algo que sí, dentro de la retención.

### 3.7 ACK autenticado (Q06-R02, G18)

El ACK es un contenido firmado con la llave Ed25519 del **receptor**,
transportado como cualquier frame:

```
ACK = Sign_receptor("VTR-CUSTODY-ACK-v1" ‖ custody_id ‖ content_digest
                    ‖ emisor_node_id ‖ receptor_node_id ‖ group_key_id)
```

El emisor solo pasa la custodia a `ACKED` si:

- la firma verifica con la llave registrada del `recipient_node_id` que
  él mismo puso en el sobre;
- `custody_id` y `content_digest` coinciden con su `grant`;
- el ACK nombra a este emisor y la misma llave de grupo.

Un ACK de otro miembro del grupo, de otro bundle o con otro digest deja
la custodia en `PENDING`. Esto corrige G18 en el camino de red. La API
local `CustodyManager.ack()` con `verify_hash` opcional queda como
brecha registrada hasta que P2.5-c la sustituya en ese camino.

### 3.8 Garantías (Q06-R03)

| Garantía | `CUSTODY` | `BEST_EFFORT` |
|---|---|---|
| Admisión como máximo una vez por transmisión `(scope, counter)` | Sí | Sí |
| Procesamiento como máximo una vez por `custody_id` dentro de la retención | Sí | No aplica |
| Contenido persistente | Sí (`inbox`) | No |
| Recuperación tras reinicio | Desde `inbox` | No garantizada |
| Entrega a la aplicación | Al menos una vez, si se recupera de `inbox` | Como máximo una vez por admisión |
| Efectos externos exactamente una vez | No garantizados | No garantizados |

Todo lo anterior presupone estado persistente íntegro, sin rollback y
dentro del modelo de amenaza declarado (G10-b abierta). **El cierre de G2
se refiere a la no readmisión de transmisiones ya aceptadas**, no a la
eliminación de todo duplicado semántico.

### 3.9 Recuperación del estado (Q06-R04)

Si el estado falta, el receptor no puede admitir tráfico, ni la respuesta
que lo reconstruiría. Q-06 define una **ruta de recuperación separada de
la admisión ordinaria**:

1. `initialize_recovery(path)` crea la base en modo `RECOVERY`. En ese
   modo `admit()` devuelve `STATE_ERROR` para todo frame; nada se entrega.
2. El receptor genera un reto de 32 bytes aleatorios por ámbito esperado,
   lo guarda con expiración en `recovery_challenges` y lo envía.
3. `recover(frame)` es la única operación aceptada en `RECOVERY`. Aplica
   los pasos 1–3 de §3.3 sin tocar la ventana y exige un contenido
   firmado por el emisor:

   ```
   Sign_emisor("VTR-BASELINE-RESP-v1" ‖ reto ‖ emisor_node_id
               ‖ receptor_node_id ‖ group_key_id ‖ signing_key_id
               ‖ contador_actual)
   ```

4. En una transacción: el reto debe existir, no haber expirado y no haber
   sido usado; se marca usado; el ámbito se crea con
   `floor = max(contador_actual, counter del frame de respuesta)` y modo
   `FRESH`.
5. Cuando los ámbitos esperados tienen baseline, el operador cambia la
   base a modo normal. Los ámbitos sin respuesta no se crean y sus frames
   siguen en `STATE_ERROR`; habilitarlos sin baseline exige `DEGRADED`
   explícito, como Q-04 §3.7.

Las transmisiones anteriores a `floor` se pierden en la recuperación. Los
datos `CUSTODY` no: el emisor los reintenta con contador nuevo.

**Herencia de Q-04.** Se aplican aquí las precisiones de Q-04 rev. 2
sobre redimensionamiento de W (§3.4), contrato binario del contador
(§3.5) y recuperación `DEGRADED` (§3.7). Las observaciones Q04-R08 a
Q04-R12 que menciona la revisión de Q-06 no constan en el material
recibido para esta redacción; se incorporarán cuando estén disponibles.

### 3.10 Costo de persistencia (Q06-R06)

Estimación preliminar y agregada; no es una medición de `fsync` ni de
`LiveReplayStore`:

| Dato | Valor |
|---|---|
| Pruebas de contratos de P2.5-b en la terminal de Luis (disco) | 224 s |
| Las mismas en el entorno de desarrollo (sistema de archivos temporal) | ≈ 2 s |
| Diferencia por frame, sobre unos 1 000 frames | ≈ 222 ms |

La diferencia incluye escritura, sincronización y metadatos de
`NonceCounter`, no transacciones de `LiveReplayStore`. Medición pendiente
cuando exista la implementación: latencia p50, p95 y p99 de admisión,
rendimiento, crecimiento del WAL y comportamiento durante checkpoints, en
Linux, FreeBSD y Raspberry Pi.

### 3.11 Modo efímero

Sin cambios respecto a rev. 1: `ReplayWindow` en memoria solo con
`ephemeral=True`, registrado en el log. Un receptor de producción sin
estado persistente no arranca.

## 4. Invariantes

| ID | Requisito | Cómo se cumple |
|---|---|---|
| Q06-I01 | Verificar antes de modificar el estado | §3.3 pasos 1–4 antes de la transacción |
| Q06-I02 | Conservar los contadores aceptados tras reiniciar | `PersistentWindowState` |
| Q06-I03 | Aislar el estado por contexto criptográfico y transporte | Base propia; `scope` derivado de material de llave (§3.2) |
| Q06-I04 | Rechazar estados ausentes o corruptos | Errores explícitos; modo `RECOVERY` (§3.9) |
| Q06-I05 | No reinicializar la ventana en silencio | Sin auto-creación; recuperación por reto; `DEGRADED` explícito |
| Q06-I06 | Atomicidad ante admisiones concurrentes | `BEGIN IMMEDIATE`; `UNIQUE(scope, counter)` y `UNIQUE(scope, custody_id)` |
| Q06-I07 | Memoria y almacenamiento acotados | Vistos podados; límites de `inbox`, recibos y ámbitos |
| Q06-I08 | No atribuir autenticidad individual al contador con G10-b abierta | §3.2 |
| Q06-I09 | No modificar Q-02 ni Q-04 | Bases y políticas separadas |
| Q06-I10 | La custodia sobrevive a la poda de la ventana | `custody_receipts` con retención propia (§3.6) |
| Q06-I11 | Sin recibo durable no hay ACK; el ACK está autenticado y ligado al compromiso | §3.5, §3.7 |

## 5. Evidencia exigida

| ID | Prueba | Resultado esperado |
|---|---|---|
| Q06-T01..T05 | M0, M1, M2 (nuevo proceso, misma base), M3, M4 con 10, 11 y 100 perdidos | 20/20, 0/20, **0/20**, 200/200, 200/200 |
| Q06-T06 | AEAD, contador, firma o sobre inválidos | `INVALID`; base idéntica byte a byte |
| Q06-T07 | Base borrada, truncada o con `schema_version` distinto | Error explícito |
| Q06-T08 | `SIGKILL` antes y después del `COMMIT`, `CUSTODY` | Antes: reintento aceptado; después: `CUSTODY_DUPLICATE` con ACK |
| Q06-T09 | `SIGKILL` entre persistir y entregar, `BEST_EFFORT` | Frame perdido; reintento `DUPLICATE`; sin segunda admisión |
| Q06-T10 | Rotación de la llave de grupo | Ámbito nuevo; frames con la llave anterior `INVALID` |
| Q06-T11 | N admisiones concurrentes del mismo frame o del mismo `custody_id` | Un `ACCEPTED` |
| Q06-T12 | `CryptoTransport` sin almacén persistente ni `ephemeral=True` | Error al construir |
| Q06-T13 | Diff de la implementación | Q-02, `.vtrc` y `BroadcastReplayStore` sin cambios |
| Q06-T14 | Miembro del grupo reutiliza contenido de otro nodo con contador nuevo (G10-b) | `xfail(strict=True)` hasta P2.7 |
| Q06-T15 | ACK perdido y contador original por debajo de `floor` | ACK reenviado; sin readmisión ni reprocesamiento |
| Q06-T16 | Bundle ya procesado y eliminado de `inbox` | Recibo `PROCESSED` recuperable; ACK reenviado |
| Q06-T17 | Mismo `custody_id`, contenido distinto | `CUSTODY_CONFLICT`; sin ACK del contenido original |
| Q06-T18 | Reintento de una transmisión `BEST_EFFORT`; sobre `BEST_EFFORT` con `custody_id` | Sin recibo ni ACK; `INVALID` en el segundo caso |
| Q06-T19 | ACK con firma inválida, de otro miembro, de otro bundle o con otro digest | Custodia sigue `PENDING` |
| Q06-T20 | Recuperación con estado ausente | Baseline `FRESH` sin admitir tráfico ordinario durante `RECOVERY` |
| Q06-T21 | Reto reutilizado o expirado | Rechazo |
| Q06-T22 | Reactivación de una llave anterior | Recupera `top`/`floor`; sin ventana vacía |
| Q06-T23 | `inbox` o recibos llenos; error de escritura | Sin admisión ni ACK |
| Q06-T24 | Reintento tras expirar el recibo | `CUSTODY_EXPIRED`; sin admisión |
| Q06-T25 | Retención de recibos contra el horizonte de reintentos | Desigualdad cumplida desde la configuración |
| Q06-T26 | Límite de ámbitos alcanzado | Ámbito nuevo `STORAGE_FULL`; ningún ámbito existente borrado |

`SIGKILL` prueba atomicidad, no durabilidad física; el corte de energía
se prueba aparte en hardware.

## 6. Criterios de cierre de G2

| Medición | Actual (`3f192a7`) | Objetivo |
|---|---|---|
| M0 | 20/20 | 20/20 |
| M1 | 0/20 | 0/20 |
| M2 | 20/20 | 0/20 |
| M3 | 200/200 | 200/200 |
| M4 | 200/200 | 200/200 |

G2 se cierra por no readmisión de transmisiones ya aceptadas (M2), con
M3 y M4 sin regresión.

## 7. Fuera de alcance

Protección contra rollback; cierre de G10-b (P2.7, tras Q-05);
deduplicación entre transportes (G14, Q-04.1); agrupación de escrituras
para transportes de alta tasa.

## 8. Orden de trabajo

1. P2.4 sigue su propio gate (Q-04); no depende de Q-06.
2. Aprobación de Q-06 rev. 2.
3. P1-quater: fijar G18 como prueba de brecha.
4. P2.5-c: `LiveReplayStore`, `custody_receipts` y ACK autenticado
   (cierra G2; G18 en el camino de red).

## Historial

| Revisión | Cambios |
|---|---|
| 1 | Propuesta inicial |
| 2 | Q06-R01: `custody_receipts` con retención propia, independiente de la ventana; fin de custodia explícito. Q06-R02: clase e identidad de custodia en el sobre firmado por el emisor; `admit()` no recibe la clase; `custody_id` estable porque los reintentos llevan contador nuevo (verificado en código); ACK firmado por el receptor y ligado al compromiso; G18. Q06-R03: garantías por clase; G2 = no readmisión. Q06-R04: modo `RECOVERY` separado, reto de un solo uso ligado a propósito, emisor, receptor, llaves y contador. Q06-R05: `group_key_id` derivado del material de la llave; límite de ámbitos. Q06-R06: estimación agregada de ≈ 222 ms por frame y plan de medición. Invariantes Q06-I10 e I11; pruebas T15..T26 |
