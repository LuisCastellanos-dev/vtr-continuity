# Decisión arquitectónica — Q-04: contratos antirreplay por transporte

> **Historial.** Sustituido por H1 (`core/replay_state.py`, `ReplayStateStore`) tras la reorientación H1–H5. Se conserva como registro del diseño; no se amplía.

> **Revisión 2.** Atiende las observaciones Q04-R01 a Q04-R07 de la
> revisión 1 y la resolución de Q04-D1. Sin código.
> **Origen:** brecha G1 de `docs/VTR-CONT-BCAST-000.md`.
> **Relación:** no modifica Q-02 (`docs/VTR-ARCH-DECISIONS-001.md`).

| Dimensión | Estado |
|---|---|
| Aprobación arquitectónica | CHANGES_REQUESTED (rev. 1) — rev. 2 en revisión |
| Evidencia | E0 — DESIGNED_NOT_TESTED |
| Implementación | NOT_IMPLEMENTED |
| Gate P2.4 | BLOCKED |
| Q04-D1 | Opción A seleccionada; registrada como brecha G14 |
| Q-04.1 | Requisito previo a producción multitransporte |

La aprobación del diseño y la clasificación de la evidencia son
independientes: una decisión aprobada sigue en E0 hasta que existan las
pruebas de §5.

---

## 1. Problema

`CounterVerificationStore` (Q-02) acepta un bundle `.vtrc` solo si su
`counter` es mayor que el máximo visto para ese `node_id`. En el camino
USB eso es correcto: el operador entrega los bundles de un nodo en orden.
En difusión unidireccional (carrusel por radio, sin canal de retorno) no
lo es: un bundle emitido antes puede completarse después que uno más
nuevo, porque se perdió un fragmento en una vuelta del carrusel, porque
el receptor se unió a la mitad del ciclo o porque un mirror lo retrasó.
Con Q-02, ese bundle legítimo se descarta como si fuera replay (G1).

Relajar Q-02 debilitaría el camino USB. Esta decisión crea un contrato
separado para difusión, `BroadcastReplayStore`, y deja Q-02 como está.

## 2. Hechos verificados en el código (`1c89509`)

La revisión 1 pidió comprobar contra el código las propiedades que esta
decisión supone. Resultado:

| Propiedad | Hecho | Consecuencia |
|---|---|---|
| Campos cubiertos por la firma `.vtrc` | `verify_bundle` reconstruye `_canonical_bytes` a partir de los campos parseados: magic, versión, `node_id`, `counter`, longitudes, `created_at_hint`, payload y metadatos | `node_id` y `counter` están firmados |
| Representación de los metadatos | `verify_bundle` vuelve a serializar el JSON parseado (claves ordenadas, sin espacios) en vez de usar los bytes recibidos. Probado: cuatro variantes del mismo JSON (orden de claves, espacios, `x`, clave duplicada) producen bytes distintos y **verifican** con la misma firma | El formato admite serializaciones equivalentes. Un mirror puede cambiar bytes sin invalidar la firma. Nueva brecha **G15** |
| Rango del contador | `.vtrc` lo codifica como `uint64` (1 … 2⁶⁴−1). `NonceCounter` y `CounterVerificationStore` lo guardan como `INTEGER` de SQLite (con signo, 64 bits). Probado: `CounterVerificationStore.check_and_record` con `counter = 2⁶³` lanza `OverflowError` | El dominio efectivo del emisor es 1 … 2⁶³−1. Q-02 no maneja el resto. Nueva brecha **G16** |
| Fuente del contador | No hay en el repositorio un productor de `.vtrc` fuera de las pruebas; `build_bundle` recibe el `counter` del llamador | La tasa de consumo de contadores no está fijada por código; se declara (§3.8) |
| Registro de llaves | `NodeRegistry` vive en memoria, una llave por `node_id`, rechaza re-registrar con otra llave y no tiene revocación. `DeviceRegistry` es el registro de aprovisionamiento firmado por la CA intermedia, con cadena de hashes | Hoy no existe rotación ni revocación; §3.3 define el contrato que P2.4 debe respetar sin inventarlas |
| Parámetros de tiempo en aire LoRa | `rf_config.yaml` declara SF9, 125 kHz y 1 %. No declara coding rate, preámbulo, tipo de cabecera, CRC ni LDRO, y no hay controlador de radio en el repositorio | Los 110.7 s dependen de supuestos no declarados (§3.8) |

## 3. Decisión

**Cada transporte declara su contrato antirreplay.** Los objetos `.vtrc`
que llegan por difusión se admiten con `BroadcastReplayStore`: una
ventana deslizante persistente por emisor autenticado y época de llave,
al estilo de RFC 4303 §3.4.3. Los que llegan por USB siguen pasando por
`CounterVerificationStore` sin cambios.

| Transporte | Contrato | Orden exigido |
|---|---|---|
| USB (`.vtrc`) | `CounterVerificationStore` (Q-02) | Estrictamente creciente |
| Difusión (`.vtrc`) | `BroadcastReplayStore` (Q-04) | Ventana de tamaño W; cada contador se acepta una sola vez |
| En vivo (`CryptoTransport`) | `ReplayWindow` en memoria | Sin cambio; G2 se mide en P2.5 |

### 3.1 Admisión (Q04-R01)

La única operación que modifica el estado es
`admit(raw_vtrc, registry) -> Outcome`. Recibe el bundle completo, no un
`(node_id, counter)` suelto, para que nadie pueda registrar un contador
sin haber verificado antes la firma (Q04-I01).

Orden, sin excepciones:

1. Parsear el `.vtrc`. Si falla: `INVALID`.
2. Comprobar el rango del contador (§3.5). Fuera de rango: `INVALID`.
3. Buscar la llave de `node_id` en el registro. Si no está: `INVALID`.
4. Verificar la firma Ed25519. Si falla: `INVALID`.
5. Calcular el digest canónico (§3.5).
6. En una sola transacción (§3.6): leer el estado del ámbito, clasificar
   el resultado y, si es `ACCEPTED`, registrar el contador y guardar el
   bundle.

Ningún resultado se decide antes del paso 4. La consulta previa de la
ventana sin verificar firma, que RFC 4303 permite como optimización, **no
se implementa en P2.4**: un contador ya visto no demuestra que el objeto
recibido sea la misma transmisión. Podrá reconsiderarse si hay evidencia
medida de que hace falta por rendimiento.

### 3.2 Resultados

| Resultado | Condición | Estado |
|---|---|---|
| `ACCEPTED` | Firma válida; `counter > floor`; contador no visto | Se registra contador y digest; el bundle entra a `inbox` |
| `DUPLICATE` | Firma válida; mismo contador y mismo digest canónico ya aceptados (repetición del carrusel, de un mirror o serialización equivalente) | Sin cambio; se descarta sin alarma |
| `EQUIVOCATION` | Firma válida; mismo contador, digest canónico distinto | Sin cambio; alarma: llave comprometida o contador del emisor dañado |
| `TOO_OLD` | Firma válida; `counter ≤ floor` | Sin cambio; log |
| `INVALID` | Parseo, rango, registro o firma fallan | Sin cambio |
| `STORAGE_FULL` | `inbox` alcanzó su límite (§3.6) | Sin cambio; el carrusel volverá a entregarlo |
| `STORAGE_ERROR` | Error de escritura de SQLite (disco lleno, E/S) | `ROLLBACK`; sin cambio |
| `STATE_ERROR` | Estado ausente, corrupto, incompatible o degradado sin autorizar (§3.7) | Sin cambio; la admisión por difusión se detiene |

Un fallo de escritura nunca produce `ACCEPTED`: el resultado se informa
solo después del `COMMIT`.

Retransmitir un fragmento no es aceptar dos veces un bundle: los
fragmentos repetidos se ignoran en `FragmentStore`, antes de que exista un
bundle; `DUPLICATE` aplica al bundle ya reensamblado y verificado.

### 3.3 Ámbito, identidad y ciclo de vida de llaves (Q04-R07)

El estado se indexa por `scope = (node_id, key_id)`, donde `key_id` son
los primeros 16 bytes del SHA-256 de la llave pública con la que la firma
verificó. `node_id` está firmado y solo esa llave verifica la firma, así
que los dos componentes quedan autenticados (Q04-I05).

`key_id` identifica una llave, no una época: si una llave retirada vuelve
a registrarse, reaparece el mismo `key_id`. Reglas:

- **El estado de un ámbito nunca se borra.** `top` y `floor` por ámbito
  son permanentes; solo se podan los digests por contador (§3.4). Si la
  misma llave vuelve, encuentra su estado anterior y no una ventana vacía.
- **Autoridad del registro.** La fuente de llaves es `DeviceRegistry`
  (firmado por la CA intermedia, con cadena de hashes), cargada en el
  registro que consulta `admit`. P2.4 no agrega rotación ni revocación,
  que hoy no existen; usa el registro tal como está.
- **Revocación concurrente.** Cuando exista revocación, la admisión toma
  la llave al inicio del paso 3 y se ordena antes de una revocación que
  termine después; la revocación aplica a admisiones que empiecen
  después de ella. Se documentará con la API de revocación.

### 3.4 Ventana y piso retirado (Q04-R03)

Por ámbito se persisten dos valores:

- `top`: el mayor contador aceptado.
- `floor`: el piso retirado. Ningún contador `≤ floor` se acepta jamás.
  Nunca disminuye.

En cada `ACCEPTED`: `top = max(top, counter)` y
`floor = max(floor, top − W)`. Los digests con `counter ≤ floor` se
podan.

Así, **cambiar W no reabre contadores retirados**:

- Si W crece, `floor` no baja; la ventana más grande solo aplica hacia
  adelante.
- Si W se reduce, `floor` sube en la siguiente aceptación.

W se guarda en la tabla `meta`. Abrir la base con otro W se registra en
el log; no es un error.

Un contador mucho mayor que `top` se acepta, porque solo el emisor puede
firmarlo, pero si el salto supera W se registra como anomalía: retira de
golpe todo lo anterior.

### 3.5 Contrato binario del contador y del digest (Q04-R04)

**Contador.**

| Aspecto | Contrato |
|---|---|
| Rango aceptado | 1 … 2⁶³−1, el dominio efectivo de `NonceCounter` |
| Fuera de rango | `counter = 0` o `≥ 2⁶³`: `INVALID` en el paso 2, antes de tocar SQLite |
| Persistencia | `INTEGER` de SQLite, sin conversión ni truncamiento |
| Desbordamiento | No hay wraparound. Un emisor que llega a 2⁶³−1 debe cambiar de llave; su ámbito queda agotado |
| Reinicio del contador | Prohibido. Un emisor que vuelve a contar desde 1 con la misma llave obtiene `TOO_OLD` o `EQUIVOCATION`, nunca `ACCEPTED` |

**Digest.** Es el SHA-256 de la **representación canónica autenticada**:
`_canonical_bytes(...)`, con la firma en ceros, tal como la verifica
`verify_bundle`. No es el hash de los bytes recibidos. Por G15, dos
serializaciones distintas del mismo contenido firmado deben dar
`DUPLICATE`, no `EQUIVOCATION`.

`inbox` guarda la forma canónica (`_canonical_bytes` con la firma real),
no los bytes recibidos.

**Corrección de la revisión 1.** La revisión 1 afirmaba que "si un mirror
altera un byte, la firma falla". Es falso para los metadatos (G15): un
mirror puede reescribir su JSON sin invalidar la firma. El contenido
autenticado no cambia, así que el resultado es `DUPLICATE` y el estado
antirreplay no se ve afectado. Las alteraciones de cualquier otro campo
sí invalidan la firma.

### 3.6 Persistencia, durabilidad y entrega (Q04-R05)

**Configuración de SQLite**, comprobada al abrir; si el valor efectivo no
coincide, la apertura falla:

| Parámetro | Valor |
|---|---|
| `journal_mode` | `WAL` |
| `synchronous` | `FULL` |
| Transacción de admisión | `BEGIN IMMEDIATE` |

**Supuestos sobre el almacenamiento**, fuera del control de Q-04: el
sistema de archivos respeta `fsync`, y el dispositivo no confirma
escrituras que aún tiene en una caché volátil. Las tarjetas SD de
consumo no siempre cumplen lo segundo; en hardware de campo se valida con
la prueba de corte de energía (§5).

**Garantías por nivel:**

| Nivel | Garantía |
|---|---|
| Admisión | Como máximo un `ACCEPTED` por `(scope, counter)` |
| Persistencia | El registro antirreplay y el bundle se guardan en la misma transacción |
| Procesamiento | Entrega desde `inbox` al menos una vez |
| Efectos externos | Dependen de que el consumidor sea idempotente por `(scope, counter)`; Q-04 no promete exactamente una vez |

**Falla durante la admisión:**

| Momento | Resultado |
|---|---|
| Antes del `COMMIT` | No queda ni el contador ni el bundle. La siguiente vuelta del carrusel lo entrega de nuevo y se acepta |
| Después del `COMMIT`, antes de procesar | Contador y bundle quedan juntos; al reiniciar, el consumidor procesa lo pendiente |
| Contador sin bundle, o bundle sin contador | Imposible: misma transacción |

**`inbox`:**

- Límites `max_inbox_bundles` y `max_inbox_bytes`, por transporte en
  `rf_config.yaml`.
- Al llegar al límite: `STORAGE_FULL`, sin cambio de estado. No se
  desplazan bundles ya aceptados; el carrusel reintenta.
- El consumidor borra la fila del bundle al marcarlo procesado, en la
  misma transacción. El estado antirreplay del contador permanece.
- Q04-I06 (concurrencia): `BEGIN IMMEDIATE` serializa las admisiones; la
  restricción `UNIQUE(scope, counter)` queda como respaldo.

### 3.7 Estado ausente, corrupto, incompatible o degradado (Q04-R02)

`BroadcastReplayStore` **nunca crea su base al abrirla**. La crea solo
`BroadcastReplayStore.initialize(path, baseline)`, una acción explícita
del operador. Al abrir:

| Condición | Error |
|---|---|
| El archivo no existe | `ReplayStateMissing` |
| `PRAGMA integrity_check` falla o falta `meta` | `ReplayStateCorrupt` |
| `schema_version` distinto | `ReplayStateIncompatible` |
| Modo degradado sin autorización vigente | `ReplayStateDegraded` |

Los demás transportes no se ven afectados. Nada reinicia el estado en
silencio (Q04-I04).

**Autenticidad no es frescura.** Un piso firmado prueba quién lo emitió,
no que siga siendo actual: un `.vtrc` viejo o un contador exportado hace
meses son auténticos y permitirían volver a aceptar todo lo emitido
después. Por eso el baseline distingue dos modos:

| Modo | Fuente del piso | Garantía |
|---|---|---|
| `FRESH` | Una declaración del emisor, firmada con su llave, con su contador actual y un reto de un solo uso elegido por el operador en el momento del re-baseline (el operador lo introduce en el emisor y lee la respuesta por USB) | El piso es una cota superior de todo lo emitido antes del reto: no se reacepta nada anterior |
| `DEGRADED` | Ninguna cota fresca; requiere `allow_unknown_floor=True` | El primer bundle autenticado aceptado de cada ámbito fija `floor = counter − 1`, sin ventana hacia atrás. **No conserva las garantías anteriores**: un bundle capturado y reinyectado antes que el primero legítimo puede aceptarse, junto con los posteriores a él |

`DEGRADED` es solo para aprovisionamiento inicial o recuperación
declarada como degradada. Queda marcado en `meta`, se reporta en cada
apertura y en cada `ACCEPTED`, y solo se sale de él con un re-baseline
`FRESH`. Cada re-baseline se registra con fecha, operador, modo y pisos.

### 3.8 Tamaño de la ventana (Q04-R06)

Con `floor = top − W`, se acepta todo contador mayor que `top − W`. Para
aceptar un bundle que llega D posiciones detrás del mayor aceptado hace
falta, como en RFC 6479, `W ≥ D + 1`.

D es el número de contadores que el emisor consume entre la emisión del
bundle y su admisión. Con tasa máxima de consumo `R_max` (contadores por
segundo, en **todos** los transportes que comparten la fuente del
contador) y retraso máximo útil `T_max`:

```
W ≥ ⌈R_max × T_max⌉ + B + 1
```

- `T_max = dtn.max_ttl_seconds`: el periodo del carrusel, las vueltas
  perdidas y el retraso de mirrors quedan dentro, porque un bundle más
  viejo ya no tiene valor operativo.
- `B`: ráfaga adicional que permita el mecanismo de control del ciclo de
  trabajo (si el 1 % se aplica como presupuesto por hora y no como pausa
  por frame) y cualquier reserva o salto de contadores del emisor.

Frames, bundles y contadores no son lo mismo: cada `.vtrc` consume
exactamente un contador; un bundle ocupa uno o más frames; los frames
fantasma consumen tiempo en aire pero no contadores. Para un emisor que
solo usa LoRa, la tasa máxima se da con bundles de un frame y sin
fantasmas: un contador por cada intervalo mínimo entre frames.

Ese intervalo es de 110.7 s **bajo supuestos no declarados**: SF9 y
125 kHz (declarados), más CR 4/5, preámbulo de 8 símbolos, cabecera
explícita, CRC activado y LDRO desactivado (no declarados), con 1 % de
ciclo de trabajo aplicado como pausa por frame. Con eso,
`⌈86 400 / 110.7⌉ = 781`, y `W ≥ 782 + B`.

**W = 1024 queda como candidato E0**, no como valor demostrado. Requisitos
para fijarlo en P2.4:

1. Declarar en `rf_config.yaml` coding rate, preámbulo, tipo de
   cabecera, CRC y LDRO, y la forma en que se aplica el ciclo de trabajo.
2. Declarar `R_max` y `B` por clase de emisor, incluidos otros
   transportes si comparten la fuente del contador.
3. Una prueba que calcule la cota desde el YAML y verifique W.

Un W insuficiente produce `TOO_OLD` en bundles legítimos (pérdida de
disponibilidad); nunca acepta un replay.

### 3.9 Mirrors

Un mirror retransmite el `.vtrc`. Ni su identidad ni el enlace por el
que llega entran en el ámbito ni en el estado: el ámbito sale solo de
campos firmados y de la llave que verificó (Q04-I08).

- Si un mirror altera un campo firmado, la firma falla: `INVALID`, estado
  intacto.
- Si reescribe los metadatos de forma equivalente (G15), el digest
  canónico no cambia: `DUPLICATE`.
- Si firma con su propia llave, el objeto es suyo y cae en su propio
  ámbito.

### 3.10 Rollback

Restaurar una copia antigua pero íntegra de la base no se detecta con las
comprobaciones de §3.7: el archivo es válido y vuelve a aceptar lo
registrado después de la copia.

**La protección contra rollback queda fuera del alcance de Q-04.** Regla
de operación: la base no se restaura desde respaldo; si se pierde, se
trata como ausente y se hace un re-baseline (`FRESH` si es posible). Una
protección real requiere un contador monotónico fuera del sistema de
archivos (TPM NV, eFuse) que ancle una generación de la base; queda como
trabajo futuro ligado a VTR-CRYPTO-002.

## 4. Invariantes

| ID | Invariante | Cómo se cumple |
|---|---|---|
| Q04-I01 | Ningún paquete no autenticado modifica el estado | `admit` verifica antes de clasificar y de escribir; sin consulta previa (§3.1) |
| Q04-I02 | Un contador legítimo, no visto y dentro de la ventana se acepta fuera de orden | `counter > floor` y no visto (§3.4) |
| Q04-I03 | Un contador aceptado no vuelve a aceptarse tras reiniciar | WAL + `FULL`, `floor` no decreciente (§3.4, §3.6) |
| Q04-I04 | Estado ausente, corrupto o incompatible falla de forma explícita | Sin auto-creación; comprobaciones al abrir; modo degradado explícito (§3.7) |
| Q04-I05 | Emisor y época de llave autenticados | `scope = (node_id firmado, key_id)`; estado de ámbito permanente (§3.3) |
| Q04-I06 | Comprobación y actualización atómicas ante concurrencia | `BEGIN IMMEDIATE` + `UNIQUE` (§3.6) |
| Q04-I07 | Q-02 y USB sin cambios | `CounterVerificationStore` no se toca; G14, G15 y G16 se registran, no se corrigen en P2.4 |
| Q04-I08 | Los mirrors no modifican identidad ni contador | Ámbito solo de campos firmados; digest canónico (§3.5, §3.9) |

## 5. Evidencia exigida en P2.4

| ID | Prueba | Resultado esperado |
|---|---|---|
| Q04-T01 | Firma alterada, `node_id` no registrado, estructura rota | `INVALID`; base idéntica byte a byte |
| Q04-T02 | Prueba G1 reapuntada: 5 y luego 3; límites `top − W` y `top − W + 1` | 3 aceptado; el primero `TOO_OLD`, el segundo `ACCEPTED` |
| Q04-T03 | Aceptar, cerrar, reabrir, repetir | `DUPLICATE` |
| Q04-T04 | Archivo borrado, truncado, `schema_version` distinto, pragmas distintos | `Missing`, `Corrupt`, `Incompatible`, fallo de apertura |
| Q04-T05 | Mismo `node_id` con dos llaves | Ámbitos separados |
| Q04-T06 | N hilos y N procesos admiten el mismo bundle | Exactamente un `ACCEPTED` |
| Q04-T07 | Diff de P2.4 y control de Q-02 | `CounterVerificationStore` sin cambios; sigue rechazando el contador atrasado |
| Q04-T08 | Bundle retransmitido; bundle con campo firmado alterado | `DUPLICATE`; `INVALID` con estado intacto |
| Q04-T09 | Re-baseline sin evidencia fresca | Rechazo sin `allow_unknown_floor`; con él, estado `DEGRADED` reportado |
| Q04-T10 | Ampliar W después de podar | Ningún contador `≤ floor` reaparece |
| Q04-T11 | Contador 0, 1, 2⁶³−1, 2⁶³, 2⁶⁴−1 | 0 y `≥ 2⁶³`: `INVALID` sin tocar SQLite; 1 y 2⁶³−1 aceptados sin truncamiento |
| Q04-T12 | Error de escritura simulado e `inbox` lleno | `STORAGE_ERROR` / `STORAGE_FULL`; sin aceptación ni transición parcial |
| Q04-T13 | Terminación abrupta del proceso antes del `COMMIT` | Sin contador consumido; el reintento se acepta |
| Q04-T14 | Terminación abrupta del proceso después del `COMMIT` | Bundle pendiente recuperable en `inbox` |
| Q04-T15 | Llave retirada que vuelve a registrarse | Conserva `top` y `floor` anteriores |
| Q04-T16 | Serializaciones equivalentes de metadatos (G15) | `DUPLICATE`, sin `EQUIVOCATION` |
| Q04-T17 | Mismo bundle por USB y por difusión (G14) | Brecha reproducida: ambos caminos lo aceptan |
| Q04-T18 | Dos bundles válidos, mismo contador, contenido distinto | `EQUIVOCATION` |
| Q04-T19 | W contra la cota de §3.8 calculada desde `rf_config.yaml` | Desigualdad cumplida con los parámetros declarados |

T13 y T14 usan terminación del proceso (`SIGKILL`) y son evidencia de
atomicidad de la transacción, no de durabilidad física. La pérdida real
de energía se prueba aparte en el hardware de campo (RPi con corte de
alimentación) y se clasifica como evidencia distinta.

T17 se marca `xfail(strict=True)` como prueba de brecha G14: debe fallar
mientras Q-04.1 no exista.

## 6. Dependencia de G10-b: alcance de la autenticidad

Q-04 solo atribuye autenticidad de emisor y contador a objetos cuyo
`counter` está cubierto por una firma asimétrica del emisor. `.vtrc` v1
cumple: la firma Ed25519 cubre `node_id` y `counter` (§2).

Los frames de `CryptoTransport` **no** cumplen. La llave simétrica es
compartida, y la firma no cubre el `counter` (G10-b). Quien tenga esa
llave puede volver a cifrar un contenido firmado con otro `counter`. Es
la misma limitación que RFC 6584 señala para los esquemas de MAC de
grupo: no autentican al emisor individual. Por eso `BroadcastReplayStore`
**no admite frames de `CryptoTransport`** hasta que P2.7 cierre G10-b.

## 7. Resolución de Q04-D1

Opción A en P2.4. Q-02 queda intacto y no se amplía el alcance para
modificar USB.

Con contratos separados, un mismo `.vtrc` puede aceptarse una vez por
cada camino, y quien capture un bundle de la radio puede entregarlo por
USB si su contador supera el máximo visto en ese camino. Esto queda
registrado como **brecha G14**, no como riesgo genérico:

| Campo | Valor |
|---|---|
| Prueba | Q04-T17, `xfail(strict=True)` |
| Criterio de cierre | Q-04.1 aprobada e implementada: identidad común de entrega por emisor y contador, revisada contra la rotación de llaves |
| Plazo | Antes de cualquier despliegue que use USB y difusión en el mismo receptor |

## 8. Precedentes

Se usan como antecedentes de diseño, no como base para declarar
conformidad.

| Referencia | Qué aporta |
|---|---|
| [RFC 4303 §3.4.3](https://www.rfc-editor.org/rfc/rfc4303.html#section-3.4.3) | Ventana deslizante; la ventana se actualiza solo si la verificación de integridad tiene éxito; se rechaza lo que cae a la izquierda |
| [RFC 6479](https://www.rfc-editor.org/rfc/rfc6479.html) | Ventana de tamaño W con borde inferior `WT − W + 1`; justifica ventanas grandes cuando el desorden lo exige |
| [RFC 6584](https://www.rfc-editor.org/rfc/rfc6584.html) | Antirreplay con número de secuencia y ventana en distribución multicast (ALC/NORM); distingue firma por emisor de MAC de grupo (§6) |
| [SQLite: `synchronous`](https://www.sqlite.org/pragma.html#pragma_synchronous) | Garantías de durabilidad según modo de journal y nivel de sincronización (§3.6) |
| Q-02, `VTR-ARCH-DECISIONS-001.md` | El contador viaja firmado dentro del `.vtrc`; el RTC no forma parte de la cadena de confianza antirreplay |

## 9. Criterio de avance

- **Aprobación arquitectónica:** cuando el revisor acepte esta revisión.
- **Gate P2.4:** se abre con la aprobación y con las brechas G15 y G16
  fijadas como pruebas `xfail(strict=True)` (P1-ter). G14 se fija dentro
  de P2.4 como Q04-T17, porque su prueba necesita `BroadcastReplayStore`.
- **Evidencia:** Q-04 pasa de E0 a la clasificación que corresponda solo
  con las pruebas de §5 en verde en CI. La prueba de corte de energía en
  hardware se reporta por separado.

## Historial

| Revisión | Cambios |
|---|---|
| 1 | Propuesta inicial |
| 2 | P1-ter: G14 se fija en P2.4 (Q04-T17), G15 y G16 antes. Q04-R01: sin consulta previa a la firma. Q04-R02: modos `FRESH`/`DEGRADED`. Q04-R03: `floor` no decreciente. Q04-R04: rango del contador y digest canónico; corrige la afirmación sobre mirrors. Q04-R05: WAL + `FULL`, garantías por nivel, límites de `inbox`, `STORAGE_FULL`/`STORAGE_ERROR`. Q04-R06: cota formal de W, supuestos LoRa explícitos, W = 1024 como candidato. Q04-R07: estado de ámbito permanente, autoridad del registro. Q04-D1 → G14. Hechos verificados en código (§2): G15, G16. Estados de aprobación y evidencia separados |
