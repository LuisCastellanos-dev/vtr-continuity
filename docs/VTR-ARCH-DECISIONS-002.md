# Decisión arquitectónica — Q-04: contratos antirreplay por transporte

> **Estado:** PROPUESTA — E0, diseño pendiente de validación. No hay
> código que implemente esta decisión. La implementación (P2.4) queda
> bloqueada hasta que esta propuesta se apruebe.
> **Origen:** brecha G1 de `docs/VTR-CONT-BCAST-000.md`.
> **Relación:** no modifica Q-02 (`docs/VTR-ARCH-DECISIONS-001.md`).
> Depende de Q-05 y P2.7 solo en lo que se declara en §4.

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

## 2. Decisión

**Cada transporte declara su contrato antirreplay.** Los objetos que
llegan por difusión se admiten con `BroadcastReplayStore`: una ventana
deslizante persistente por emisor autenticado y época de llave, al estilo
de RFC 4303 §3.4.3. Los que llegan por USB siguen pasando por
`CounterVerificationStore` sin cambios.

| Transporte | Contrato | Orden exigido |
|---|---|---|
| USB (`.vtrc`) | `CounterVerificationStore` (Q-02) | Estrictamente creciente |
| Difusión (`.vtrc`) | `BroadcastReplayStore` (Q-04) | Ventana de tamaño W; cada contador se acepta una sola vez |
| En vivo (`CryptoTransport`) | `ReplayWindow` en memoria | Sin cambio; G2 se mide en P2.5 |

### 2.1 Admisión

La única operación que modifica el estado es
`admit(raw_vtrc, registry) -> Outcome`. Recibe el bundle completo, no un
`(node_id, counter)` suelto, para que nadie pueda registrar un contador
sin haber verificado antes la firma (Q04-I01).

Orden de procesamiento:

1. Parsear el `.vtrc`. Si falla: `INVALID`, sin tocar el estado.
2. Buscar la llave pública de `node_id` en `NodeRegistry`. Si no está:
   `INVALID`, sin tocar el estado.
3. Verificar la firma Ed25519. En `.vtrc` v1 la firma cubre `node_id`,
   `counter`, payload y metadatos (`_canonical_bytes`). Si falla:
   `INVALID`, sin tocar el estado.
4. En una sola transacción SQLite (`BEGIN IMMEDIATE`,
   `synchronous=FULL`): consultar la ventana, decidir el resultado y,
   si es `ACCEPTED`, registrar el contador y guardar el bundle en la
   bandeja de entrada (§2.4).

Una consulta de la ventana antes de verificar la firma, de solo lectura,
está permitida para descartar barato lo que ya se sabe duplicado o
demasiado viejo, como permite RFC 4303. Nunca modifica el estado, y la
transacción del paso 4 repite la comprobación.

### 2.2 Ámbito: emisor y época de llave

El estado se indexa por `scope = (node_id, key_id)`, donde `key_id` son
los primeros 16 bytes del SHA-256 de la llave pública con la que la firma
verificó. Los dos componentes quedan autenticados: `node_id` porque está
firmado y `key_id` porque solo esa llave verifica la firma (Q04-I05).

Si la llave de un nodo cambia, el nuevo `key_id` abre un ámbito nuevo. Los
bundles firmados con una llave retirada de `NodeRegistry` no verifican y
no llegan a la ventana. Los ámbitos viejos se conservan para auditoría.

### 2.3 Resultados

| Resultado | Condición | Estado |
|---|---|---|
| `ACCEPTED` | Firma válida, contador dentro de la ventana o a su derecha, no visto | Se registra contador y digest; el bundle entra a la bandeja |
| `DUPLICATE` | Mismo contador y mismo digest ya aceptados (repetición del carrusel o de un mirror) | Sin cambio; se descarta sin alarma |
| `EQUIVOCATION` | Mismo contador, digest distinto, ambas firmas válidas | Sin cambio; alarma: llave comprometida o contador del emisor dañado |
| `TOO_OLD` | Contador a la izquierda de la ventana | Sin cambio; se registra en log |
| `INVALID` | Parseo, registro o firma fallan | Sin cambio |
| `STATE_ERROR` | Estado ausente, corrupto o incompatible (§2.5) | Sin cambio; la admisión por difusión se detiene |

Retransmitir un fragmento no es aceptar dos veces un bundle: los
fragmentos repetidos se ignoran en `FragmentStore`, antes de que exista un
bundle; `DUPLICATE` aplica al bundle ya reensamblado y verificado. Ninguno
de los dos casos entrega el contenido dos veces.

Un contador mucho mayor que el tope actual se acepta, porque solo el
emisor puede firmarlo, pero si el salto supera W se registra como anomalía:
deja fuera de la ventana todo lo anterior.

Se guarda el digest (SHA-256 del bundle) de cada contador dentro de la
ventana para distinguir `DUPLICATE` de `EQUIVOCATION`. Eso cuesta unos
64 B por contador entre ámbito, contador y digest (≈ 64 KB por emisor con
W = 1024). El tope por ámbito
se guarda aparte, para que podar filas viejas nunca reduzca la protección.
RFC 6479 describe la alternativa con mapa de bits; aquí se prefieren filas
porque además permiten detectar equivocación.

### 2.4 Persistencia y atomicidad

Registrar el contador y guardar el bundle ocurren en la **misma
transacción**, en la misma base. El bundle aceptado se escribe en una
tabla `inbox` con clave primaria `(scope, counter)`; el consumidor lo
procesa desde ahí y lo marca como procesado en la misma base.

| Falla de energía | Resultado |
|---|---|
| Antes del `COMMIT` | No queda ni el contador ni el bundle. La siguiente vuelta del carrusel lo vuelve a entregar y se acepta. |
| Después del `COMMIT`, antes de procesar | El contador y el bundle quedan juntos. Al reiniciar, el consumidor procesa lo pendiente en `inbox`. |
| Contador guardado sin bundle, o bundle sin contador | No puede ocurrir: son la misma transacción. |

Así, G1 no se cierra a costa de perder bundles: un contador nunca queda
"consumido" sin que su bundle esté guardado. La entrega de `inbox` a la
aplicación es al menos una vez; la aplicación identifica cada entrega por
`(scope, counter)` para que repetirla no tenga efecto.

La concurrencia (Q04-I06) se resuelve con `BEGIN IMMEDIATE`: dos
recepciones simultáneas del mismo contador se serializan y solo una
obtiene `ACCEPTED`. La restricción `UNIQUE(scope, counter)` queda como
respaldo.

### 2.5 Estado ausente, corrupto o incompatible

`BroadcastReplayStore` **nunca crea su base al abrirla**. La crea
únicamente una acción explícita del operador,
`BroadcastReplayStore.initialize(path, baseline)`. Al abrir:

| Condición | Error | Efecto |
|---|---|---|
| El archivo no existe | `ReplayStateMissing` | La admisión por difusión no arranca |
| `PRAGMA integrity_check` falla o falta la tabla `meta` | `ReplayStateCorrupt` | Igual |
| `schema_version` distinto del esperado | `ReplayStateIncompatible` | Igual |

Los demás transportes no se ven afectados. Nada de esto reinicia el
estado en silencio (Q04-I04).

**Procedimiento de re-baseline.** El operador crea una base nueva con un
piso por ámbito: todo contador menor o igual al piso se rechaza como
`TOO_OLD`. El piso se toma de una fuente autenticada, por ejemplo el
último bundle `.vtrc` del emisor recibido por USB o el valor de su
`NonceCounter` exportado y firmado. Si no hay piso conocido, la creación
exige una bandera explícita (`allow_unknown_floor=True`), y el primer
bundle aceptado de cada ámbito fija el tope; queda el riesgo de primer
contacto que Q-02 ya acepta. Cada re-baseline se registra con fecha,
operador y pisos usados.

### 2.6 Mirrors

Un mirror retransmite los bytes del `.vtrc` sin modificarlos. Ni su
identidad ni el enlace por el que llega el bundle entran en el ámbito ni
en el estado: el ámbito sale solo de campos firmados y de la llave que
verificó (Q04-I08). Si un mirror altera un byte, la firma falla y el
estado no cambia. Si un mirror firma con su propia llave, el objeto es
suyo y cae en su propio ámbito, no en el del emisor original.

### 2.7 Tamaño de la ventana

W limita qué tan atrasado puede llegar un contador respecto del más alto
aceptado. Un W pequeño produce `TOO_OLD` en bundles legítimos (pérdida de
disponibilidad); nunca acepta un replay. Por eso el error de
dimensionamiento es de continuidad, no de seguridad.

Un bundle legítimo puede llegar atrasado, como máximo, por todos los
contadores que el emisor consumió durante su vida operativa:

```
W ≥ R_emisor × dtn.max_ttl_seconds
```

`R_emisor` es la tasa a la que el emisor consume contadores **en todos sus
transportes**, porque `NonceCounter` es uno por nodo. El periodo del
carrusel, las vueltas perdidas y el retraso de los mirrors quedan
acotados por `dtn.max_ttl_seconds`, porque un bundle más viejo ya no tiene
valor operativo.

Para un emisor que solo transmite por LoRa (SF9, 125 kHz, 1 %), cada frame
obliga a esperar 110.7 s, así que emite a lo sumo
86 400 / 110.7 ≈ 781 bundles en 24 h. La propuesta es **W = 1024** por
defecto, configurable por clase de emisor. Un emisor que además consume
contadores por USB, BLE o en vivo necesita un W declarado a partir de su
tasa total; el `rf_config.yaml` lo declara y una prueba verifica la
desigualdad.

### 2.8 Rollback

Restaurar una copia antigua pero íntegra de la base es distinto de
corromperla: el archivo pasa todas las comprobaciones de §2.5 y vuelve a
aceptar los contadores registrados después de la copia.

**La protección contra rollback queda fuera del alcance de Q-04.** Regla
de operación: la base de `BroadcastReplayStore` no se restaura desde
respaldo; si se pierde, se trata como ausente y se aplica el re-baseline.
Una protección real requiere un contador monotónico fuera del sistema de
archivos (TPM NV, eFuse) que ancle una generación de la base; queda como
trabajo futuro ligado a VTR-CRYPTO-002.

## 3. Invariantes

| ID | Invariante | Cómo se cumple | Evidencia exigida en P2.4 |
|---|---|---|---|
| Q04-I01 | Ningún paquete no autenticado modifica el estado | `admit` recibe el `.vtrc` completo y verifica antes de escribir (§2.1) | Bundle con firma alterada, `node_id` no registrado o estructura rota: el estado queda idéntico byte a byte |
| Q04-I02 | Un contador legítimo, no visto y dentro de la ventana se acepta fuera de orden | Ventana W (§2.3) | Prueba G1 reapuntada a `BroadcastReplayStore`: 5 y luego 3 se aceptan; límites W−1 y W |
| Q04-I03 | Un contador aceptado no vuelve a aceptarse tras reiniciar | Estado en SQLite con `synchronous=FULL`; se lee al abrir (§2.4) | Aceptar, cerrar, reabrir, repetir: `DUPLICATE` |
| Q04-I04 | Estado ausente, corrupto o incompatible falla de forma explícita | Sin auto-creación; comprobaciones al abrir (§2.5) | Archivo borrado, truncado, con `schema_version` distinto: cada uno levanta su error |
| Q04-I05 | Emisor y época de llave autenticados | `scope = (node_id firmado, key_id de la llave que verificó)` (§2.2) | Mismo `node_id` con dos llaves registradas: ámbitos separados; llave retirada: `INVALID` |
| Q04-I06 | Comprobación y actualización atómicas ante recepciones concurrentes | `BEGIN IMMEDIATE` + `UNIQUE` (§2.4) | N hilos o procesos admiten el mismo bundle: exactamente un `ACCEPTED` |
| Q04-I07 | Q-02 y USB sin cambios | `CounterVerificationStore` no se toca | Su código y pruebas sin cambios en el diff; prueba de control que confirma que sigue rechazando contadores atrasados |
| Q04-I08 | Los mirrors no modifican identidad ni contador del emisor | El ámbito sale solo de campos firmados (§2.6) | Bundle retransmitido: `DUPLICATE`; bundle alterado por el mirror: `INVALID`, estado intacto |

Además: falla de energía simulada antes y después del `COMMIT` (§2.4),
`EQUIVOCATION` con dos bundles válidos del mismo contador, y el tamaño de
W contra la desigualdad de §2.7 calculada desde `rf_config.yaml`.

Cuando P2.4 se implemente, la prueba actual de G1, que apunta a
`CounterVerificationStore`, se convierte en control de Q-02 (debe seguir
rechazando el contador atrasado) y la brecha G1 pasa a probarse contra
`BroadcastReplayStore`. El cambio de objetivo queda registrado en
`VTR-CONT-BCAST-000.md`.

## 4. Dependencia de G10-b: alcance de la autenticidad

Q-04 solo atribuye autenticidad de emisor y contador a objetos cuyo
`counter` está cubierto por una firma asimétrica del emisor. `.vtrc` v1
cumple: la firma Ed25519 cubre `node_id` y `counter`.

Los frames de `CryptoTransport` **no** cumplen. La llave simétrica es
compartida, y la firma no cubre el `counter` (G10-b). Quien tenga esa
llave puede volver a cifrar un contenido firmado con otro `counter`. Es
la misma limitación que RFC 6584 señala para los esquemas de MAC de
grupo: no autentican al emisor individual, y un miembro del grupo puede
hacerse pasar por otro. Por eso `BroadcastReplayStore` **no admite frames
de `CryptoTransport`** hasta que P2.7 cierre G10-b con un formato cuya
firma cubra el contador.

## 5. Punto abierto para el revisor

**Q04-D1 — duplicado entre transportes.** Un mismo `.vtrc` puede llegar
por difusión y por USB. Con contratos separados, cada camino lo acepta una
vez, y alguien que capture un bundle de la radio podría entregarlo por USB
si su contador supera el máximo visto en ese camino. Cerrarlo exige un
índice común de entregas por `(node_id, counter)`, y eso toca el camino
USB, lo que choca con Q04-I07.

Opciones:

| Opción | Efecto |
|---|---|
| A. Dejarlo como riesgo residual en P2.4; la aplicación deduplica por `(node_id, counter)` | Q-02 intacto; la garantía depende de la aplicación |
| B. Índice común de entregas en una decisión posterior (Q-04.1), con su propia revisión del camino USB | Cierra el hueco; abre un cambio controlado en USB |

Propuesta: A en P2.4 y B como decisión separada antes de producción.

## 6. Precedentes

Se usan como antecedentes de diseño, no como base para declarar
conformidad.

| Referencia | Qué aporta |
|---|---|
| [RFC 4303 §3.4.3](https://www.rfc-editor.org/rfc/rfc4303.html#section-3.4.3) | Ventana deslizante; la ventana se actualiza solo si la verificación de integridad tiene éxito; se rechaza lo que cae a la izquierda; una comprobación previa sin efecto sobre el estado está permitida |
| [RFC 6479](https://www.rfc-editor.org/rfc/rfc6479.html) | Representación eficiente de la ventana sin desplazamiento de bits; justifica ventanas mayores que 64 cuando el desorden lo exige |
| [RFC 6584](https://www.rfc-editor.org/rfc/rfc6584.html) | Autenticación y antirreplay en distribución multicast (ALC/NORM), con número de secuencia y ventana; distingue firma por emisor de MAC de grupo, que no autentica al emisor individual (§4) |
| Q-02, `VTR-ARCH-DECISIONS-001.md` | El contador viaja firmado dentro del `.vtrc`; el RTC no forma parte de la cadena de confianza antirreplay |

## 7. Criterio de aprobación

Q-04 pasa de E0 a aprobada cuando el revisor acepte §2 a §5 y decida
Q04-D1. Solo entonces se implementa P2.4, en un commit que cierre G1 con
la evidencia de la tabla de §3.
