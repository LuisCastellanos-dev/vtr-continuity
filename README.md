# VTR Continuity

Capa de continuidad de comunicación para entornos OT/ICS bajo condiciones
adversas: pérdida de conectividad IP, enlaces intermitentes con pérdidas e
infraestructura hostil. El objetivo es que un objeto operacional llegue a
su destino **íntegro, auténtico, sin repetición y, cuando hace falta,
confidencial**, aunque el canal sea unidireccional.

## Estado actual (diciembre de 2026)

La radio es el transporte principal: un **carrusel de difusión
unidireccional** (sin sesión ni canal de retorno) que se repite hasta que
cada receptor completa el objeto. La USB (`.vtrc` v1, Q-02) queda como
transporte auxiliar de recuperación offline, congelado: se mantiene con sus
pruebas, sin funciones nuevas.

| Capacidad | Módulo | Estado |
|---|---|---|
| Antirreplay persistente compartido por difusión y enlace en vivo | `core/replay_state.py` | Implementado (H1) |
| Firma de frames en vivo sobre contador y contexto | `core/crypto_transport.py` | Implementado (H2) |
| Formato `.vtrc` v2, firma híbrida Ed25519 + ML-DSA-65 (FIPS 204) | `crypto_layer/vtrc_v2.py` | Implementado (H3) |
| Manifiesto firmado y receptor de difusión | `core/broadcast.py` | Implementado (H4) |
| FEC RaptorQ (RFC 6330) en datos y manifiesto | `core/broadcast.py` | Implementado |
| Sobre cifrado X25519 + ML-KEM-768 (FIPS 203) para destinatarios conocidos | `crypto_layer/envelope.py` | Implementado (H5) |
| Cadena completa por audio (minimodem, sin emisión de radio) | `scripts/audio_carousel.py` | Medido |

**Medido en la terminal de referencia** (objeto de 4 KiB, Bell 202 a
1 200 baud, audio WAV, sin emisión de radio): entrega con SHA-256
verificado; con 10 % de frames perdidos y FEC, tiempo medio a la entrega de
128.4 s en 10 semillas (216.2 s sin FEC). Un destinatario cifrado agrega
1 212 B. Las cifras completas y su procedencia están en
`docs/VTR-CONT-BCAST-000.md`.

**Todavía no es una prueba de radio.** Falta transmitir por un radio real,
y antes verificar las disposiciones del IFT aplicables a la banda de
902–928 MHz.

### Brechas abiertas

| ID | Brecha | Estado |
|---|---|---|
| G9 | El receptor de difusión acepta un solo emisor | Abierta |
| G14 | Un mismo objeto puede aceptarse por USB y por radio | Abierta; requisito antes de usar ambos en un receptor |
| G15, G16 | Metadatos maleables y contador ≥ 2⁶³ en `.vtrc` v1 | Cerradas en v2; abiertas en v1 (congelado) |
| G18 | El ACK de custodia no está autenticado | Abierta; custodia avanzada diferida |
| — | Vincular llaves de destinatario a `DeviceRegistry` | Pendiente |
| — | Distribuir la llave de grupo de `CryptoTransport` con ML-KEM | Pendiente |

Las 8 pruebas `xfail(strict=True)` de la suite corresponden a G15 y G16 en
v1 y a G3 y G7 en `FragmentStore`, que el camino de difusión ya no usa.
G9, G14 y G18 todavía no tienen prueba de brecha. Trazabilidad completa en
`docs/VTR-CONT-BCAST-000.md`.

### Pruebas

| Suite | Resultado en la terminal de referencia |
|---|---|
| `server/tests/ core/tests/ rpi/tests/` | 656 passed, 8 xfailed |
| `tests/` (fase criptográfica) | 301 passed, 2 skipped, cobertura 97.41 % |

```bash
pip install -r requirements-crypto.txt
python3 -m pytest -q server/tests/ core/tests/ rpi/tests/
python3 -m pytest -q tests/ --cov=crypto_layer --cov=core.storage_guardian --cov-fail-under=90
python3 scripts/measure_live_replay.py                      # antirreplay, memoria vs persistente
python3 scripts/audio_carousel.py --loss 0.1 --encrypt 1    # requiere minimodem
```

### Dependencias criptográficas

| Primitiva | Biblioteca |
|---|---|
| Ed25519; XSalsa20-Poly1305 (`SecretBox`, `CryptoTransport`); XChaCha20-Poly1305 (`Aead`, `DeviceRegistry`) | PyNaCl ≥ 1.6.2 |
| ML-DSA-65, ML-KEM-768, X25519, AES-256-GCM, AES-KW, Argon2id, HKDF, X.509 | cryptography ≥ 49.0 (sus paquetes incluyen su propio OpenSSL) |
| FEC RaptorQ (RFC 6330) | raptorq ≥ 2.0.2 (Apache-2.0) |

La custodia SSS 3-de-5 de la CA raíz (PyCryptodome) está diseñada en
`docs/VTR-PKI-001.md`, pero ningún módulo del repositorio la importa todavía.

## Método de trabajo

1. **La evidencia es la salida de la terminal de referencia.** Un resultado
   del entorno de desarrollo es orientativo hasta reproducirse ahí; los
   documentos indican de dónde sale cada cifra.
2. **Primero la brecha, después la corrección.** Cada brecha se fija con una
   prueba `xfail(strict=True)`; la corrección va en su propio commit y la
   marca se quita solo cuando la prueba pasa.
3. **Contratos mínimos antes que documentos extensos.** Cada línea debe
   cumplir un contrato o producir evidencia. Las decisiones de diseño se
   documentan cuando cambian un contrato; lo demás vive en el código y sus
   pruebas.
4. **Medir antes de optimizar, y comparar con varias semillas.** Una sola
   corrida no sustenta una conclusión.
5. **Ninguna optimización reduce una garantía.** Se adopta lo que mejora la
   medición sin tocar lo que se firma o verifica.
6. **Revisión externa con criterio propio.** Las observaciones se verifican
   contra el código o la terminal antes de adoptarse; se acepta su
   sustancia, no automáticamente su alcance.
7. **Dependencias con licencia verificada** antes de integrarlas.
8. **Sin degradación silenciosa.** Versiones y suites se declaran en el
   formato y se rechazan si no son las esperadas.

## Documentos

| Documento | Contenido |
|---|---|
| `docs/VTR-CONT-BCAST-000.md` | Trazabilidad de la difusión: brechas, correcciones, mediciones |
| `docs/VTR-ARCH-DECISIONS-001.md` | Q-01, Q-02 (contador en `.vtrc`, transporte USB), Q-03 |
| `docs/VTR-ARCH-DECISIONS-002.md`, `-003.md` | Q-04 y Q-06: historial de diseño, sustituidos por H1 |
| `docs/VTR-CRYPTO-001.md`, `VTR-PKI-001.md`, `DOD-v0.5.0.md` | Fase criptográfica v0.5.0 (abajo) |

---

# Historial — fase criptográfica v0.5.0 (junio–julio de 2026)

> Las secciones siguientes describen el estado de la fase criptográfica
> v0.5.0 al cerrarla y se conservan como registro. Los conteos de pruebas,
> la estructura de archivos y la tabla de librerías corresponden a esa
> fecha; el estado vigente está arriba.

> **Estado al cierre (rama `main`):** 10 de 10 propuestas de la fase
> criptográfica generadas, validadas con tests reales, y sincronizadas en
> el repositorio. La suite formal de tests (`tests/test_crypto_layer.py`)
> ejecutaba 70 casos (68 pasan, 2 documentados como skip explícito por
> ausencia de la lógica que prueban) con 95% de coverage real medido en
> `crypto_layer/`.
>
> **100% de la fase criptográfica ≠ v0.5.0 lista para piloto.** El estado
> frente al Definition of Done completo vive en `docs/DOD-v0.5.0.md`.

## 0. Avance verificable — propuestas vs. archivos en el repo

| # | Propuesta | Ruta en el repo | Validación aplicada |
|---|---|---|---|
| 1 | Reglas cripto consolidadas | `docs/VTR-CRYPTO-001.md` | 4 reglas, librerías justificadas por CVE |
| 2 | Esquema PKI dos niveles | `docs/VTR-PKI-001.md` | Custodia SSS 3-de-5, ancla NIST/ISO |
| 3 | Jerarquía de excepciones | `crypto_layer/errors.py` | 21 excepciones, 5 categorías, probado contra código de ejemplo de #1 y #2. **Incidente post-cierre corregido** — ver §10. |
| 4 | API pública | `crypto_layer/__init__.py` | 12 tests reales — capability separation confirmada |
| 5 | Derivación Argon2id | `crypto_layer/argon2_derive.py` | `lanes` corregido 4→1 tras medición real; tiempo <250ms pendiente de validar en RPi 4 |
| 6 | Expansión HKDF | `crypto_layer/hkdf_expand.py` | 2 vectores oficiales RFC 5869, coincidencia exacta |
| 7 | Firma Ed25519 | `crypto_layer/ed25519_sign.py` | 2 vectores oficiales RFC 8032, rechazo de bundle modificado confirmado |
| 8 | Config runtime + loader | `config/rf_config.yaml` + `crypto_layer/rf_config_loader.py` | 7 tests adversariales, integración end-to-end con #4-#7 |
| 9 | Suite de tests formal | `tests/test_crypto_layer.py` | 70 tests (68 pasan, 2 skip documentado), 95% coverage real en `crypto_layer/` |
| 10 | Definition of Done | `docs/DOD-v0.5.0.md` | 11 bloques completados, 2 parciales, 4 pendientes — ver §1 del documento |

**Progreso: 10/10 (100%) de la fase criptográfica.** Cada propuesta nueva se
validó contra las ya generadas antes de darse por cerrada — no son archivos
aislados, forman una cadena verificada (config → loader → CryptoConfig →
CryptoLayer → derivación/firma reales), con ejecución real en cada paso, no
solo revisión visual del código.

---

## 0.1 Avance del checklist pre-release (post-#10)

> El checklist completo de 14 puntos vive en `docs/DOD-v0.5.0.md` §5. Esta
> sección rastrea avance puntual a medida que se cierran ítems — no
> reemplaza al DOD, lo complementa.

| Ítem del checklist | Estado | Evidencia |
|---|---|---|
| Decisión arquitectónica Q-01/Q-02/Q-03 documentada | ✅ COMPLETADO | `docs/VTR-ARCH-DECISIONS-001.md` — heartbeat pasivo vía `NonceCounter` (Q-01), counter dentro del bundle `.vtrc` en vez de RTC (Q-02), config de campo firmada por PKI existente (Q-03). Ninguna introduce primitiva criptográfica nueva — las tres reusan `NonceCounter`, PKI de dos niveles, y `ed25519_sign.py` ya validados. |
| Formato de bundle `.vtrc` (canonicalización + firma) | ✅ COMPLETADO | `crypto_layer/vtrc_bundle.py` — implementa la decisión de Q-02 (`(node_id, counter)` en el header). 59 tests, 96% coverage real. |
| `storage_guardian.py` (purga FIFO, umbrales 80%/95%) | ✅ COMPLETADO | `core/storage_guardian.py` — monitoreo por base SQLite individual, bases `COUNTER` protegidas de purga automática. 41 tests, 98% coverage real. |
| Tests E2E browser↔backend (omisión O#8) | ✅ COMPLETADO | `tests/e2e/session_guard.e2e.test.js` — 18 tests contra servidor HTTP real, validado en Node 18.19.1 real. Corrección de alcance: `session_guard.js` no implementa `.vtrc` (v0.1.0, anterior a la fase cripto). Tres hallazgos reales documentados: polyfill Web Crypto Node<19, clave AES-GCM no exportable entre instancias, colisión de `Date.now()` en orden FIFO. |
| **Site survey RF (≥2 ubicaciones reales)** | 🟡 **PROTOCOLO LISTO — PRIORIDAD MÁXIMA** | `docs/VTR-SURVEY-001.md` — protocolo de medición completo (RSSI/SNR/PER con los parámetros reales de `rf_config.yaml`: 915MHz/14dBm/SF9/BW125). Hardware (2× Heltec) ya disponible. Ejecución planeada para la siguiente sesión activa. |



## 1. Alcance del proyecto

VTR Continuity es la capa de continuidad de comunicación para entornos
OT/ICS-SCADA bajo condiciones adversas (jamming, pérdida de conectividad,
infraestructura industrial hostil). La v0.5.0 introduce el **Fallback Tier 2
RF**: transporte LoRa 915 MHz, BLE Mesh de corto alcance, DTN Bundle Protocol
(RFC 9171), y Sneakernet `.vtrc` como respaldo extremo.

Esta fase de trabajo cubre específicamente la **capa criptográfica** que
sostiene todo lo anterior: derivación de llaves, firma de bundles, PKI de dos
niveles, y la jerarquía de excepciones que materializa la validación
defensiva exigida por las reglas del proyecto.

---

## 2. Estructura de archivos del proyecto

```
vtr-continuity/
├── HANDOFF.md                          # Contexto técnico completo
├── README.md                           # Este archivo
├── docs/
│   ├── ROADMAP-v0.5.0.md              # Plan en 5 épicas con prioridades
│   ├── DECISIONS-v0.5.0.md            # Pro/cons de cada decisión técnica
│   ├── VTR-CRYPTO-001.md              # ✅ 4 reglas cripto + librerías verificadas
│   ├── VTR-PKI-001.md                 # ✅ PKI dos niveles + custodia SSS 3-de-5
│   ├── DOD-v0.5.0.md                  # ✅ Definition of Done — propuesta #10
│   ├── VTR-ARCH-DECISIONS-001.md      # ✅ Q-01/Q-02/Q-03 — decisiones documentadas
│   └── VTR-SURVEY-001.md              # 🟡 Protocolo site survey RF — listo, sin ejecutar
├── crypto_layer/
│   ├── errors.py                      # ✅ 21 excepciones, 5 categorías
│   ├── __init__.py                    # ✅ API pública — CryptoLayer, CryptoConfig
│   ├── argon2_derive.py               # ✅ Profiles embedded/desktop/hardened, lanes=1
│   ├── hkdf_expand.py                 # ✅ RFC 5869 HKDF-Expand, validado con vectores oficiales
│   ├── ed25519_sign.py                # ✅ RFC 8032 Ed25519, validado con vectores oficiales
│   ├── rf_config_loader.py            # ✅ Loader que valida rf_config.yaml -> CryptoConfig
│   └── vtrc_bundle.py                 # ✅ Formato .vtrc — implementa Q-02 (counter en header)
├── core/
│   └── storage_guardian.py            # ✅ Purga FIFO por base SQLite, protege bases COUNTER
├── config/
│   └── rf_config.yaml                 # ✅ Sección crypto: + rf: + storage: + dtn:
├── requirements-crypto.txt            # ✅ Dependencias crypto_layer/ — fuente única para el CI
└── specs/
    └── PROPOSALS-10.md                # Especificación de las 10 propuestas
```

---

## 3. Decisiones técnicas aprobadas

| # | Decisión | Elegido | Por qué |
|---|---|---|---|
| 1 | Modos de derivación de clave | **1B** — `derive_device_key` + `derive_operator_key` separados | Capability separation + disponibilidad del proxy DMZ |
| 2 | Profile Argon2id | **2D** con default `desktop` (64 MiB, 3 iteraciones) + derivación async | Cumple OWASP 2024 sin bloquear el boot |
| 3 | Generación de `device_secret` | **3A** — bench air-gapped (3C diferido a v0.6) | Auditable y manejable a la escala actual del proyecto |
| 4 | Firma de provisioning | **4C** — CA de dos niveles, root offline + intermediate online | Trust anchor completo sin requerir HSM en v0.5.0 |
| 5 | Custodia de la CA root | **Shamir's Secret Sharing 3-de-5** (PyCryptodome), adelantado desde v0.6 | Elimina punto único de fallo ante pérdida total del bench físico |

Ver `docs/DECISIONS-v0.5.0.md` para el análisis completo de pros/contras de
cada opción evaluada.

---

## 4. Las 4 reglas criptográficas permanentes (VTR-CRYPTO-001)

- **VTR-CRYPTO-001:** nunca SHA-256 puro sobre secretos de baja entropía.
  Argon2id para derivación desde passphrase/hardware ID; HKDF-SHA256 para
  expansión de subclaves; Ed25519 para integridad de bundles.
- **VTR-CRYPTO-002:** el hardware ID (público, extraíble) nunca es salt
  criptográfico. El salt real es el `device_secret` (32 bytes aleatorios,
  partición read-only firmada por CA). **Estado: diseño pendiente, no
  implementado** — ningún código de producción debe asumir su existencia.
- **VTR-CRYPTO-003:** validación defensiva antes de cualquier operación
  criptográfica. Ningún input `None`, vacío, de longitud incorrecta, o de
  tipo inesperado llega a la librería subyacente sin pasar primero por una
  excepción específica del dominio (ver `crypto_layer/errors.py`).
- **VTR-CRYPTO-004:** todo nodo Heltec WiFi LoRa 32 V3 debe salir del bench
  con Secure Boot V2 + Flash Encryption (modo Release) + hardening de eFuse
  (JTAG/USB-OTG/descarga manual deshabilitados) antes de desplegarse en
  campo. Verificado contra documentación oficial de Espressif — el
  ESP32-S3 soporta esto nativamente, sin hardware adicional.

**Librerías fijadas, con justificación basada en CVEs verificados:**

| Primitiva | Librería | Versión mínima |
|---|---|---|
| Ed25519, XChaCha20-Poly1305 | PyNaCl (libsodium) | ≥1.6.2 (post CVE-2025-69277) |
| Argon2id, HKDF-SHA256 | cryptography (pyca) | ≥45.0 (post CVE-2026-26007) |
| Construcción/firma X.509 (CA) | cryptography (pyca) | ≥45.0 |
| Shamir's Secret Sharing | PyCryptodome | ≥3.20 |

Revisión de CVEs de estas librerías cada trimestre natural; parche crítico
fuera de ciclo en ≤72 horas.

---

## 5. Esquema PKI (VTR-PKI-001)

```
VTR-Root-CA (Ed25519, 10 años, offline)
  └── VTR-Provisioning-Intermediate (Ed25519, 2 años, online en bench)
         ├── device-001.vtr.local (18 meses)
         ├── device-002.vtr.local (18 meses)
         └── ...
```

**Custodia de la CA root — Shamir's Secret Sharing 3-de-5:**

El esquema matemático de Shamir es sólido; las implementaciones rotas en
producción (caso documentado: backups fragmentados de una wallet de
criptomonedas que usó hashing determinista en vez de un generador de
números aleatorios real para los coeficientes del polinomio, permitiendo
reconstrucción con solo 2 partes sin importar el umbral configurado) fallan
en la generación de aleatoriedad o en la falta de validación de integridad,
no en la teoría. El diseño aplicado aquí incluye 4 capas de mitigación
explícitas:

1. **Verificación de RNG** — test que confirma que dos fragmentaciones
   independientes del mismo secreto producen partes distintas.
2. **HMAC de integridad** — calculado sobre el secreto original antes de
   fragmentar, verificado tras cada reconstrucción; rechaza la
   reconstrucción si no coincide.
3. **Umbral estricto 3-de-5** — sin reconstrucción parcial con menos partes.
4. **Custodia distribuida** — sin concentración geográfica de las 5 partes.

**Estado de la distribución de custodios:** la parte 1 vive junto al bench
físico (caja fuerte). Las partes 2, 3, 4 y 5 — ubicación secundaria, persona
de confianza designada, backup fuera del sitio principal, y reserva de
emergencia — son **pendiente operativo**, sujetas a decisión y logística
propias del despliegue, no resueltas por este documento.

El procedimiento de recuperación ante pérdida total del bench está anclado a
NIST SP 800-57 (gestión de ciclo de vida de llaves criptográficas) e
ISO/IEC 27037 (cadena de custodia de evidencia digital).

---

## 6. Jerarquía de excepciones (`crypto_layer/errors.py`)

21 excepciones en 5 categorías, todas derivadas de `CryptoError`:

| Categoría | Cubre |
|---|---|
| `ConfigError` | Profile inválido, campos de configuración faltantes |
| `InputValidationError` | Passphrase, hardware ID, device_secret, longitud de llave, nonce — validados antes de tocar la librería subyacente |
| `CryptoOperationError` | Fallos durante la derivación, verificación de firma, o integridad de bundle |
| `ProvisioningError` | Emisión rutinaria de certificado de dispositivo |
| `CustodyError` | Reconstrucción de la CA root vía SSS — categoría separada de `ProvisioningError` porque son superficies de riesgo distintas: provisioning es operación de alto volumen y bajo riesgo individual, mientras que reconstruir la llave raíz de toda la flota es un evento de emergencia de bajo volumen y alto riesgo |

---

## 7. Orden de generación de las propuestas — criterio aplicado

> El detalle completo de las 10 propuestas y su estado vive en la
> **sección 0** de este documento, sincronizada con lo que realmente
> existe en el repositorio. Esta sección documenta solo el *criterio* de
> orden, no repite la tabla.

El orden de generación sigue un criterio explícito: se prioriza lo que
pueda refinar o modificar cualquier fase previa y reduzca el riesgo del
conjunto — por eso las reglas (#1) y el esquema PKI (#2) preceden a
cualquier código, y la jerarquía de excepciones (#3) precede a la API
pública (#4) que la consume. Cada propuesta posterior se validó contra
las anteriores antes de cerrarse — no se generó código aislado sin probar
su integración con lo ya aprobado.

---

## 8. Pendientes explícitos — no resueltos por diseño, no por omisión

- `device_secret` (32 bytes aleatorios) y su partición read-only firmada por
  CA: **diseño pendiente**, no implementado. Ningún código de producción
  debe asumir su disponibilidad.
- Custodios de las partes SSS 2, 3, 4 y 5 de la CA root: **pendiente
  operativo**, depende de logística y decisiones propias del despliegue.
- Procedimiento detallado paso a paso de la ceremonia de firma de la CA con
  comandos exactos para el bench físico: queda para el SOP de provisioning
  (Épica C).
- Mitigación de ataques de inyección de fallos (fault injection) contra
  Secure Boot del Heltec: fuera de alcance de v0.5.0, riesgo aceptado y
  documentado, no una omisión silenciosa.

---

## 9. Empaquetar el estado actual para llevarlo a otro entorno

```bash
# Desde la raíz del repo vtr-continuity
git pull
mkdir -p ~/vtr_handoff_$(date +%Y%m%d)
cp -r docs/ specs/ crypto_layer/ config/ HANDOFF.md README.md ~/vtr_handoff_$(date +%Y%m%d)/
cd ~ && tar czf vtr_handoff_$(date +%Y%m%d).tar.gz vtr_handoff_$(date +%Y%m%d)/
```

> **Nota operativa:** al copiar archivos individuales descargados hacia el
> repo, verificar siempre la ruta de destino completa (`docs/archivo.md`,
> no solo `archivo.md`) antes de `cp`. Un archivo copiado a la raíz del
> repo por error queda fácilmente sin detectar en `git status` si se hace
> `git add .` sin revisar la lista de archivos nuevos primero. El
> `.tar.gz` de empaquetado nunca debe copiarse hacia el repo — está
> bloqueado explícitamente en `.gitignore` (`*.tar.gz`) precisamente para
> evitar que quede versionado por accidente.

---

## 10. Incidente post-cierre — `errors.py` ausente de GitHub (corregido)

La propuesta #3 (`crypto_layer/errors.py`) estuvo marcada ✅ completada
desde el cierre de la fase cripto, pero el archivo **nunca llegó a
GitHub** — quedó solo en disco local, sin pasar nunca por `git add`. El
repositorio remoto tenía `crypto_layer/__init__.py` y
`crypto_layer/ed25519_sign.py` importando de un módulo que no existía en
ningún commit; un clone limpio confirmó `ModuleNotFoundError` al intentar
`import crypto_layer`.

Se encontró al intentar reusar las excepciones reales para el módulo de
bundle `.vtrc` (siguiente ítem del checklist post-#10) — no por una
auditoría dedicada. Se localizó en disco local (dos copias idénticas
confirmadas por `diff`, 21 clases verificadas), se corrigió en un commit
dedicado, y se reconfirmó la suite completa (68 passed / 2 skipped,
idéntico a lo ya reportado en la propuesta #9).

Detalle completo del incidente, causa raíz, y la práctica de verificación
adoptada a partir de este punto (clone limpio + import real antes de
declarar cualquier módulo completado) en `docs/DOD-v0.5.0.md` §6.

Esta nota operativa de la sección anterior (§9) sobre archivos copiados
por error a la ruta incorrecta ya advertía exactamente este tipo de
riesgo — este incidente es la confirmación real de que el riesgo no era
hipotético.

---

## 11. Reparación del CI — `tests/` nunca se ejecutaba en GitHub Actions

`.github/workflows/ci.yml` ejecutaba `pytest server/tests/ core/tests/
rpi/tests/` — la carpeta `tests/` en la raíz, con los 170 tests de toda
la fase criptográfica, nunca estuvo incluida. Verificado en venv aislado:
el CI tampoco habría podido correrlos sin fallar, porque
`PyYAML` nunca estaba en el `pip install` inline y
`rf_config_loader.py` lo necesita.

Corregido: nuevo `requirements-crypto.txt` (fuente única de las
dependencias de `crypto_layer/` + `core/storage_guardian.py`) y
`.github/workflows/ci.yml` actualizado con el paso faltante + gate de
coverage mínimo 90%. Validado de extremo a extremo en venv aislado antes
de subir: 481 + 168 tests pasando, 96.24% coverage agregado.

Detalle completo, incluyendo la nota honesta sobre coverage por módulo
individual vs. agregado, en `docs/DOD-v0.5.0.md` §7.
