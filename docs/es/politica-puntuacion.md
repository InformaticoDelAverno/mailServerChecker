# Manual de política — puntuación, notas y topes

Volver al [manual](README.md) · relacionado:
[cómo se calcula la nota](como-se-calcula-la-nota.md) (la versión corta) ·
[algoritmos](politica-algoritmos.md) ·
[configuración sugerida](politica-configuracion.md) ·
[English](../en/politica-puntuacion.md).

Esta página es la referencia completa de **qué nota saca un servicio de correo y por
qué**: de qué se parte, qué resta y cuánto, los topes, el veredicto, qué hace que algo
sea «inseguro» y cómo se resumen las notas de muchos servicios y dominios. Todo lo que
sigue es lo que hacen hoy [`assessment.py`](../../mail_server_checker/assessment.py) y
el bloque `scoring` de
[`data/algorithms.json`](../../mail_server_checker/data/algorithms.json); los números de
los ejemplos los calcula el propio motor, y una prueba
(`tests/test_documentation_matches_the_policy.py`) comprueba que siguen saliendo.

---

## Qué tiene nota y qué no

- **Tiene nota cada servicio**: un host en un puerto (`mx1.example.com:25`,
  `mail.example.com:993`…). Un dominio con dos MX en el 25 y un servidor de envío en el
  587 son **tres** notas.
- **El dominio no tiene nota propia.** SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, DNSSEC,
  los MX y el resto de la capa DNS se informan como **hallazgos** con su gravedad
  (`DMARC-NONE`, `SPF-SOFTFAIL`, `MTASTS-MISSING`…), no como puntos. Del dominio se da
  un **veredicto agregado** (el peor de sus servicios y de sus propios hallazgos; ver más
  abajo).
- **No restan puntos**: los hallazgos (falta de `TLS_FALLBACK_SCSV`, autenticación en
  claro antes de STARTTLS, certificado que caduca pronto…), la fuerza en bits ni la
  conformidad con normativas. Se informan y cuentan en `--fail-on`, `--fail-on-insecure` y
  `--require-profile`, pero la puntuación sale **solo** de las clases de algoritmos y del
  certificado.
- **Las vulnerabilidades establecidas sí topan la nota** (pasivas, confirmadas con
  `--active` o por una versión cuya revisión de paquete se comprobó): una **crítica** la
  deja en **F** (inseguro) y una **alta** en **C** como mucho, con veredicto no mejor que
  «débil». Las **sin determinar** (la versión del saludo está en el rango afectado pero no
  se puede saber si el paquete lleva el arreglo) y las que afectan al **cliente** o a un
  **atacante local** se listan con su aviso y no cuentan.

---

## El cálculo, en orden

1. **¿Hay TLS?** Si el servicio no llegó a negociar TLS, no hay nada que pesar:
   - responde pero **no ofrece STARTTLS** (ni es TLS implícito): **F**, veredicto
     **inseguro**, hallazgo `NO-STARTTLS`;
   - anuncia STARTTLS pero **lo rechaza** al pedirlo: **F**, **inseguro**,
     `STARTTLS-BROKEN`;
   - **no responde**: sin nota, veredicto **error** (es un servicio inalcanzable);
   - responde y acepta STARTTLS pero no se pudo establecer ninguna versión: sin nota,
     veredicto **desconocido**.

   Sin STARTTLS (o con STARTTLS roto) la puntuación es **0**: cuenta como 0 en la media
   del parque. Los otros dos casos no tienen puntuación ni entran en la media.
2. **Clasificar lo que ofrece** en cinco clases —protocolo, suite de cifrado, grupo,
   firma y certificado— y cada elemento en una categoría (tabla abajo).
3. **Cada clase vale la puntuación de su peor elemento.** Un atacante negocia lo peor
   que se le permita: ofrecer TLS 1.3 *y* TLS 1.0 deja la clase protocolo en «débil».
4. **Media ponderada** de las clases que puntúan, con los pesos de `class_weights`,
   **redondeada al entero** más cercano: es la *puntuación base* (0–100).
5. **De la puntuación a la letra** con la escala `grades`: la primera cuya `min` se
   alcanza, de arriba abajo.
6. **Topes**: cada condición de `grade_caps` que se cumple pone un techo; la letra final
   es la **peor** entre la de la escala y la de cada tope. Un tope solo baja la nota,
   nunca la sube. La **puntuación final** es la base limitada al techo de la letra final
   (una F no puede quedarse en 80: queda en 49 como mucho), y es la que entra en la media.
7. **Veredicto**: la peor categoría entre todas las clases. Y tres reglas más: **una F es
   siempre «inseguro»**, aunque ninguna clase lo sea (por ejemplo, un certificado no
   válido topa en F con su clase solo en «débil»); una vulnerabilidad **alta** establecida
   lo deja como mucho en «débil»; y un **escaneo incompleto** (una sonda que siguió
   fallando por la red) lo deja como mucho en «desconocido», con el hallazgo
   `SCAN-INCOMPLETE` que dice qué no se midió.

---

## Las categorías y sus puntos

| Categoría | Puntos | Qué significa |
|---|---|---|
| Recomendado (`recommended`) | 100 | La opción moderna y correcta. |
| Aceptable (`acceptable`) | 80 | Válido, sin ser lo mejor (TLS 1.2, `rsa_pkcs1_sha256`, CBC). |
| Débil (`weak`) | 40 | Desaconsejado; se ataca con esfuerzo (TLS 1.0/1.1, 3DES, SHA-1 en una suite). |
| Inseguro (`insecure`) | 0 | Roto; no debe ofrecerse (SSL 2/3, RC4, NULL, EXPORT, firmas SHA-1). |
| Desconocido (`unknown`) | — (pesa 40) | Lo que la política no reconoce **pesa como débil** y da el hallazgo `<clase>-unknown`: lo no clasificado nunca se da por bueno. |
| Informativo | — | **No puntúa.** |

Una clase cuyos elementos son todos informativos (o que no tiene ninguno, por ejemplo
porque no se pudieron enumerar los grupos) **no puntúa y sale de la media**: no regala
100 ni resta 0. Si ninguna clase puntúa, la base es 0.

Cómo se clasifica cada versión, suite, grupo y firma está en
[`politica-algoritmos.md`](politica-algoritmos.md). Una suite se juzga por la **peor de
sus etiquetas** (`aead`, `cbc`, `sha1`, `3des`, `rc4`…).

### El certificado

El certificado hoja es un solo elemento cuya categoría es la **peor** de sus defectos;
sin defectos, **recomendado**:

| Defecto | Categoría |
|---|---|
| Clave RSA (o RSA-PSS) de menos de 2048 bits | inseguro |
| Clave EC de menos de 224 bits | inseguro |
| Clave EC de 224 bits (P-224) | débil |
| Clave DSA (de cualquier tamaño) | inseguro |
| Tipo o tamaño de clave no reconocido | débil |
| Firmado con SHA-1, MD5, MD4 o MD2 (también RSASSA-PSS con SHA-1) | inseguro |
| Algoritmo de firma no reconocido | débil |
| Tiene *Extended Key Usage* y no incluye `serverAuth` | débil |
| Tiene *Key Usage* sin `digitalSignature` y el servicio negocia TLS 1.3 o suites ECDHE/DHE, que firman el apretón con la clave (RFC 8446 §4.4.2.2); o sin `keyEncipherment` y el servicio solo tiene transporte de clave RSA (`TLS_RSA_WITH_*`, RFC 5246 §7.4.2) | débil |
| La hoja es una CA (`CA:TRUE`) | débil |
| El nombre no cuadra con el host | débil |
| Autofirmado | débil |
| La cadena no llega a una raíz de confianza (un autofirmado que no está en el almacén incluido) | débil |
| La cadena usa una firma que la herramienta no puede verificar | débil |
| Un intermedio con una clave o una firma de las de arriba | la de ese defecto |
| Clave vulnerable a ROCA | inseguro |
| Revocado (OCSP o CRL autenticados, consultados o grapados), la hoja o un intermedio de la cadena enviada (`CERT-REVOKED`, alto, y tope de certificado inválido) | inseguro |
| Una firma de la cadena presentada no verifica con la clave del siguiente certificado, con o sin almacén de confianza (`CERT-BAD-SIGNATURE`, alto, y tope de certificado inválido) | inseguro |
| Caducado o todavía no válido | inseguro |
| No se pudo leer (la cadena que presentó el servidor no se analiza: `CERT-UNREADABLE`, alto, y tope de certificado inválido) | inseguro |

Los umbrales de clave y firma son los de NIST SP 800-131A Rev. 2 (tablas 2 y 8): por
debajo de 112 bits, o con SHA-1, una firma no se admite. Sin certificado (no se obtuvo) la
clase no puntúa. Con `--no-trust` la confianza no se evalúa, así que «la cadena no llega a
una raíz» no aplica (el informe lo avisa).

**DANE en el puerto 25.** Si un registro TLSA validado por DNSSEC casa con la cadena, lo
que DANE sustituye deja de contar: con **DANE-EE (3)** el emisor autentica la clave y no
mira nombre, fechas ni cadena (RFC 7671 §5.1, RFC 7672 §3.1.1), así que no se aplican el
nombre, el autofirmado, la raíz de confianza ni la caducidad; con **DANE-TA (2)** solo deja
de contar la raíz de confianza (el nombre sí se comprueba, RFC 7672 §3.1.2). La clave, la
firma, ROCA y la revocación de la hoja cuentan siempre; la de un intermedio, salvo con
DANE-EE, que no usa cadena.

---

**Qué certificado.** Un servidor puede tener un certificado por familia de clave
(Postfix `smtpd_tls_eccert_file` junto a `smtpd_tls_cert_file`, Dovecot `ssl_alt_cert`) y
da a cada cliente el que su oferta permite: a un cliente que solo puede usar RSA, el RSA,
aunque sea de 1024 bits. Por eso se piden todos: en TLS 1.3 ofreciendo cada familia de
esquemas de firma por separado (ECDSA, EdDSA, RSA-PSS, ML-DSA) y en TLS 1.2 cada familia de
suites (`_ECDSA_`, `_RSA_`, `_DSS_`: un Postfix con `smtpd_tls_dcert_file` sirve una hoja DSA
a los clientes DHE-DSS). Se juzga cada cadena distinta, con su DANE, y la que puntúa —en
la clase certificado, en los topes y en DANE— es la **peor**: primero la que no autentica
al servidor (el tope «certificado inválido»), luego la de peor categoría. Las demás se
nombran en el hallazgo informativo `CERT-OTHER-CHAINS`, y lo que no cambia la nota se dice
también de ellas: una que caduca pronto (`CERT-OTHER-EXPIRING-SOON`) o un intermedio débil. Si
alguna no casa con los TLSA, el DANE del servicio es el de esa: un emisor DANE que negocie esa
familia no entregaría.

## Los pesos

| Clase | Peso |
|---|---|
| Protocolo | 3 |
| Suite de cifrado | 3 |
| Certificado | 3 |
| Grupo | 2 |
| Firma | 1 |

No tienen que sumar nada: la media se divide entre la suma de los pesos **de las clases
que puntúan**. Con las cinco, el denominador es 12.

---

## La escala de notas

| Nota | Puntuación base mínima |
|---|---|
| A+ | 95 |
| A | 90 |
| B | 80 |
| C | 70 |
| D | 60 |
| E | 50 |
| F | 0 |

---

## Los topes

| Condición (`grade_caps`) | Se cumple cuando | Techo |
|---|---|---|
| `any_insecure_offered` | cualquier elemento de cualquier clase (o el certificado) es **inseguro** | F |
| `sslv2_supported` | acepta SSL 2.0 | F |
| `sslv3_supported` | acepta SSL 3.0 | F |
| `no_tls12_or_higher` | no acepta ni TLS 1.2 ni TLS 1.3 | F |
| `weak_protocol_supported` | acepta TLS 1.0 o TLS 1.1 | C |
| `certificate_invalid` | el certificado no autentica al servidor: el nombre no cuadra, está caducado, aún no es válido o revocado, la cadena no llega a una raíz de confianza (un autofirmado que no está en el almacén incluido), su *Extended Key Usage* no permite `serverAuth`, o su *Key Usage* no deja hacer el apretón que sirve | F |
| `self_signed` | la hoja es autofirmada | C |
| `any_critical_vulnerability` | una vulnerabilidad **crítica** establecida contra el servicio (no las sin determinar, ni las de cliente o local) | F |
| `any_high_vulnerability` | una vulnerabilidad **alta** (o crítica) establecida contra el servicio | C |

Se aplican **todos** los que se cumplen y gana el más severo. Un autofirmado sin raíz de
confianza cumple `self_signed` (C) y `certificate_invalid` (F): queda en F. Sin STARTTLS,
la F no viene de un tope sino del paso 1.

Los techos y las condiciones se editan en `grade_caps`; una condición que no esté en el
fichero no se aplica.

---

## El veredicto, y qué hace «inseguro» un servicio

| Veredicto | Cuándo |
|---|---|
| **seguro** | la peor categoría de todas las clases es «recomendado» |
| **aceptable** | la peor es «aceptable» |
| **débil** | la peor es «débil»; **o** hay una vulnerabilidad alta establecida |
| **inseguro** | la peor es «inseguro»; **o** la nota final es F; **o** no ofrece STARTTLS; **o** lo anuncia y lo rechaza |
| **desconocido** | respondió pero no hay nada clasificado que juzgar; **o** el escaneo quedó incompleto y lo medido no era peor |
| **error** | no respondió |

«Inseguro» es la señal que mira `--fail-on-insecure` (código 1) y la que
`--fail-on-regression` cuenta como regresión cuando aparece en un servicio nuevo. La
letra y el veredicto se leen juntos: una B «débil» es una media buena con algo débil en
la mesa que no llega a topar.

---

## Ejemplos trabajados

Todos con el `algorithms.json` incluido. Los números los calcula el motor.

**1. Moderno, con TLS 1.2 y una firma PKCS#1 — A, aceptable.** TLS 1.3 y 1.2;
`TLS_AES_128_GCM_SHA256` y `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`; `x25519`;
`rsa_pss_rsae_sha256` y `rsa_pkcs1_sha256`; certificado RSA 2048 válido y de confianza.

| Clase | Peor elemento | Puntos | Peso |
|---|---|---|---|
| Protocolo | TLS 1.2 (aceptable) | 80 | 3 |
| Cifrado | recomendado | 100 | 3 |
| Grupo | recomendado | 100 | 2 |
| Firma | `rsa_pkcs1_sha256` (aceptable) | 80 | 1 |
| Certificado | recomendado | 100 | 3 |

(80·3 + 100·3 + 100·2 + 80·1 + 100·3) / 12 = 1120 / 12 = 93,3 → **93** → **A**. Ningún
tope. Veredicto **aceptable** (la peor categoría).

**2. Lo mismo, más TLS 1.0 y una suite CBC con SHA-1 — D, débil.** Se añade TLS 1.0 y
`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (etiquetas `cbc` y `sha1`: débil).
Protocolo 40, cifrado 40, grupo 100, firma 80, certificado 100:
(40·3 + 40·3 + 100·2 + 80·1 + 100·3) / 12 = 820 / 12 = 68,3 → **68** → **D**. Se cumple
`weak_protocol_supported` (techo C), pero D ya es peor que C: queda **D**. Veredicto
**débil**.

**3. Criptografía impecable, certificado autofirmado — F, inseguro.** Solo TLS 1.3,
suites AEAD, `x25519`, `rsa_pss_rsae_sha256`; la hoja es autofirmada y no llega a una raíz
de confianza (clase certificado: débil, 40).
(100·3 + 100·3 + 100·2 + 100·1 + 40·3) / 12 = 1020 / 12 = **85** → **B** por la escala;
topes `self_signed` (C) y `certificate_invalid` (F): **F**, con puntuación final 49 (el
techo de la F). Ninguna clase es insegura, pero una F es siempre **inseguro**.

**4. TLS 1.3, ECDSA y certificado de confianza — A+, seguro.** Todo recomendado: 100 →
**A+**, veredicto **seguro**.

**5. Sin STARTTLS — F, inseguro, 0.** El servidor responde en el 25 y no anuncia
STARTTLS: **F**, **inseguro**, `NO-STARTTLS`, y puntuación 0, que cuenta en la media.

---

## Lo que se mide, y lo que no se pudo medir

La nota solo juzga lo medido, y nada que no se midiera puede subirla:

- **Grupos y firmas de TLS 1.2.** Se piden siempre que el servicio ofrece TLS 1.2, también
  si ofrece TLS 1.3: TLS 1.3 nunca firma con PKCS#1 v1.5 ni con SHA-1 (RFC 8446 §4.2.3) y
  no usa las curvas anteriores a P-256, así que un servidor que habla las dos sigue
  firmando con SHA-1 para un cliente TLS 1.2. Lo que dicen las dos versiones se une en las
  clases grupo y firma. Las firmas salen del ServerKeyExchange de ECDHE y, si el servidor no
  tiene ninguna curva que la herramienta conozca (solo DHE, o curvas fuera de su lista), del de
  DHE, que va firmado igual (RFC 5246 §7.4.3). Si aun así un TLS 1.2 con intercambio firmado
  (ECDHE o DHE con certificado) no deja medir ninguna firma, `signatures` queda **sin medir** y
  el escaneo sale incompleto: la clase firma nunca desaparece de la nota en silencio.
- **Firmas de TLS 1.2: lo que elige y lo que solo da a petición.** En TLS 1.2 el servidor firma
  con lo que el cliente pone en su lista. Cada esquema se pregunta solo (la lista completa de lo
  que acepta sale en el informe), y además se le hace una pregunta con la oferta de un cliente
  actual, en su orden: ECDSA, luego RSA-PSS, luego PKCS#1 v1.5, todos con SHA-2, y SHA-1 al
  final. Lo que elige ahí puntúa como siempre. Un PKCS#1 v1.5 con SHA-2 que solo usa si el
  cliente no ofrece nada mejor se lista, pero **no puntúa**: no es su preferencia, y PKCS#1 con
  SHA-2 no está roto. Con SHA-1: si ante esa oferta **elige SHA-1**, es su preferencia y
  es insegura: firma insegura (0) y tope F. Lo mismo si, ofreciéndole cada esquema SHA-2 que
  acepta junto al SHA-1 de su familia (SHA-2 primero, como un cliente sin RSA-PSS: OpenSSL
  1.0.2, un Java antiguo), elige SHA-1 alguna vez: un servidor que ordena las firmas por su
  preferencia puede dar RSA-PSS a la oferta habitual y SHA-1 a ese cliente. Si ante todas esas
  ofertas firma con SHA-2 y **solo firma con SHA-1 cuando el cliente no ofrece otra cosa** —lo que permite RFC 5246 §7.4.1.4.1 y trae
  OpenSSL por defecto—, la firma SHA-1 se lista pero **no puntúa** y sale el hallazgo
  `signature-sha1-on-request` (gravedad baja, sin tope): acepta firmar con SHA-1 si el cliente
  solo ofrece SHA-1; un cliente moderno nunca lo pide, pero quitarlo cierra la puerta a ataques
  de colisión en la transcripción (SLOTH). Un informe de una versión anterior, que no trae esa
  respuesta, sigue juzgando la SHA-1 como ofrecida (insegura).
- **Una consulta sin respuesta nunca es «no existe».** Un TLSA o un CAA que no contestan
  (SERVFAIL, REFUSED, un plazo) dan `DANE-LOOKUP-FAILED` o `CAA-LOOKUP-FAILED` y dejan `dane` o
  `caa` sin medir; un TLSA cuyo DNSSEC no se pudo validar es `DANE-UNVERIFIED`. En ninguno de los
  casos se afirma «sin DANE»: la señalización TLS de un perfil queda sin evaluar y
  STARTTLS-STRIPPABLE solo se confirma con la ausencia de DANE y de MTA-STS en `enforce`
  demostrada (una política en `enforce` cuyo certificado no se comprobó, o cuya descarga o
  certificado no contestaron, no lo es). Lo mismo en
  el dominio: un `include`/`redirect` de SPF, el aprovisionamiento de clientes (autoconfig,
  Autodiscover) o las comprobaciones del dominio sin respuesta se dicen
  (`DNS-LOOKUP-FAILED`, `PROVISIONING-LOOKUP-FAILED`, `DOMAIN-LOOKUP-FAILED`), el objetivo sale
  incompleto (salida 3) y su veredicto es, como mucho, «desconocido». La tabla completa de puntos
  de consulta está en [desarrollo](desarrollo.md).
- **El primo DHE** se pide dos veces, ofreciendo los grupos de RFC 7919 y sin ellos: un
  servidor que los negocia (GnuTLS) da ffdhe2048 a quien los ofrece y el primo configurado
  —quizá de 1024 bits— a quien no, que es el caso de Logjam. Puntúa el menor.
- **Una sonda que corta la red** (no se pudo conectar, un *reset*, un plazo, un 421 de un
  limitador) **nunca** se lee como «no lo ofrece»: se repite tras una pausa (0,5, 1,5 y
  3 s; una sola vez antes de que el servicio haya contestado nada, y ninguna tras tres
  sondas seguidas perdidas) y, si sigue fallando, lo que medía queda **sin medir**: el
  servicio sale incompleto (`SCAN-INCOMPLETE`), su veredicto como mucho «desconocido» y su
  nota como techo (`≤A`). Un *reset* es un corte, se repita o no,
  salvo en las sondas de versión y de suites de cifrado: ahí hay pilas que rechazan reseteando
  (OpenSSL 1.0.2 resetea un ClientHello de SSL 2.0 que no habla; Schannel, una versión
  desactivada). En esas, y en la conexión que el servidor **cierra** ordenadamente tras el
  ClientHello sin un solo byte, el caso es ambiguo. En las demás (curvas, firmas, el primo DHE,
  el certificado, las características) toda pila rechaza con una alerta, así que un *reset* deja
  la sonda sin medir. Tras un reintento se hace la **pregunta de control**, un
  ClientHello que el servicio ya aceptó: si la contesta, el cierre era su negativa a esa
  sonda; si no, la sonda se perdió.
- **Los plazos cuentan la espera al servidor**, no el reloj de pared: cada conexión puede
  esperar en total `max(30, 4 × timeout)` segundos, cada servicio `max(600, 100 × timeout)`
  y la búsqueda MX, el descubrimiento SRV y las comprobaciones del dominio
  `max(300, 50 × timeout)` cada uno. El trabajo propio de la herramienta (la criptografía,
  una máquina cargada) no los gasta; un servidor que gotea, sí.
- **Los mecanismos SASL dentro de TLS** que no se pudieron leer se dicen, con el motivo
  (`handshake`, `refused`, `network`); con `network` el servicio sale además incompleto.

## De muchos servicios a un resumen

**Por dominio.** Un dominio reúne los servicios de sus MX (en los puertos pedidos con
`-p`, el 25 si no) y los que anuncia por SRV (envío, IMAP, POP3). Cada uno conserva su
nota. El **veredicto del dominio** (`verdict` de cada objetivo en el JSON, y la línea
«Veredicto» del texto y del HTML) es el **peor** veredicto de sus servicios, en este
orden de menos a más grave: seguro, aceptable, desconocido, error, débil, inseguro; y un
hallazgo **alto o crítico** del propio dominio (un SPF que deja enviar a cualquiera, un
DNSSEC roto, el aprovisionamiento de clientes en claro…) lo deja en **inseguro**, también
para `--fail-on-insecure`. Un dominio sin servicios es «error» si su consulta DNS falló y
«desconocido» si no (por ejemplo, un MX nulo, que dice que el dominio no recibe correo).

**El resumen de un escaneo** (el que abre cada informe, el `summary` del JSON y las
tarjetas de la web):

- **Puntuación media** (`average_score`): la media de las puntuaciones finales (ya
  limitadas al techo de su nota) de los servicios alcanzables que tienen puntuación, con un
  decimal. Un servicio sin STARTTLS cuenta como 0; los inalcanzables no entran, pero se
  cuentan y se nombran aparte, y tampoco los **incompletos** (`SCAN-INCOMPLETE`: una sonda
  siguió fallando por la red, por ejemplo ante un limitador de conexiones): su nota es un
  techo, lo que ganó la parte medida, y los informes la muestran como `≤A`.
- **Recuentos por veredicto** (`by_verdict`) y **por nota** (`by_grade`, en el JSON);
  «requieren acción» son los débiles, inseguros, desconocidos y con error, para que los
  recuentos sumen todos los servicios.
- **Peor nota** (la tarjeta de la web y el progreso por objetivo): la más baja en la
  escala entre los servicios alcanzables con nota, F incluida.
- **Alcanzables e inalcanzables**: un servicio que no respondió no tiene nota, se cuenta
  aparte y se nombra con el motivo; nunca se presenta como limpio. En la línea de
  órdenes, un escaneo con algún servicio inalcanzable sale con el código **3** si ninguna
  puerta (`--fail-on`, `--fail-on-insecure`, `--require-profile`, regresión) lo hizo
  antes con **1**.

---

## La fuerza en bits

Aparte de la letra, cada servicio lleva su **fuerza de seguridad efectiva** en bits
(NIST SP 800-57): la de su eslabón más débil entre cifrado, grupo, firma y clave del
certificado, con la banda de `security_strength.levels`. **No entra en la nota**; la usan
las normativas que fijan un mínimo (`min_security_strength`).

---

## Cambiar el criterio

Todo lo anterior, salvo la lista de defectos del certificado y los atajos sin TLS, vive
en `scoring` y `categories` de `algorithms.json`:

```json
"categories": {"recommended": {"score": 100}, "acceptable": {"score": 80},
               "weak": {"score": 40}, "insecure": {"score": 0}, ...},
"scoring": {
  "class_weights": {"protocol": 3, "cipher": 3, "certificate": 3, "group": 2, "signature": 1},
  "grades": [{"min": 95, "grade": "A+"}, {"min": 90, "grade": "A"}, {"min": 80, "grade": "B"},
             {"min": 70, "grade": "C"}, {"min": 60, "grade": "D"}, {"min": 50, "grade": "E"},
             {"min": 0, "grade": "F"}],
  "grade_caps": {"any_insecure_offered": "F", "sslv2_supported": "F", "sslv3_supported": "F",
                 "no_tls12_or_higher": "F", "weak_protocol_supported": "C",
                 "certificate_invalid": "F", "self_signed": "C",
                 "any_critical_vulnerability": "F", "any_high_vulnerability": "C"}
}
```

Pasa tu copia con `--config` (o `MAIL_SERVER_CHECKER_CONFIG`; `--show-policy` dice cuál
está en uso). Cambiar pesos, escala o topes cambia **todos** los informes y deja de ser
comparable con un histórico anterior: si llevas `--history`, empieza una serie nueva y
anota por qué. `--reanalyse` vuelve a juzgar informes guardados con la política nueva sin
volver a escanear, que es la forma de ver el efecto antes de adoptarla.
