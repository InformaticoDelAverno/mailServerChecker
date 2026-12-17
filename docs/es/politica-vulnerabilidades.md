# Manual de política — vulnerabilidades

Volver al [manual](README.md) · relacionado:
[algoritmos](politica-algoritmos.md) ·
[cómo se calcula la nota](como-se-calcula-la-nota.md) ·
[English](../en/politica-vulnerabilidades.md).

Una vulnerabilidad conocida se escribe entera como un dato en la lista
`vulnerabilities` de
[`algorithms.json`](../../mail_server_checker/data/algorithms.json). No hace falta
programar: [`vulnerabilities.py`](../../mail_server_checker/vulnerabilities.py) solo
evalúa el árbol de condiciones que ya está en el fichero. Ahí va todo lo que se pueda
detectar **de lo que un servicio ofrece en el cable** y, con reglas de versión, lo que
se deduce **del producto y la versión que anuncia el saludo**.

---

## La forma de una entrada

```json
{
  "id": "SWEET32",
  "name": "Sweet32 (64-bit block cipher)",
  "severity": "medium",
  "description": "Qué pasa y por qué importa, para quien no lo conoce.",
  "remediation": "Qué hacer exactamente. Un mandato, no un consejo.",
  "references": ["CVE-2016-2183"],
  "detection": { "cipher_tag": "3des" }
}
```

| Campo | Obligatorio | Notas |
|---|---|---|
| `id` | **sí** | El título estable en el informe y la clave de traducción. |
| `name` | **sí** | Nombre legible. |
| `severity` | **sí** | `critical`, `high`, `medium`, `low`, `info`. Se valida al cargar. |
| `description` | sí en la práctica | Escríbela para quien la lee a las dos de la mañana. |
| `remediation` | sí en la práctica | Sin esto, es una queja. |
| `references` | sí en la práctica | **Sin referencia es una opinión.** En una regla de versión, el aviso oficial del que sale el rango. |
| `affects` | no | `server` (por defecto), `client` o `local`: de quién es la vulnerabilidad. Solo `server` puede pesar en la nota; las otras dos se listan con un aviso al lado. Se valida al cargar. |
| `detection` | **sí** | La condición. Todo lo demás de este manual. |

---

## La gramática de detección

Una condición es un objeto con **exactamente una** clave. Hay cuatro condiciones que
miran algo (`protocol`, `cipher_tag`, `version`, `needs_config`) y tres que combinan
otras (`all`, `any`, `not`).
[`_validate_detection`](../../mail_server_checker/policy.py) recorre el árbol **al
cargar** la política: un nodo con cero o dos claves, o una combinación mal escrita,
da un error con el id de la vulnerabilidad en vez de una regla que no casa nunca y
nadie nota.

### `protocol` — una versión está admitida

```json
"detection": { "protocol": "ssl2" }
```

Casa si el servicio **admite** esa versión. El identificador es el mismo que en la
clase `protocols` (`ssl2`, `ssl3`, `tls1_0`, `tls1_1`, `tls1_2`, `tls1_3`). Así se
detectan DROWN (`ssl2`) y POODLE (`ssl3`): la presencia de una versión rota es la
vulnerabilidad, y ninguna configuración de suites la arregla.

### `cipher_tag` — una suite ofrecida lleva una etiqueta

```json
"detection": { "cipher_tag": "3des" }
```

Casa si **alguna** de las suites que el servicio ofrece lleva esa etiqueta de
forma. Las etiquetas son las mismas que clasifican las suites, derivadas del nombre
por [`cipher_suite_tags`](../../mail_server_checker/tls/constants.py) —ver
[`politica-algoritmos.md`](politica-algoritmos.md).

> **Detectar por etiqueta es lo que hace que la regla no envejezca.** `{"cipher_tag":
> "cbc"}` sigue valiendo cuando aparezca una suite CBC que hoy no existe; una lista
> de nombres, no. Es también lo que deja la evidencia lista: el informe nombra las
> suites concretas que dispararon el hallazgo.

### `version` — el saludo anuncia una versión afectada

```json
"detection": { "version": {
  "product": "Cyrus IMAP",
  "affected": [ {"introduced": "0", "fixed": "3.8.3"} ],
  "distributions": { "debian11": null, "debian12": "3.6.1-4+deb12u4" }
} }
```

Mira el producto y la versión que el saludo dice
([`parse_greeting`](../../mail_server_checker/software.py) reconoce Exim, Postfix,
Sendmail y Cyrus IMAP cuando el saludo lleva número). `affected` es una lista de
ventanas `[introduced, fixed)` de versiones **de upstream**, comparadas por número
(`4.100` es mayor que `4.99`); `fixed` es la primera versión corregida según el aviso
oficial. `distributions` es opcional: para cada versión de Debian (`debian12`), la
primera versión **del paquete** corregida según el rastreador de seguridad de la
distribución, o `null` si la distribución decidió no corregirla.

Una versión dentro de la ventana **no** basta para decir «afectado»: las distribuciones
retroportan los arreglos sin cambiar el número de upstream. Por eso:

- si el saludo no trae la revisión del paquete (`+deb12u2`…), la coincidencia sale
  **sin determinar** (`undetermined`, necesita `package_revision`);
- si la trae pero esa versión de la distribución no está en `distributions`, sale sin
  determinar (necesita `distribution_data`);
- solo si la trae y la tabla dice que esa revisión es anterior a la corregida (o que no
  hay arreglo), la vulnerabilidad queda **establecida**.

Exim no pone nunca la revisión del paquete en su saludo (aunque diga `Debian` o
`Ubuntu`), así que todas sus reglas salen sin determinar y ninguna lleva tabla por
distribución: no hay un dato del saludo con el que compararla.

### `needs_config` — una condición que solo la configuración muestra

```json
"detection": { "all": [
  { "version": { "product": "Exim", "affected": [ {"introduced": "4.88", "fixed": "4.99.4"} ] } },
  { "needs_config": "SUPPORT_PROXY with a non-empty hosts_proxy" }
] }
```

Una opción de compilación o de configuración que un escaneo por red no puede leer. El
texto es para el lector; la condición nunca casa, y cuando las anteriores de un `all`
sí casaron, convierte la coincidencia en **sin determinar** (necesita `server_config`).
Si el saludo ya dejó la regla sin determinar por la versión, eso es lo que se dice; la
condición de configuración queda escrita en la descripción de la entrada.

### Sin determinar no es ni «afectado» ni «no afectado»

Una coincidencia sin determinar se lista con gravedad informativa, dice cuál sería su
gravedad si aplicara y qué falta para decidirlo, y **no cuenta en la nota**. Callarla
se leería como «comprobado y bien»; contarla sería adivinar.

### `all`, `any`, `not` — para combinar

```json
"detection": {
  "all": [
    { "any": [ {"protocol": "tls1_0"}, {"protocol": "tls1_1"} ] },
    { "cipher_tag": "cbc" }
  ]
}
```

Eso es BEAST de verdad: una versión antigua (**TLS 1.0 o 1.1**) **y** una suite
CBC. `all` casa si todas sus ramas casan; `any`, si alguna; `not`, si su rama no
casa. Se anidan sin límite. La evidencia de un `all`/`any` es la unión de lo que
casó por debajo.

---

## Las entradas que trae

`--list-vulnerabilities` lista las entradas de la política en uso, las que solo
confirman las sondas de `--active` y las de los plugins incluidos.

### Observadas en el cable

Estas se detectan **mirando lo que el servicio ofrece de verdad**: el conjunto de
protocolos admitidos y las etiquetas de cada suite ofrecida. No hay margen de error ni
advertencia de retroportado.

| id | Detección |
|---|---|
| `CVE-2016-0800` — DROWN | `protocol: ssl2` |
| `CVE-2014-3566` — POODLE | `protocol: ssl3` |
| `SWEET32` — bloque de 64 bits | `cipher_tag: 3des` |
| `RC4` — sesgo del *keystream* | `cipher_tag: rc4` |
| `FREAK-LOGJAM` — exportación | `cipher_tag: export` |
| `NULL-CIPHER` — sin cifrado | `cipher_tag: null` |
| `ANON-CIPHER` — sin autenticación | `cipher_tag: anon` |
| `DES` — DES simple | `cipher_tag: des` |
| `CVE-2011-3389` — BEAST | `all[ any[tls1_0, tls1_1], cbc ]` |
| `NO-FORWARD-SECRECY` — sin PFS | `cipher_tag: no-forward-secrecy` |

Es exactamente el mismo catálogo que exhibe la postura **débil** del laboratorio
(un STARTTLS que readmite TLS 1.0/1.1 y cifrados anónimos): dispara `ANON-CIPHER`,
`BEAST` y `NO-FORWARD-SECRECY` a la vez, y por eso sirve de prueba reproducible.

### Por versión del saludo

Cada rango está copiado del aviso oficial que enlaza la fila (para Exim, los de
exim.org y las notas de versión de code.exim.org; para Sendmail y Cyrus IMAP, el
rastreador de seguridad de Debian, que da también la tabla por distribución). Cuando
el aviso no da gravedad, la de la tabla es la de la herramienta a partir del impacto
que el aviso describe. `tests/test_exim_advisories.py` (en el repositorio)
fija cada rango de Exim, su fuente y su condición de configuración.

| id | Producto | Rango afectado `[desde, corregido)` | Depende de | Afecta a | Gravedad | Tabla por distribución | Aviso |
|---|---|---|---|---|---|---|---|
| `CVE-2019-15846` | Exim | `[0, 4.92.2)` | — | servidor | critical | — | [aviso](https://www.exim.org/static/doc/security/CVE-2019-15846.txt) |
| `CVE-2019-16928` | Exim | `[4.92, 4.92.3)` | — | servidor | critical | — | [aviso](https://www.exim.org/static/doc/security/CVE-2019-16928.txt) |
| `CVE-2019-13917` | Exim | `[4.85, 4.92.1)` | `${sort }` sobre datos del atacante | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2019-13917.txt) |
| `CVE-2021-38371` | Exim | `[0, 4.95)` | — | cliente | medium | — | [aviso](https://www.exim.org/static/doc/security/CVE-2021-38371.txt) |
| `CVE-2025-30232` | Exim | `[4.96, 4.98.2)` | — | local | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2025-30232.txt) |
| `CVE-2026-48840` | Exim | `[4.88, 4.99.4)` | `SUPPORT_PROXY` y `hosts_proxy` no vacío | servidor | medium | — | [aviso](https://www.exim.org/static/doc/security/EXIM-Security-2026-05-19.1.txt) |
| `CVE-2019-10149` | Exim | `[4.87, 4.92)` | — | servidor | critical | — | [aviso](https://www.exim.org/static/doc/security/CVE-2019-10149.txt) |
| `CVE-2020-28017` | Exim | `[0, 4.94.2)` | — | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28017-RCPTL.txt) |
| `CVE-2020-28020` | Exim | `[0, 4.92)` | — | servidor | critical | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28020-HSIZE.txt) |
| `CVE-2020-28018` | Exim | `[4.90, 4.94.2)` | compilado con OpenSSL (no GnuTLS); la 4.94 y la 4.94.1, solo sin `X_PIPE_CONNECT` | servidor | critical | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28018-OCORK.txt) |
| `CVE-2020-28021` | Exim | `[0, 4.94.2)` | — | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28021-MAUTH.txt) |
| `CVE-2020-28022` | Exim | `[4.89, 4.94.2)` | — | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28022-EXOPT.txt) |
| `CVE-2020-28023` | Exim | `[4.88, 4.94.2)` | — | servidor | medium | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28023-SCHAD.txt) |
| `CVE-2020-28019` | Exim | `[4.88, 4.94.2)` | — | servidor | medium | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28019-BDATA.txt) |
| `CVE-2020-28024` | Exim | `[0, 4.94.2)` | TLS al conectar o `X_PIPE_CONNECT` | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28024-UNGET.txt) |
| `CVE-2020-28025` | Exim | `[4.70, 4.94.2)` | `acl_smtp_dkim` definida | servidor | medium | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28025-BHASH.txt) |
| `CVE-2020-28026` | Exim | `[0, 4.94.2)` | DSN activo | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28026-FGETS.txt) |
| `CVE-2023-42115` | Exim | `[0, 4.96.1)` | ofrece AUTH EXTERNAL | servidor | critical | — | [aviso](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42116` | Exim | `[0, 4.96.1)` | usa AUTH SPA (NTLM) | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42114` | Exim | `[0, 4.96.1)` | usa AUTH SPA (NTLM) | servidor | low | — | [aviso](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42117` | Exim | `[0, 4.96.2)` | protocolo PROXY desde un proxy no fiable | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42119` | Exim | `[0, 4.96.2)` | `dnsdb` con un resolutor que no valida | servidor | low | — | [aviso](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2025-26794` | Exim | `[4.98, 4.98.1)` | `_USE_SQLITE_` y ETRN aceptado | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/CVE-2025-26794.txt) |
| `CVE-2025-67896` | Exim | `[4.99, 4.99.1)` | una configuración que el aviso no detalla | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/EXIM-Security-2025-12-09.1/oss-security.txt) |
| `CVE-2026-45185` | Exim | `[4.97, 4.99.3)` | compilado con GnuTLS | servidor | critical | — | [aviso](https://www.exim.org/static/doc/security/CVE-2026-45185/EXIM-Security-2026-05-01.1.txt) |
| `EXIM-Security-2026-09-12.1` | Exim | `[4.83, 4.100.1)` | protocolo PROXY compilado y configurado | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.1/EXIM-Security-2026-09-12.1.txt) |
| `EXIM-Security-2026-09-12.2` | Exim | `[4.83, 4.100.1)` | protocolo PROXY compilado y configurado | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.2/EXIM-Security-2026-09-12.2.txt) |
| `EXIM-Security-2026-09-12.3` | Exim | `[4.98, 4.100.1)` | GnuTLS, TLS al conectar y `tls_early_banner_hosts` | servidor | low | — | [aviso](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.3/EXIM-Security-2026-09-12.3.txt) |
| `EXIM-Security-2026-09-12.4` | Exim | `[0, 4.100.1)` | una ACL que rechaza en la fase de datos | servidor | medium | — | [aviso](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.4/EXIM-Security-2026-09-12.4.txt) |
| `EXIM-Security-2026-11-19.1` | Exim | `[4.100, 4.100.2)` | — | servidor | high | — | [aviso](https://www.exim.org/static/doc/security/EXIM-Security-2026-11-19.1/EXIM-Security-2026-11-19.1.txt) |
| `CVE-2016-9963` | Exim | `[4.69, 4.87.1)` | firma DKIM con PRDR o LMTP | cliente | medium | — | [aviso](https://www.exim.org/static/doc/security/CVE-2016-9963.txt) |
| `CVE-2023-51765` | Sendmail | `[0, 8.18)` | — | servidor | medium | debian11, debian12 | [aviso](https://security-tracker.debian.org/tracker/CVE-2023-51765) |
| `CVE-2024-34055` | Cyrus IMAP | `[0, 3.8.3)` | — | servidor | medium | debian11, debian12 | [aviso](https://security-tracker.debian.org/tracker/CVE-2024-34055) |
| `CVE-2021-33582` | Cyrus IMAP | `[0, 3.0.16)`, `[3.1, 3.2.8)`, `[3.3, 3.4.2)` | — | servidor | medium | debian10, debian11 | [aviso](https://security-tracker.debian.org/tracker/CVE-2021-33582) |

> **La cobertura por versión es esta lista, no todas las vulnerabilidades publicadas.**
> Una versión que no coincide con ninguna fila no por eso se sabe segura. Lo dicen
> también `--list-vulnerabilities` y el detalle técnico de cada servicio cuyo saludo
> anuncia una versión.

### Lo que no está, y por qué

La regla es no añadir un rango que no se haya podido comprobar en el aviso oficial.
Se revisaron los avisos de exim.org (noviembre de 2026) y quedan fuera:

- **Las vulnerabilidades solo locales de Exim**: las once locales de 21Nails
  (CVE-2020-28007 a 28016 y CVE-2021-27216), CVE-2016-1531, EXIM-Security-2026-06-22.1
  y EXIM-Security-2026-06-22.3. Necesitan una cuenta en el equipo; no las ve un escaneo
  ni pesarían en la nota. (CVE-2025-30232 sí está, marcada `local`, porque ya estaba.)
- **CVE-2018-6789**: el aviso de exim.org no da versiones afectadas ni corregida.
- **CVE-2026-40684, 40685, 40686 y 40687**: corregidas en la 4.99.2, pero el aviso no
  dice desde qué versión están.
- **CVE-2023-42118**: está en libspf2, no en Exim; Exim no publicó versión corregida.
- **Retroportes de Exim por distribución**: el saludo de Exim no trae la revisión del
  paquete, así que una tabla no tendría con qué compararse.

En las CVE de ZDI de 2023 (CVE-2023-42114 a 42119) el aviso da la versión corregida
pero no la primera afectada: el rango empieza en `0`, y la descripción lo dice.

### Lo que se detecta aquí y lo que se detecta en otra parte

Esta lista cubre lo que se ve **negociando el TLS del servicio** y lo que dice su
saludo. Otras cosas que
salen en el informe no son entradas de esta lista, a propósito:

- Los **hallazgos de transporte** —sin STARTTLS, certificado caducado o
  autofirmado, cadena que no llega a una raíz de confianza— los produce el análisis
  del certificado y del diálogo, no esta gramática. Se explican en
  [cómo se calcula la nota](como-se-calcula-la-nota.md).
- Los **hallazgos de política del dominio** —SPF `~all`, DMARC `p=none`, sin
  MTA-STS, sin TLS-RPT, DKIM ausente o débil— viven en la capa de DNS/políticas, no
  en el TLS de un servicio. Se explican en
  [la seguridad del correo](seguridad-del-correo.md).

> **No mirar no es lo mismo que mirar y no encontrar nada.** Cada árbol se evalúa
> contra lo que el servicio ofreció de verdad; una versión o una etiqueta que no
> aparece sencillamente no casa, y el informe solo afirma lo observado. Informar de
> un servicio como no afectado por algo que nadie comprobó es el único modo de
> fallo que este módulo no puede tener.

---

## De la detección al informe

Cuando un árbol casa, [`evaluate`](../../mail_server_checker/vulnerabilities.py)
produce un `VulnerabilityMatch` con el id, el nombre, la severidad, la descripción,
la remediación, las referencias y la **evidencia**: la lista ordenada de protocolos
y suites concretos que dispararon la regla. La severidad es lo que pesa la
vulnerabilidad —no hay modificadores ni topes especiales por CVE—, y todas
conviven con los hallazgos de certificado y de política de dominio en el mismo
informe. Una coincidencia por versión lleva además `version_based`, y una sin
determinar, `undetermined` y lo que falta (`needs`).

La nota la mueven solo las vulnerabilidades **establecidas contra este servicio**
(`affects: server` y no sin determinar), por gravedad y no por nombre: una crítica
topa la nota en F (`any_critical_vulnerability`) y una alta en C
(`any_high_vulnerability`). Las de cliente, las locales y las sin determinar se listan
y no topan nada. Además, el techo lo ponen las clases de algoritmo y los topes con
nombre (`any_insecure_offered`, `sslv2_supported`, `sslv3_supported`,
`weak_protocol_supported`…). Ver [`politica-algoritmos.md`](politica-algoritmos.md).

---

## Escribir una nueva, paso a paso

1. **Busca la referencia primero.** El CVE, el aviso, el commit. Si no la
   encuentras, no la escribas.
2. **Decide qué la detecta de verdad.** ¿Es una versión de protocolo admitida? ¿Es
   una etiqueta de una suite ofrecida? ¿Es la versión del producto que anuncia el
   saludo? Escribe la condición más estrecha que sea correcta. Si es por versión,
   copia el rango del aviso oficial (sin él, no la escribas), añade `needs_config`
   con cada condición de configuración que ponga el aviso, `affects` si no es del
   servidor, y `distributions` solo con datos del rastreador de la distribución.
3. **Prefiere `cipher_tag` a nombres.** Si la etiqueta que necesitas no existe
   todavía, se añade en
   [`cipher_suite_tags`](../../mail_server_checker/tls/constants.py), no en esta
   lista: así la clasificación y la detección comparten la misma verdad.
4. **Escribe `remediation` como una orden.** «Desactiva las suites 3DES», no
   «considere revisar».
5. **Pruébala en los dos sentidos**: que salta en un servicio con el defecto (la
   postura débil del laboratorio va bien para esto) y que **no** salta en uno
   moderno; en una regla por versión, una versión dentro del rango, la primera
   corregida y la anterior a la primera afectada.
6. **Añade su traducción** en
   [`algorithms.es.json`](../../mail_server_checker/data/i18n/algorithms.es.json) y su
   fila en este manual (es y en).

---

## Los tres errores que se cometen

**Detectar por nombre lo que se debería detectar por propiedad.** Si escribes la
lista de las suites CBC que conoces hoy, tu regla envejece. Usa `cipher_tag`.

**Meter aquí lo que no se ve en el servicio.** Esta gramática ve el protocolo, las
suites ofrecidas y el saludo. Un hallazgo de certificado o de política de dominio va
en su capa, no en un `cipher_tag`. Y una regla por versión sin aviso que la respalde
es una opinión con número.

**Olvidar la remediación.** Un informe con muchos hallazgos y ninguna instrucción no
cambia nada en ningún servidor.
