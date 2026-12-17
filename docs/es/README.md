# Manual de mailServerChecker (español)

> **English:** este manual también está en [inglés](../en/README.md).

**mailServerChecker** audita la seguridad de un servidor de correo: la
**criptografía del transporte** (TLS/STARTTLS en SMTP, IMAP, POP3 y ManageSieve, el
certificado y DANE) **y** las **capas de seguridad del correo publicadas en el
DNS** (SPF, DKIM, DMARC, MTA-STS, TLS-RPT). No envía correo y no se autentica:
mide lo que un servidor presenta y lo resume en una **nota A+…F** por servicio y
una lista de **hallazgos** por dominio.

Si no conoces estos mecanismos, empieza por la guía
[**La seguridad de un servidor de correo, explicada**](seguridad-del-correo.md):
cuenta desde cero qué es cada uno y por qué importa. Este manual es el de **uso**.

## Instalación

No tiene dependencias: solo Python 3.9 o posterior y la biblioteca estándar.

```sh
git clone <URL-del-repositorio> mailserverchecker
cd mailserverchecker
./mail-server-checker --version
```

El lanzador `./mail-server-checker` corre la herramienta desde el propio árbol,
sin instalar nada. Si prefieres instalarla (`pip install .`), quedan disponibles
las órdenes `mail-server-checker` y `mail-server-checker-mcp` en el `PATH`.

## Uso básico

Un **dominio** se audita entero: se descubren sus servidores de correo (registros
MX), se sondea cada uno y se lee la política del dominio en el DNS.

```sh
./mail-server-checker example.com
```

Un **host y puerto concretos** auditan solo ese servicio de transporte (sin
descubrimiento MX ni política de dominio):

```sh
./mail-server-checker mx1.example.com:587
```

También se acepta una **dirección de correo** (se usa su dominio), varias metas a
la vez, y una lista en un fichero (una meta por línea, `#` para comentarios):

```sh
./mail-server-checker admin@example.com otro.example --file inventario.txt
```

## Leer la salida

El informe responde a dos preguntas, en este orden: **qué está mal** y **qué hago**.
Abre con un **resumen** de toda la ejecución y sigue con un bloque por objetivo.

- **Resumen** — los contadores (objetivos, servicios accesibles, seguros,
  aceptables, los que requieren acción, inalcanzables, con CVE, puntuación media,
  hallazgos por gravedad), la lista **«Arregla primero»** (los cinco peores
  hallazgos de toda la ejecución, de crítico a alto, cada uno con su objetivo; cuando el servicio llegó por un MX o un SRV, con el
  objetivo delante: `hostil.test → 127.0.0.1:25`) y
  los **«Hallazgos más frecuentes»** (los hallazgos que más servicios y
  dominios repiten, por su título).

  **Toda lista global tiene el mismo tope: cinco nombres y «y N más».** Vale para
  «Arregla primero», los hallazgos más frecuentes, las vulnerabilidades más
  extendidas del HTML, los avisos de lo no comprobado, el plan de remediación
  («Se aplica en…»), los servicios que cumplen, incumplen o quedan sin evaluar en
  cada normativa, el inventario («dónde se usa», los preparados poscuánticos, lo no
  comprobado), la cabecera de un reanálisis (los informes de origen y, en una sola
  declaración por comprobación, dónde no se pudo reevaluar) y la web (el resumen,
  los objetivos no válidos y los objetivos de cada escaneo en el historial de la
  sesión). En una frase, «y N más» cierra la frase; tras una lista o una tabla, va
  en una línea aparte, nunca como una viñeta o una fila más. Los recuentos siguen
  siendo completos, el JSON lleva las listas enteras y el detalle de cada objetivo
  no se recorta: tampoco el de cada resultado SARIF, que es de un solo objetivo.
- **Calendario de caducidades** — justo debajo del resumen, y **de toda la
  ejecución, no de un servicio**: qué se agota dentro de la ventana
  (`--expiry-window DIAS`, 90 por defecto), **lo más próximo primero**, con lo que
  **ya ha caducado delante y marcado `caducado`**. Cada entrada dice **qué** caduca
  (el certificado, por su asunto), **dónde** (el dominio y el servicio que lo
  presentó) y **cuándo** (la fecha), con los **días que quedan** —o los que hace que
  caducó—. Entran la hoja y los certificados de la cadena: un intermedio que caduca
  tumba el servicio igual que la hoja. La sección **se dibuja siempre**: cuando no
  cae nada en la ventana lo dice («Nada caduca en los próximos 90 días»), porque esa
  frase es la prueba de que se miró y su ausencia dejaría al lector adivinando.
  Los días se cuentan **desde el instante del escaneo**, no desde hoy: un reanálisis
  juzga observaciones de entonces, y no puede regalarle meses de vida a un
  certificado por el hecho de imprimirse más tarde.
- **Plan de remediación del parque** — entre el resumen y el detalle, agrupado por
  **el cambio que hay que aplicar** en vez de por servidor: primero el que cierra
  lo más grave, luego el que cierra más, luego el que se aplica en más sitios.
  Cada entrada va numerada y dice de qué tipo de cambio se trata —**directiva de
  servidor**, **registro DNS** o **acción** sin nada que pegar—, cuántos hallazgos
  cierra y con qué gravedad máxima, dónde se aplica (los servicios para una
  directiva, los dominios para un registro; pasados cinco nombres se conservan
  esos cinco y se cuenta el resto, «y N más», el tope común de todas las listas) y el comentario de la
  recomendación, que dice qué se deja de admitir al aplicarla. Cuando ese
  comentario **no es el mismo en todos los sitios** —cada servidor nombra lo que
  él ofrece—, la entrada dice de qué servidor es el aviso que enseña y pide leer
  el bloque de cada uno antes de desplegar la línea; cuando coinciden, no dice
  nada.
  Aparece cuando hay **más de un extremo o más de un objetivo** —un dominio con
  varios MX ya es un parque— y desaparece con `--no-config-suggestions` o
  `--summary-only`.
- **Por dominio** — los registros MX y una línea por cada política (SPF, DMARC,
  TLS-RPT, MTA-STS, DKIM, BIMI); los **hallazgos del dominio** (por ejemplo
  `DMARC-NONE`, `SPF-SOFTFAIL`, `MTASTS-MISSING`), cada uno con su gravedad, su
  explicación y su **«Solución: …»**; y los **registros DNS sugeridos** (el TXT de
  SPF corregido, `_dmarc`, `_mta-sts` con el fichero de política, `_smtp._tls`, el
  dueño del TLSA…), solo para los hallazgos presentes.
- **Por servicio** (cada MX en su puerto) — la cabecera `[nota/veredicto]
  host:puerto protocolo · STARTTLS|TLS implícito`; la línea **«Nota X por: …»**
  que dice qué limita la nota (los topes que se aplicaron, las clases débiles o
  inseguras, la falta de STARTTLS) y **«Fuerza limitada por: …»**; los
  **hallazgos** y las **vulnerabilidades**, de peor a mejor, cada uno con
  gravedad, explicación, elementos afectados, **«Solución: …»** y referencias; la
  **configuración sugerida** (Postfix para SMTP, Dovecot para IMAP/POP3: cada
  directiva bajo un comentario que dice qué cambia y qué retira; los hallazgos del
  certificado no son configuración, y el bloque lo dice); la **conformidad**; y, al
  final, el **detalle técnico** de todo lo medido (versiones con su categoría, suites
  agrupadas por categoría, grupos, firmas, certificado y cadena, DANE, CAA,
  características de la negociación). Un servicio **sin STARTTLS** es directamente
  `F / inseguro`.

Bajo la cabecera de cada servicio, la línea de **fuerza** resume la seguridad
efectiva: «Fuerza: 112 bits — transitorio (aceptable hasta 2030 según NIST SP
800-57; planifica ya la migración); limitada por: suites de cifrado», es decir los
bits del eslabón más débil, el nivel con su explicación y las **clases** que lo
limitan, con su nombre, no con la clave interna.

**Lo que no se comprobó se dice, en todos los formatos.** Bajo el resumen, una línea por
hueco: las **sondas activas no lanzadas** (sin `--active`: Heartbleed, ROBOT, el relé
abierto… quedan sin evaluar, que no es superadas), la **confianza de los certificados sin
evaluar** (`--no-trust`), los servicios medidos **solo en parte** (`SCAN-INCOMPLETE`), los
dominios y servicios cuyo **DNSSEC no se pudo validar** (`DNSSEC-UNVERIFIED`,
`DANE-UNVERIFIED`: ahí no se afirma ni «roto» ni «sin firmar») y los servicios cuyos
**mecanismos SASL dentro de TLS no se pudieron leer** (un mecanismo débil que se anuncie
solo ahí no se ha comprobado; el detalle del servicio dice por qué: `handshake`, `refused`
o `network`), y en qué servicios una **sonda activa no preguntó nada** (no completó su saludo
o se perdió su medida: lo que busca no se ha comprobado; el detalle dice cuál y por qué). Pasados cinco sitios, la línea cuenta el resto. Los formatos de máquina
llevan la misma lista, de la misma fuente: el **SARIF**, una entrada de
`invocations[0].toolExecutionNotifications` por hueco (nivel `warning`, la frase,
`descriptor.id` = `active-probes`, `trust`, `incomplete`, `dnssec`, `tls-auth`,
`probes-not-tested` o `target-error`, y los sitios como `locations`), `executionSuccessful: false` si hay un
servicio incompleto o un objetivo que no se pudo escanear del todo (su consulta MX, un
nombre de MX o de SRV, las comprobaciones del dominio sin terminar) y `run.properties` con
`activeProbes` (`run`/`not-run`/`unknown`), `certificateTrust`
(`evaluated`/`not-evaluated`/`unknown`), `incompleteServices`, `targetErrors` y
`notChecked`; el **CSV**, `active_probes` (`run`/`not-run`) en cada fila de servicio,
`cert_trust` (`not-checked` con `--no-trust`), `incomplete`/`unmeasured`,
`tls_auth_unread`, `probes_not_tested` (`sonda:motivo`, con `handshake`, `cut`, `version` o `client-certificate`)
y `target_error` (el error del objetivo, en todas sus filas); el
**inventario**, la fila «Objetivos sin escanear del todo» y su tabla; el **OpenMetrics**,
`mail_server_checker_scan_not_checked{kind="…"}` (1 para toda la ejecución, si no el
número de sitios); y el **JSON**, `active_probes`, `trust_evaluated` y, por servicio,
`incomplete`, `unmeasured` (con `unmeasured_causes`: `unsupported`, `too-long` o `client-certificate`
para lo que no causó la red), `tls_auth_unread` y `probes_not_tested`. Una lista de vulnerabilidades vacía junto
a «sondas activas: no lanzadas» es «sin evaluar», nunca limpio.

La nota por servicio se explica en detalle en
[**Cómo se calcula la nota**](como-se-calcula-la-nota.md).

## Conformidad

**Por defecto no se evalúa ninguna normativa**: un perfil mide contra un estándar
concreto y decirte que cumples uno que no has pedido sería ruido. Donde iría la
sección, el informe imprime una sola línea:

```
Conformidad con normativas: sin evaluar. Usa --profile <id> (--list-profiles muestra los ids) o --profile all.
```

```sh
./mail-server-checker example.com --profile mozilla-modern    # una
./mail-server-checker example.com --profile ens,pci-dss-4     # varias
./mail-server-checker example.com --profile all               # todas las incluidas
```

Cuando sí se evalúan, la sección se lee de un vistazo: **primero lo que incumple**
—cada perfil con los requisitos incumplidos, y el texto de la regla **entrecomillado**
tal y como lo publica la normativa, en su idioma— y los requisitos que no se pudieron
comprobar, después los de estado **`cumple`** en una sola línea, y por último cada uno
de estado **`sin evaluar`**, con sus motivos. El estado se dice siempre igual y en
minúsculas dentro de la frase, en todos los formatos: `cumple`, `incumple`, `sin evaluar`;
la línea que abre con él lleva mayúscula inicial, como toda línea. Suelto —una celda, el
título de un grupo, una insignia, la cabecera de una columna del inventario o un recuento
como «incumple: 8, cumple: 4, sin evaluar: 0»— va siempre en minúsculas, y las mayúsculas
que se vean las pone el estilo del HTML. Cada requisito sin comprobar lleva delante la
marca `sin comprobar: `, en minúsculas también al principio de la línea. Un servicio que no se pudo
escanear no se evalúa contra ninguna normativa: se dice una vez, como inalcanzable.
La sección se lee así:

```
Incumple: Mozilla TLS — Modern (mozilla-modern):
  - tls1_0: «prohibido expresamente»
  - sin comprobar: grupos de intercambio de claves (sin medir)
Cumple: pci-dss-4
Sin evaluar: BSI TR-02102-2 (bsi-tr-02102-2):
  - sin comprobar: datos tempranos 0-RTT (sin medir)
```

En el HTML, una sección con
más de seis filas se pliega para no tapar el resto del informe.

Los perfiles, sus estados y lo que mide cada uno están en
[**Manual de política — normativas**](politica-normativas.md).

## Opciones

| Opción | Qué hace |
|---|---|
| `-p`, `--port` | Puertos por defecto para las metas que no lo fijan (p. ej. `-p 25,465,587`). El protocolo sale del puerto: 25, 587 y 465 SMTP; 143 y 993 IMAP; 110 y 995 POP3; 4190 ManageSieve (RFC 5804, la subida de filtros Sieve, que se autentica con la contraseña del buzón); cualquier otro, SMTP con STARTTLS. |
| `-f`, `--file` | Lee metas de un fichero (repetible); `-` es la entrada estándar. |
| `-t`, `--timeout` | Tiempo máximo por conexión, en segundos (por defecto 6): un número finito mayor que 0 y de 3600 como mucho. |
| `--format` | Formatos del informe: `console` (por defecto), `text` (también `txt`), `html`, `json`, `csv`, `sarif`, `inventory`, `openmetrics`. Repetible o separado por comas; **varios formatos necesitan `-o`**. Un nombre desconocido es un error (código `2`), nunca un informe de texto en su lugar. |
| `-o`, `--output` | Escribe cada formato en `<base>.<extensión>`, uno por formato, creando los directorios que falten; `-o -` es la salida estándar. `console` es siempre la pantalla: con `-o` se sigue imprimiendo ahí (y si solo pides `console`, un aviso dice que `-o` no escribe nada). Cada fichero escrito se anuncia en la **salida de error** con «Escrito \<fichero\>», que `-q` calla. Un fichero que no se puede escribir es un error limpio (código `2`). |
| `--profile` | Evalúa la conformidad con una normativa (repetible, admite `id,id` y `id@edición`); `--profile all` evalúa todas las incluidas. **Sin la opción no se evalúa ninguna** y el informe lo dice en una línea. |
| `--lang` | Idioma del texto legible: `en` (por defecto) o `es`; acepta variantes como `es_ES` o `es-ES`. Un idioma que no conoce avisa por la salida de error y sigue en inglés. |
| `--list-profiles` | Una ficha por perfil de conformidad: autoridad, tipo, edición en vigor y las demás, referencia, URL, fuerza mínima y resumen. |
| `--list-plugins` | Los plugins de detección que se cargarían, con su gravedad, tipo, origen y referencias. |
| `--list-vulnerabilities` | Lista las vulnerabilidades conocidas: las que comprueba la política en cada escaneo y las que solo confirman las sondas de `--active` (id, gravedad, nombre, descripción y referencias), y termina. Avisa de que las comprobaciones por versión (Exim, Sendmail, Cyrus IMAP) cubren solo esa lista, que no es exhaustiva. |
| `--explain` | Explica un identificador que la herramienta conoce —un algoritmo, una etiqueta de forma, una suite, un grupo, un hallazgo (también los de la capa de correo, como `SPF-NEUTRAL` o `DMARC-NONE`), una vulnerabilidad o un perfil de conformidad— y termina (repetible). Dice **qué es**, **cómo se juzga y por qué** (la categoría o la gravedad, con la explicación y la solución del catálogo), **quién lo dice** (qué normativas lo permiten, lo exigen o lo prohíben, con su edición) y **la cita** literal de la norma. Si el identificador nombra dos cosas, se explican las dos. No necesita objetivos ni toca la red; compone con `--lang`, `--config` y `--format`. Un identificador desconocido sale con código `2`. |
| `--wizard` | Construye la orden respondiendo preguntas, y la ejecuta. |
| `--fail-on` | Falla (código `1`) si se informa de algún hallazgo o vulnerabilidad de esa gravedad o superior, también las de `--active`: `never`, `critical`, `high`, `medium`, `low`, `info` (por defecto `never`). |
| `--require-profile` | Exige que cada objetivo cumpla el perfil nombrado (repetible); falla si alguno no lo cumple. |
| `-q`, `--quiet` / `-v`, `--verbose` | Silencia o expande el progreso por servicio en la salida de error; `-q` calla también las líneas «Escrito». |
| `--color {auto,always,never}`, `--no-color` | Color del informe en la terminal: `auto` (por defecto, según sea un terminal), `always` o `never`; `--no-color` es `--color never`. |
| `-s`, `--summary-only` | Imprime solo el resumen de una línea por servicio, sin el detalle de cada uno (el JSON no se recorta). |
| `--notes` | Añade al informe de texto las explicaciones por algoritmo de la política. |
| `--no-config-suggestions` | No imprime el bloque de configuración sugerida ni los registros DNS sugeridos en la consola y el HTML; el informe `text` (el que se escribe a fichero para trabajar) los lleva siempre. |
| `--expiry-window DÍAS` | Cuántos días mira hacia delante el **calendario de caducidades** (por defecto, 90). La sección se dibuja siempre, también cuando no cae nada en la ventana. Afecta a los formatos legibles y a la clave `expiring` del JSON; el CSV y el SARIF son por hallazgo y no la llevan. Un número entero de 0 a 36500; otro valor es un error (código `2`). |
| `--history` | Añade la ejecución a un fichero de histórico (JSON Lines, una línea por servicio), además del informe de siempre (no imprime nada más); crea el directorio si falta y se salta las líneas dañadas. |
| `--history-report` | Con `--history`, muestra la tendencia de nota de cada servicio y cómo se movió el parque entre los escaneos registrados. Sin `--history`, avisa. |
| `--export-policy` | Escribe la política efectiva a un fichero y termina: la de `--config`; sin él, la que indica `MAIL_SERVER_CHECKER_CONFIG`; si tampoco, la primera de los sitios de búsqueda que exista o, si no, la incorporada (la que usaría un escaneo). Primero la lee y valida como al escanear (un `--config` que no es una política da el mismo error y el código 2), después se niega si el destino existe y, si no puede escribirlo, dice «no se pudo escribir <destino>: <motivo>». |
| `-c`, `--concurrency` | Escanea hasta N objetivos a la vez (por defecto 1): un número entero de 1 a 1000. |
| `-r`, `--retries` | Reintenta un objetivo mientras siga inalcanzable (por defecto 1, es decir, sin reintento): un número entero de 0 a 10. |
| `--config` | Puntúa con otra política. Sin la opción se busca, por este orden, en `$MAIL_SERVER_CHECKER_CONFIG`, `./mail-server-checker.json`, `~/.config/mail-server-checker/algorithms.json`, `/etc/mail-server-checker/algorithms.json` y por último la copia incluida. |
| `--show-policy` | Lo que reconoce la política en uso, de qué fichero se ha leído y el orden de búsqueda con el elegido marcado, y termina. |
| `--dns-server` | Resolutor para todas las consultas del escaneo (repetible; anula el del sistema): los registros MX/SPF/DKIM/DMARC/TLSA, los de DNSSEC (sin él se recorre la delegación desde los servidores raíz) y las direcciones a las que se conecta (sin él las da el resolutor del sistema, con un plazo propio). Con él, ningún nombre del escaneo sale por otro sitio. Lleva una dirección IP, no un nombre (que resolvería el sistema fuera de los plazos del escaneo): un nombre es un error de uso, código `2`, también por MCP. |
| `--reanalyse` | Vuelve a juzgar un informe JSON guardado con la política de hoy, **sin escanear ni tocar la red** (repetible). No se combina con objetivos, con `--file` ni con `--history` (un reanálisis no observa nada nuevo que añadir a la serie). El informe dice en su cabecera que es un reanálisis, con el origen y la fecha del escaneo original, y declara lo que no ha podido reevaluar. Conserva del origen si se lanzaron las sondas activas y si se evaluó la confianza (con varios orígenes que no coinciden, no lo afirma y lo declara), así que todos los formatos siguen diciendo lo que no se comprobó. |
| `--version` | Imprime la versión y termina. |

Sin ningún argumento, la herramienta muestra la ayuda y sale con `0`. La ayuda
(`-h`) agrupa las opciones, trae ejemplos, el formato de los objetivos y los
códigos de salida, en el idioma de `--lang`.

Las opciones **avanzadas** —`--active`, `--compare`/`--history`/`--history-report`/`--fail-on`/`--fail-on-regression`/`--fail-on-insecure`, `--reanalyse`,
`--require-profile`, `--config`/`--show-policy`/`--export-policy`, `--ca-bundle`/`--no-trust`, `--concurrency`,
`--retries`, `--dns-server`, `--sni`, `--summary-only`/`--notes`/`--no-config-suggestions`/`--expiry-window`/`--color`/`--no-color`/`-q`/`-v` y
`--plugin-dir`— se explican con recetas en [**Uso avanzado**](uso-avanzado.md).

## Formatos de informe

- **`console` / `text`** — el informe legible para una persona (la estructura de
  [Leer la salida](#leer-la-salida)); son el mismo renderizador, salvo que
  `console` obedece a `--no-config-suggestions` y `text` lleva siempre la
  configuración sugerida.
- **`html`** — un informe autocontenido en un fichero (sin recursos externos), para
  compartir o archivar; se adapta al tema claro/oscuro. Las mismas secciones:
  «Arregla primero», el calendario de caducidades, el plan de remediación del parque,
  hallazgos con su solución,
  bloque de configuración y registros DNS listos para pegar, detalle técnico legible.
- **`json`** — el informe completo, para automatizar (toda la estructura del escaneo,
  incluido el `summary` de la ejecución, las `recommendations` de cada servicio —con
  el `closes` de cada línea, los identificadores que cierra— y los `dns_records` de
  cada dominio), más **`remediation_plan`**: el plan de arriba en forma de lista, cada
  entrada con `kind` (`config`, `dns` o `action`), `change`, `comment`,
  `caveat_target`/`caveat_varies` (de qué sitio es el comentario y si cambia de uno a
  otro), `closes`, `worst_severity`, `by_severity` y **todos** los `targets`, sin
  colapsar. Lo calcula la misma función que imprimen los informes legibles, así que una
  herramienta que planifica el trabajo lee exactamente lo que se imprimió. La clave está
  **siempre**, y vacía cuando la ejecución no tiene plan (un solo servicio o
  `--no-config-suggestions`; `--summary-only` acorta la pantalla, no el JSON): nadie debería tener que distinguir
  «falta la clave» de «respuesta vacía». Y **`expiring`**: el calendario de
  caducidades sobre la misma ventana con la que se dibujó el informe legible, cada
  entrada con `kind`, `what`, `domain`, `service`, `host`, `port`, `protocol`,
  `expires_at` (tiempo Unix), `expires_on` (la fecha UTC), `days` **con signo**
  (negativo = ya caducado) y `expired`. Ordenada por la fecha, con lo caducado
  delante, y con la misma regla: la clave está siempre, vacía cuando no cae nada en
  la ventana. Abren el documento **`tool`** (`name`, `version` y la `command_line`
  que lo produjo), **`scan`** (`finished_at` y `duration_ms`) y **`policy`** (`name`,
  `version` y `source`, el fichero con el que se juzgó). Un informe escrito antes de
  que existieran esas claves se sigue leyendo con `--reanalyse` y `--compare`. Las
  claves van en inglés, pero lo que una persona lee como frase va en el idioma del
  informe: todo `error`, a cualquier profundidad (el de un objetivo, un servicio, una
  versión de protocolo, el certificado, su revocación o una política DNS), como frase
  con mayúscula y con el texto original en `error_detail`; el `dkim_error` de las
  políticas (el selector cuya consulta falló), con el original en `dkim_error_detail`; los
  `items` de las consultas sin respuesta (`DNS-LOOKUP-FAILED` y los demás `*-LOOKUP-FAILED`
  de dominio), con el texto original de cada uno en `items_detail`; el
  `label` de cada clase (su
  identificador es `key`); la `signature_note` de la cadena, también con mayúscula y con
  su código en `signature_note_id` (`all-verify`, `mismatch`, `no-link`, `unparsed`,
  `unverified-algorithm`, `no-rsa-key`), y las `notes` y la `edition` de cada normativa.
- **`csv`** — **una sola tabla, una fila por entrada**. Las primeras columnas son,
  en este orden, `target,kind,id,title,severity,status,detail,remediation`; después
  van todas las columnas medidas del servicio.
  - `kind`: `finding`, `vulnerability`, `profile` (una por normativa evaluada),
    `ok` (servicio, o dominio sin servicios, escaneado sin hallazgos ni
    vulnerabilidades; sus filas `profile` salen además) y `error` (servicio
    inalcanzable u objetivo que no se pudo escanear entero; `detail` es el error).
    Un servicio inalcanzable no se evalúa contra ninguna normativa: da solo su fila
    `error`, con el error en el idioma del informe. Una normativa de dominio sobre
    un `host:puerto` escaneado sale `sin evaluar` con su motivo; un objetivo del que
    no se escaneó nada no se juzga contra ninguna. Una normativa pedida que ningún
    objetivo pudo juzgar se nombra en el aviso «Normativas sin evaluar en ningún
    objetivo».
  - Orden por objetivo: primero todas sus filas `error`, `ok`, `finding` y
    `vulnerability` (las del dominio y las de cada servicio) y después todas sus
    filas `profile`. Líneas terminadas en CRLF (RFC 4180).
  - `id`: el del hallazgo, la vulnerabilidad o la normativa tal cual
    (`mozilla-intermediate`).
  - `severity` va vacía en las filas `profile`, `ok` y `error`; `status` (`pass`,
    `fail` o `not-assessed`) solo en las `profile`; `remediation`, vacía en las
    `profile`.
  - `detail` lleva el detalle entero, sin recortar y unido con `"; "`: los elementos
    de un hallazgo, la evidencia de una vulnerabilidad y, de una normativa, cada
    incumplimiento como `elemento (motivo)`, sin marca, y luego cada requisito que
    no se pudo comprobar como `sin comprobar: <texto>` (`not verified: <texto>` en
    inglés), para que no se lea como un incumplimiento más. Cada motivo sale una sola
    vez. Una normativa de esta herramienta no tiene salvedades propias: un requisito
    sin comprobar la deja sin evaluar.
  - Las columnas enumeradas llevan el valor, igual en los dos idiomas: `verdict`,
    `post_quantum`, `cert_trust`, `active_probes` y `strength_level` (`broken`,
    `legacy`, `transitional`, `acceptable`, `strong`, `top` o `unknown`, el `level_id`
    del JSON; la etiqueta traducida es su `level_label`).

  Los hallazgos y normativas de dominio son filas con las celdas del servicio
  vacías. Para una hoja de cálculo que se ordena por gravedad. Los mecanismos SASL van en `auth_mechanisms` (en claro) y
  `tls_auth_mechanisms` (dentro de TLS), y `tls_auth_unread` dice por qué no se
  pudieron leer los de dentro de TLS (`handshake`, `refused`, `network`, `client-certificate`,
  `too-long`: la
  respuesta pasó del tamaño que puede tener y se cortó; queda además `inside-tls` sin medir):
  una celda vacía en `tls_auth_mechanisms` con motivo es «sin mirar», no «ninguno».
- **`sarif`** — SARIF 2.1.0 con **reglas** completas (título, descripción, ayuda con
  la solución, nivel, `security-severity` y enlace), para volcar los hallazgos en la
  vista de código de un CI. Cada normativa evaluada en un objetivo es un resultado
  de la regla `profile/<id>`: `warning` si incumple, `note` si no se pudo evaluar, y
  ninguno si se cumple sin nada más. La regla es `warning` solo si alguno de sus
  resultados lo es, y entonces lleva `security-severity` `"5.5"`; si todos son `note`,
  la regla es `note`, sin `security-severity`. El mensaje es
  `<Nombre>: <estado> — <detalle>`, con el estado (`cumple`, `incumple`, `sin
  evaluar`) en el idioma del informe y el detalle entero y marcado, como en el CSV.
  La ayuda y la descripción de cada regla van también en el idioma del informe. Todo
  lo que no se pudo escanear (un servicio que no respondió, un objetivo del que no se
  obtuvo nada) es una notificación de ejecución `target-not-scanned`, nivel `error`,
  con «sitio: error» en el idioma del informe, y entonces `executionSuccessful` es
  `false`. Los errores de red conocidos (rechazada, sin respuesta, sin ruta, el nombre
  no resuelve, cortada) se dicen en palabras, igual en todos los formatos y en la web;
  cualquier otro, «error de conexión (…)».
- **`inventory`** — el **inventario criptográfico** que pide el requisito 12.3.3 de
  PCI DSS v4.0.1, en Markdown y en el idioma de `--lang`: alcance y exclusiones (los
  servicios medidos solo en parte se cuentan y se nombran aparte, con lo que no se midió,
  y no cuentan como inventariados; las secciones de algoritmos avisan de que lo no medido
  no consta), los
  sistemas (servicio, protocolo, implementación anunciada, nota, poscuántico), cada
  versión, suite, grupo y firma en uso con su consideración y dónde se usa, los
  certificados, lo que requiere acción, la preparación poscuántica, la estrategia de
  respuesta, las acciones pendientes y la conformidad por normativa. Las herramientas
  hermanas escriben el mismo documento para SSH y para servidores web.
- **`openmetrics`** — métricas Prometheus (un *gauge* por servicio + totales), para
  un panel que vigila la deriva de las notas y las vulnerabilidades.

Cuando un formato que lee un programa (`json`, `csv`, `sarif`, `inventory`,
`openmetrics` o `html`) sale por la salida estándar, lo que lee una persona junto a él
—la comparación de `--compare` y el histórico de `--history-report`— va a la salida
de error, para que el documento siga siendo válido.

```sh
./mail-server-checker example.com --format json -o informe.json
```

## El asistente interactivo

¿No te quieres aprender las opciones? El **asistente** (`-w` / `--wizard`) las
pregunta una a una, **muestra la orden** que ha construido y ofrece ejecutarla:

```sh
./mail-server-checker --wizard
./mail-server-checker -w            # atajo
```

Lo primero que pregunta es **qué hace la ejecución**, porque de eso depende qué
tiene sentido preguntar después:

- **Escanear servidores ahora.** El recorrido completo: objetivos e inventario
  pegado, SNI y puertos; las normativas a evaluar; los formatos y el fichero de
  salida, y si fallar ante un servicio inseguro; los tiempos, la concurrencia y
  una política propia; la confianza del certificado; el sondeo activo; el
  histórico y la comparación con una línea base; y los plugins.
- **Volver a juzgar informes guardados** con la política de hoy, sin tocar la red
  (`--reanalyse`, ver [Uso avanzado](uso-avanzado.md)). Pide los ficheros de
  informe, uno por línea, y la política con la que juzgarlos; luego sigue con lo
  que sí compone con ellos —normativas, formatos, fichero de salida, puertas de
  salida (`--fail-on`, `--fail-on-insecure`, `--require-profile`), histórico y
  comparación, presentación e idioma—. **No** pregunta nada que solo tenga
  sentido con una conexión viva: ni objetivos, ni puertos, ni tiempos de espera,
  ni concurrencia, ni reintentos, ni sondas activas, ni almacén de confianza, ni
  plugins. Así la orden que emite nunca junta `--reanalyse` con un objetivo o con
  `--file`, que es justo lo que la CLI rechaza.

El asistente **no escanea por su cuenta**: ensambla el mismo `argv` que usarías a
mano, lo imprime como una orden copiable y se la pasa a la propia CLI, así que lo
que muestra y lo que ejecuta son lo mismo por construcción. La orden impresa se
puede **guardar y volver a lanzar** después sin el asistente; termina en `--lang`,
para que, copiada a otra máquina, produzca el informe en el mismo idioma. Necesita
un terminal interactivo: si la entrada no es un TTY, sale con un aviso (código 2).

## Códigos de salida e integración en CI

La herramienta está pensada como puerta de una tubería de CI. El código de salida
distingue cuatro desenlaces, los mismos que las herramientas hermanas:

| Código | Significado |
|---|---|
| `0` | Se escaneó todo y ninguna puerta de CI se disparó (o no se pidió ninguna). |
| `1` | Saltó una puerta que pediste: `--fail-on` con un hallazgo o vulnerabilidad de la gravedad fijada o superior, `--require-profile` con algún objetivo que no cumple el perfil, `--fail-on-insecure` con algún servicio **inseguro**, o `--fail-on-regression` con una **regresión** frente a la línea base. |
| `2` | Error de uso: ningún objetivo, o todos inválidos, un formato desconocido, varios formatos sin `-o`, la política no se pudo cargar, `--wizard` sin terminal interactivo, un perfil desconocido, un fichero de histórico/línea base/informe que no se puede leer o escribir. |
| `3` | Algún objetivo o servicio **no se pudo escanear** (no respondió nada, o era un **objetivo no válido** junto a otros válidos: sale en todos los formatos como no escaneado) o solo **en parte** (escaneo incompleto: sondas que siguieron fallando por la red, un plazo agotado, una consulta DNS sin respuesta: un SERVFAIL, un REFUSED o un plazo nunca es «no existe»), y ninguna puerta se disparó. |
| `130` | La ejecución se interrumpió con Ctrl+C: una línea «interrumpido» en la salida de error, sin informe. |

Una puerta manda sobre un inalcanzable: si un MX tiene una vulnerabilidad crítica y
el otro no responde, `--fail-on high` sale con `1`. Un servicio inalcanzable nunca
sale con `0`. Sin puertas, un escaneo con hallazgos —o incluso con notas F— **sale con
`0`**: informar no es fallar. Son las banderas las que convierten un
resultado en un fallo de la tubería:

- **`--fail-on-insecure`** — falla (código `1`) si algún servicio de transporte
  queda con veredicto **inseguro**. Es la puerta sin línea base: no necesita nada
  previo, solo el escaneo de hoy.
- **`--fail-on-regression`** — junto a `--compare linea-base.json`, falla (código
  `1`) si algún servicio **empeoró** respecto a un informe JSON anterior (la nota
  baja, o aparecen hallazgos o vulnerabilidades nuevos). Es la puerta con línea
  base: vigila la deriva.
- **`--fail-on {never,critical,high,medium,low,info}`** — falla (código `1`) si se
  informa de algún hallazgo de la gravedad elegida o superior, en cualquier
  servicio o dominio. Es la puerta por gravedad absoluta, más fina que
  `--fail-on-insecure`: `--fail-on critical` solo salta ante lo crítico, `--fail-on
  low` ante casi cualquier cosa. `never` (por defecto) no bloquea nada.
- **`--require-profile <id>`** — falla (código `1`) si el perfil nombrado
  (repetible) queda en algún objetivo como `incumple` o como `sin evaluar`: un
  servicio que no se pudo escanear (que no se evalúa contra ninguna normativa) o un
  objetivo sobre el que no se pudo juzgar el perfil (una normativa de dominio sobre
  un `host:puerto`). Un perfil sin evaluar nunca se presenta como `cumple` ni como
  `incumple`: en el informe y en la tarjeta de la web es `sin evaluar`; solo para el
  código de salida cuenta igual que uno incumplido. Implica evaluarlo, como
  `--profile`.

```yaml
# .gitlab-ci.yml
auditoria-correo:
  image: python:3.12-slim
  script:
    - pip install .
    - mail-server-checker -f inventario.txt --format json,html -o informe
                          --fail-on-insecure -q
  artifacts:
    when: always
    paths: [informe.json, informe.html]
```

## Las tres interfaces

La misma auditoría se ofrece de tres formas, con idéntico resultado:

- **CLI** — la línea de órdenes de este manual (`./mail-server-checker`).
- **MCP** — un servidor JSON-RPC 2.0 por *stdio* para agentes, con
  `mail-server-checker-mcp` (o `python -m mail_server_checker.mcp`). Expone la
  herramienta `scan` (que toma el mismo `argv` que la CLI) y `help`/`list_profiles`/
  `list_plugins`.
- **Web** — una interfaz web de un solo escaneo con `python -m mail_server_checker.web`
  (endurecida: cabeceras de seguridad, cola de trabajos con techo, y un token
  opcional). El `docker-compose.yml` la levanta en contenedor.

## Interfaz web

Una forma **adicional** de usar la herramienta, no un sustituto: el mismo
escaneo, la misma política y los mismos informes, desde un formulario. Cero
dependencias también aquí (el servidor es `http.server` de la biblioteca
estándar). El resultado se ve en la propia página y el informe se descarga en
**cualquiera de los ocho formatos**, en el idioma elegido — un escaneo, todos
los formatos.

```sh
# En local (por defecto escucha solo en 127.0.0.1)
python3 -m mail_server_checker.web
# → http://127.0.0.1:8461/

# En contenedor, de un tirón (usa docker-compose.yml)
make web-up      # construye y arranca en segundo plano → http://localhost:8461/
make web-logs    # sigue el log
make web-down    # para y limpia
```

**Acceso abierto por defecto (sin token, sin usuarios, sin registro).** Es lo
más cómodo para un despliegue interno: cualquiera que alcance el puerto la usa,
en cualquier interfaz. El token es el **único interruptor** que la cierra —
ponlo y cada petición de `/api` exigirá `X-Auth-Token` (comparación en tiempo
constante):

```sh
# Abierta, en tu LAN interna (lo que hace `make web-up` sin más)
docker compose up -d --build
# equivale a:  python3 -m mail_server_checker.web --host 0.0.0.0

# Cerrada con token
MAIL_SERVER_CHECKER_WEB_TOKEN=un-secreto make web-up
# o a mano, sin compose:
docker run --rm -p 8461:8461 -e MAIL_SERVER_CHECKER_WEB_TOKEN=un-token mailserverchecker-web
```

Escanea lo que el contenedor alcance: publicada sin token es una máquina de
SSRF. Úsala en red interna o detrás de tu proxy con TLS; para exponerla, además
del token pon `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` y arranca sin ruta a tus
rangos privados (ver «Seguridad de la web» más abajo).

Lo que en la CLI son opciones de despliegue entra por variables y volúmenes, no
por el formulario (así ningún secreto ni fichero del operador viaja por el
navegador):

| Variable | Equivale a | Qué hace |
|---|---|---|
| `MAIL_SERVER_CHECKER_WEB_TOKEN` | — | Exige `X-Auth-Token` en todo `/api/`. Vacía: acceso abierto. |
| `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` | — | Rechaza cualquier host del escaneo que resuelva a una dirección privada, de loopback, de enlace local o reservada (ver abajo). |
| `MAIL_SERVER_CHECKER_CONFIG` | `--config` | Tu política propia (la misma variable que honra la CLI). |
| `MAIL_SERVER_CHECKER_WEB_PLUGIN_DIR` | `--plugin-dir` | Directorios de plugins de detección, separados por `:`. |
| `MAIL_SERVER_CHECKER_WEB_CA_BUNDLE` | `--ca-bundle` | Raíces propias contra las que validar las cadenas (por defecto, las del sistema). |
| `MAIL_SERVER_CHECKER_WEB_NO_TRUST=1` | `--no-trust` | No evalúa la confianza de los certificados. |
| `MAIL_SERVER_CHECKER_WEB_ALLOW_ACTIVE=1` | permite `--active` | El formulario ofrece las sondas activas (Heartbleed, ROBOT, relé abierto, VRFY/EXPN…). Sin ella, ni aparecen ni se aceptan. |

```sh
# Política y raíces propias
docker run --rm -p 8461:8461 \
  -v $PWD/mi-politica.json:/config/algorithms.json:ro \
  -e MAIL_SERVER_CHECKER_CONFIG=/config/algorithms.json \
  -v $PWD/raices.pem:/roots.pem:ro -e MAIL_SERVER_CHECKER_WEB_CA_BUNDLE=/roots.pem \
  mailserverchecker-web
```

**Qué se ve.** El formulario es corto: los dominios o servidores, una sola lista
de normativas con dos casillas por fila (**evaluar** y **exigir**, más «Todas
las normativas») y el botón. El resto va plegado en «Opciones avanzadas»:
puertos que sondear (`-p`), tiempo de espera, objetivos en paralelo, intentos
por servicio, SNI, servidores DNS, las sondas activas (solo si el despliegue las
permite), la presentación del informe (solo el resumen, explicar cada
algoritmo, omitir la configuración de Postfix/Dovecot y los registros DNS
sugeridos), la ventana del calendario de caducidades (`--expiry-window`) y un
inventario pegado, como el fichero de `-f`. Al escanear, un panel de progreso
dice «n de N» y qué objetivos han terminado (y lo anuncia a los lectores de
pantalla). Al acabar, el resultado se ve **en la misma página**:

- tarjetas con los servicios alcanzables, los inalcanzables (en rojo, con el
  motivo: un servicio caído nunca se presenta como limpio), la peor nota con la
  puntuación media y si se cumplen las normativas exigidas;
- «Arregla primero», los cinco hallazgos críticos o altos que hay que atender
  antes, con «y N más» si hay más;
- un botón por formato de descarga, con una línea que dice para qué sirve cada
  uno;
- el **informe HTML completo**, el mismo que da `--format html`, dentro de un
  marco aislado (`sandbox`).

**Configuración del servidor.** Al final de la página, una sección dice lo que
fija quien administra la web y no se cambia desde el formulario: las sondas activas, la validación de la cadena de certificados, el rechazo de direcciones privadas y reservadas y el token de acceso. Cada
ajuste lleva su estado («Activado»/«Desactivado», con texto), qué supone para tus
escaneos y, en letra pequeña, la variable de entorno con que lo cambia el
administrador. Si las sondas activas no se lanzaron, el resultado y el informe lo dicen: lo que
solo ellas detectan queda sin evaluar, no superado. La validación de la cadena
sale activada solo si el almacén de confianza tiene raíces, y dice cuántas. El informe completo se lee también en un móvil: las cadenas
largas (huellas, nombres de algoritmo, URL) se parten, las tablas se desplazan
dentro de su propia caja (las de algoritmos pasan a tarjetas) y los bloques de
configuración se desplazan solos.

Cambiar de idioma (EN/ES, arriba a la derecha) no pierde nada de lo marcado, y
si hay un resultado en pantalla lo vuelve a mostrar en el idioma nuevo: el
servidor juzga otra vez las mismas observaciones, sin volver a escanear. Los
escaneos de la sesión quedan en una lista para volver a cualquiera de ellos
(mientras el servidor los conserve: los últimos 64). La página sigue el modo
claro u oscuro del sistema y se usa en un móvil. El JSON que se descarga lleva
en `tool.command_line` la orden de la CLI que hace el mismo escaneo. Se quedan
en la CLI, a propósito: el histórico, la comparación y el reanálisis
(`--history`, `--compare`, `--reanalyse`), que viven en ficheros del operador.

**Token.** Con `MAIL_SERVER_CHECKER_WEB_TOKEN` puesto, se abre la página una vez
con `?token=…`: la página lo guarda para esa pestaña, lo quita de la barra de
direcciones y lo manda siempre en la cabecera `X-Auth-Token`, también en las
descargas y en el informe. Nunca viaja en una URL.

**Para sondas.** `GET /healthz` responde `ok` sin token y sin leer disco (es lo
que usa el `HEALTHCHECK` del Dockerfile), y `HEAD` funciona en `/` y
`/healthz`. El API completo está descrito en `mail_server_checker/web/README.md`.

### Seguridad de la web

La capa web está endurecida contra las clases conocidas de ataque, y hay pruebas
que lo fijan (`tests/test_web.py`, `tests/test_web_interface.py`):

- **Nada de agotamiento de recursos.** Todo lo que un anónimo podría inflar tiene
  tope: tamaño del cuerpo (2 MB), número de objetivos, puertos (16, sin repetir),
  servicios por petición (objetivos por puertos, 2048), concurrencia, timeout,
  intentos, servidores DNS y los escaneos simultáneos (más allá, `503`). Un
  `Content-Length` gigante se rechaza con `413` **sin leerlo**. De un dominio se
  escanean como mucho 10 MX y 16 servicios SRV (lo que queda fuera se dice).
- **Ningún trabajo ocupa su ranura para siempre.** Cada conexión, cada servicio y
  las comprobaciones de cada dominio tienen un plazo total de espera a la red (no
  solo por lectura; cuenta la espera, no el reloj de pared), resoluciones de nombres
  incluidas,
  y cada trabajo como mucho 30 minutos: al vencer se detiene, conserva lo medido,
  dice lo que no y queda como `timeout`. Los trabajos en curso nunca se olvidan
  para hacer sitio. Un cliente tiene 15 s para mandar su petición entera, y las
  conexiones que esperan su petición no pasan de 32 (se corta la que más lleva):
  las ociosas o lentas no pueden dejar sin servicio `/healthz`.
- **Cabeceras defensivas** en cada respuesta: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, una `Content-Security-Policy` estricta y
  `Referrer-Policy: no-referrer`. Las descargas son adjuntos; el informe en la
  página lleva su propia CSP con `sandbox`, sin acceso a la página ni al token.
- **El token se compara en tiempo constante** y byte a byte (sin fugas por
  *timing*, y una cabecera con caracteres no ASCII es un `401`, no un fallo), y
  el informe HTML **escapa** todo lo que controla el servidor escaneado — un
  banner hostil no puede inyectar script.
- **El filtro de direcciones internas cubre todo el escaneo.** Con
  `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` no basta con mirar el nombre
  escrito en el formulario: un dominio decide a dónde apuntan sus MX, sus SRV,
  `mta-sts.<dominio>`, autoconfig/autodiscover y las URL de OCSP, CRL y AIA de
  sus certificados. Cada conexión que abre el escaneo pasa por la capa de red de la herramienta, que
  resuelve el nombre, la rechaza si **alguna** dirección es interna y conecta a
  la dirección comprobada (no vuelve a resolver). Una dirección escrita en el
  formulario se rechaza al momento; un nombre lo juzga el trabajo, con sus propios
  plazos, nunca el hilo de la petición (un DNS que no contesta no puede retener el
  servidor web), y uno que apunta dentro termina como error de ese objetivo. Los servidores DNS que pida el
  formulario se filtran igual, y también las consultas por UDP de la resolución
  iterativa de DNSSEC (que siguen las delegaciones del dueño del dominio; la glue
  solo se toma dentro de la zona delegada). «Interna» es toda dirección que no sea
  pública (`not is_global`): también 100.64.0.0/10 (CGNAT), fec0::/10 y la IPv4
  que lleve dentro una IPv6 (mapeada, 6to4, NAT64).
- **Una URL que nombra un certificado se pide como URL, nunca como bytes sin más.**
  Las URL de OCSP, CRL y AIA las elige el servidor escaneado y van a la línea de la
  petición y a la cabecera `Host`, así que solo se toma `http://` con un nombre de
  host o una IP literal y un puerto válido; cualquier carácter de control, espacio,
  DEL o byte no ASCII rechaza la URL (un CR o un LF dejaría al servidor hacer que la
  herramienta mandara peticiones suyas, con su método y sus cabeceras, a cualquier
  host y puerto), un `usuario@` también, y la ruta se codifica con `%`. Una URL
  rechazada no se contacta nunca: el intermedio (`aia`) o la revocación
  (`revocation`) que iba a dar quedan sin medir, como si su servidor no contestara.

Dos cosas no se arreglan en el código, solo en el **borde del despliegue**:

1. **Escanear hosts arbitrarios es la función de la herramienta.** En una red
  interna de confianza, el modo abierto (arriba) es cómodo y legítimo. Expuesta a
  internet es otra cosa —una máquina de SSRF—: ahí ciérrala con
  `MAIL_SERVER_CHECKER_WEB_TOKEN`, activa `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1`
  (defensa en profundidad) y, para la garantía dura, colócala **sin ruta de red**
  a tus rangos internos (un cortafuegos de salida es lo único infalible; el filtro
  de la app solo lo aproxima).
2. **`http.server` es el servidor básico de la stdlib, no un borde endurecido.**
  Para internet, **detrás de un proxy inverso** que termine TLS, limite la tasa y
  rechace peticiones malformadas.

> En una frase: trátala como herramienta **interna** salvo que hayas puesto
> token/filtro **y** un proxy con TLS delante.

## Interfaz MCP

Una **tercera** forma de usar la herramienta, junto a la línea de órdenes y la
web, para que la maneje un **modelo de lenguaje**: un servidor **MCP** (*Model
Context Protocol*). La misma auditoría y los mismos informes que las otras dos,
hablados por **JSON-RPC 2.0 sobre stdio** —un mensaje JSON por línea, el
transporte stdio de MCP—. Cero dependencias también aquí: solo la biblioteca
estándar, **sin SDK ni framework**.

### Requisitos

**Python 3.9 o superior. Nada más** —igual que la CLI—. El servidor MCP no
necesita red para arrancar, ni credenciales, ni un fichero de configuración
propio: se lanza, habla JSON-RPC por su entrada/salida estándar y hereda el
entorno del cliente que lo arranca (así que puede copiarse a un bastión y
registrarse allí, igual que la CLI).

### Instalación

Dos caminos, según prefieras instalar el paquete o usarlo desde el repositorio.

**a) Instalado (recomendado para configurar un cliente).** `pip install .` deja
**dos** comandos en el `PATH`: la CLI y el servidor MCP. Con el comando en el
`PATH`, la configuración del cliente es solo su nombre.

```sh
pip install .            # dentro del repositorio (o `pipx install .`)
mail-server-checker-mcp --version     # comprueba que quedó instalado
```

> Consejo: `pipx install .` lo instala aislado en su propio entorno y deja los
> comandos en el `PATH` global, que es justo lo que un cliente MCP necesita para
> encontrarlos sin activar ningún *virtualenv*.

**b) Desde el repositorio, sin instalar.** Equivale a lo anterior pero ejecutando
el módulo; hay que decirle a Python dónde está el paquete (con `-m` desde la raíz
del repositorio, o con `PYTHONPATH`):

```sh
cd /ruta/a/mailserverchecker
python3 -m mail_server_checker.mcp --version
```

### Configuración en un cliente MCP

El servidor **no se lanza a mano** en un terminal —habla JSON-RPC, no con una
persona—: se **registra su comando** en un cliente MCP, que lo arranca por ti y le
habla el protocolo. La forma canónica, común a casi todos los clientes, es una
entrada bajo `mcpServers`:

```json
{
  "mcpServers": {
    "mail-server-checker": {
      "command": "mail-server-checker-mcp"
    }
  }
}
```

**Claude Desktop.** Edita el fichero `claude_desktop_config.json` (Ajustes →
Developer → Edit Config), añade la entrada de arriba y **reinicia** la aplicación.
Su ubicación:

| Sistema | Ruta |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

**Claude Code.** Regístralo con un comando (elige el alcance con `-s`
`local`/`user`/`project`), o deja un `.mcp.json` en la raíz del proyecto con el
mismo bloque `mcpServers`:

```sh
claude mcp add mail-server-checker -- mail-server-checker-mcp
claude mcp list                     # comprueba que aparece y conecta
```

**Otros clientes** (Cursor, VS Code, Zed…). Todos consumen la misma forma
`command`/`args`/`env`; cambia solo dónde vive el fichero (p. ej. `.cursor/mcp.json`
en Cursor). Consulta la documentación del cliente para la ruta exacta.

**Ollama.** Ollama ejecuta modelos en **local**, pero **no es en sí un host
MCP**: no arranca servidores MCP por su cuenta. Para darle esta herramienta, usa
un cliente o puente MCP que además hable con Ollama. El más directo es **mcphost**
(un host MCP de código abierto que funciona con modelos de Ollama): apunta su
configuración al comando del servidor,

```json
{ "mcpServers": { "mail-server-checker": { "command": "mail-server-checker-mcp" } } }
```

y lánzalo con `mcphost -m ollama:llama3.1 --config ese-fichero.json`. Otros
clientes que combinan Ollama con MCP son oterm, LibreChat y Open WebUI.

**Sin instalar (usando el repositorio).** Si prefieres no instalar el paquete,
apunta el cliente a `python3 -m` y dile en qué directorio ejecutarlo:

```json
{
  "mcpServers": {
    "mail-server-checker": {
      "command": "python3",
      "args": ["-m", "mail_server_checker.mcp"],
      "cwd": "/ruta/a/mailserverchecker"
    }
  }
}
```

> Si tu cliente no admite `cwd`, usa `"env": { "PYTHONPATH": "/ruta/a/mailserverchecker" }`
> en su lugar. Con el paquete **instalado** nada de esto hace falta: basta el
> nombre del comando.

### Comprobar que funciona

Antes de configurar el cliente puedes verificar el servidor a mano: se le pasan
uno o dos mensajes JSON-RPC por la entrada estándar y responde por la salida.

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | mail-server-checker-mcp
```

Debe imprimir dos líneas JSON: la primera con `serverInfo`
(`mail-server-checker-mcp` y la versión), la segunda con la lista de herramientas.
Si en su lugar ves un error de import, el paquete no está en el `PATH`/`PYTHONPATH`
(revisa la instalación). Ya en el cliente, `scan` con `args: ["example.com"]`
lanza una auditoría real.

### Por qué no pierde ninguna opción

La paridad con la CLI es **de construcción, no de mantenimiento**: cada llamada a
una herramienta termina ejecutando el mismo `mail_server_checker.cli.main` que
ejecuta el terminal, con su salida capturada. La herramienta `scan` recibe el
propio `argv` de la CLI, así que **todo lo que hace el comando lo hace el MCP** —no
hay un esquema paralelo que alguien tenga que mantener sincronizado—, **salvo** lo
que lee o escribe ficheros de la máquina: los argumentos los escribe un modelo que
lee lo que mandan los servidores auditados, así que `-f`, `-o`, `--history`,
`--history-report`, `--compare`, `--reanalyse`, `--fail-on-regression`, `--config`,
`--ca-bundle`, `--plugin-dir`, `--export-policy` y `--wizard` se rechazan (en
cualquier forma: abreviadas, con `=` o pegadas). Es una **lista de permitidas**, no de
prohibidas: solo pasan las opciones que dan forma al escaneo y a su informe, y una
opción que la CLI gane mañana queda rechazada hasta que alguien la añada. El informe
es la salida de la herramienta. Esa salida va **delimitada como dato no fiable** (dos líneas con un
mismo testigo aleatorio), y cada llamada tiene un plazo de 15 minutos: al vencer,
el escaneo se detiene y devuelve lo que midió.

### Las herramientas que expone

| Herramienta | Qué hace |
|---|---|
| `scan` | Audita. `args` es el vector de argumentos de la CLI: `["example.com", "--format", "json"]`. Vale cualquier opción del comando salvo las que leen o escriben ficheros (ver arriba). |
| `help` | La ayuda completa de la CLI (todas las opciones), en el idioma elegido (`lang`). |
| `list_profiles` | Lista los perfiles de conformidad disponibles. |
| `list_plugins` | Lista los plugins de detección que se cargarían. |
| `list_vulnerabilities` | Lista las vulnerabilidades conocidas que comprueba la política. |
| `show_policy` | Muestra la política de puntuación activa: clases, pesos, escala de notas y origen. |

Implementa los métodos MCP `initialize`, `tools/list`, `tools/call` y `ping`. Los
**códigos de salida son información, no fallos**: una auditoría de un servidor
débil sale con código distinto de cero **a propósito**, así que una ejecución
completa nunca se informa como error de herramienta —el código se añade al texto—.
`isError` queda para una llamada que no se pudo hacer (argumentos mal formados) o
una excepción inesperada, que se captura para que **una herramienta no pueda tumbar
el servidor**.

> ⚠️ Un MCP le da a un modelo de lenguaje la capacidad de **lanzar auditorías** —y,
> con `--active` en `args`, tráfico más intrusivo—. Rigen los mismos límites
> legales que en la CLI: escanea solo lo que estés autorizado a probar. El servidor
> MCP **no** abre ningún puerto ni escucha en la red (a diferencia de la interfaz
> web): solo habla por stdio con el cliente que lo arranca, así que las variables
> `MAIL_SERVER_CHECKER_WEB_*` **no** le aplican.

## Recetario: un ejemplo por opción

Todo lo que sigue es copiable tal cual. Está ordenado por lo que quieres
conseguir, no por el orden del `--help`.

### La forma más fácil: el asistente

```sh
# Modo interactivo                                   # -w, --wizard
./mail-server-checker --wizard
./mail-server-checker -w

# En español (el asistente, la ayuda y los informes) # --lang
./mail-server-checker --wizard --lang es
./mail-server-checker example.com --lang en          # forzar inglés
```

### Elegir a quién auditar

```sh
# Un dominio entero (descubre sus MX y lee su política DNS)
./mail-server-checker example.com

# Un host y puerto concretos (solo ese servicio de transporte)
./mail-server-checker mx1.example.com:25

# Una dirección de correo (se usa su dominio), o varias metas a la vez
./mail-server-checker admin@example.com otro.example

# Puertos por defecto para las metas que no lo fijan              # -p, --port
./mail-server-checker example.com -p 25,465,587,993,995

# Desde un fichero de inventario (o desde stdin)                  # -f, --file
./mail-server-checker -f inventario.txt
printf '%s\n' example.com otro.example | ./mail-server-checker -f -

# SNI forzado para una IP fijada                                  # --sni
./mail-server-checker 192.0.2.10:25 --sni mx.example.com
```

### Ajustar el escaneo

```sh
# Más tiempo por conexión y más paralelismo          # -t, --concurrency
./mail-server-checker -f inventario.txt -t 15 --concurrency 8

# Sondas activas (solo contra servidores autorizados) # --active
./mail-server-checker mx.example.com:25 --active

# Reintentar un objetivo mientras siga inalcanzable   # --retries
./mail-server-checker -f inventario.txt --retries 3

# Usar un resolutor concreto para las consultas DNS   # --dns-server
./mail-server-checker example.com --dns-server 9.9.9.9 --dns-server 1.1.1.1

# Silenciar o expandir el progreso por servicio       # -q/--quiet, -v/--verbose
./mail-server-checker -f inventario.txt --quiet
./mail-server-checker -f inventario.txt --verbose
```

### Confianza del certificado

```sh
# Raíces propias en lugar del almacén del sistema     # --ca-bundle
./mail-server-checker mx.interna.example.com:25 --ca-bundle ./ca-interna.pem

# No validar la cadena contra ningún almacén          # --no-trust
./mail-server-checker example.com --no-trust
```

### Conformidad, política y plugins

```sh
# Evaluar contra normativas concretas                 # --profile
./mail-server-checker example.com --profile mozilla --profile pci
./mail-server-checker example.com --profile all      # todas las incluidas
# sin --profile no se evalúa ninguna, y el informe lo dice en una línea
./mail-server-checker --list-profiles                 # --list-profiles

# Exigir que cada objetivo cumpla un perfil (puerta)  # --require-profile
./mail-server-checker -f inventario.txt --require-profile mozilla-modern

# Puntuar con una política propia, o volcarla y salir  # --config, --show-policy
# (sin --config: $MAIL_SERVER_CHECKER_CONFIG, ./mail-server-checker.json, ~/.config, /etc)
./mail-server-checker example.com --config mi-politica.json
./mail-server-checker --show-policy

# Volcar la política efectiva a un fichero y salir     # --export-policy
./mail-server-checker --export-policy mi-politica.json

# Listar las vulnerabilidades que comprueba la política # --list-vulnerabilities
./mail-server-checker --list-vulnerabilities

# Cargar plugins de detección propios                 # --plugin-dir
./mail-server-checker example.com --plugin-dir ./mis-plugins
./mail-server-checker --list-plugins                  # --list-plugins
```

### Informes

```sh
# Varios formatos de una pasada (base + sufijo)       # --format, -o
./mail-server-checker -f inventario.txt --format json --format html -o informes/auditoria
# …crea informes/ y anuncia «Escrito informes/auditoria.json» y «… .html» por la salida
# de error (-q los calla); sin -o, varios formatos son un error

# El inventario criptográfico de PCI DSS 12.3.3        # --format inventory
./mail-server-checker -f inventario.txt --format inventory -o inventario-cripto

# Leerlo en pantalla y archivarlo a la vez: console siempre va a la pantalla
./mail-server-checker example.com --format console,html -o auditoria

# Comparar con una línea base y fallar si empeora      # --compare, --fail-on-regression
./mail-server-checker example.com --format json -o base.json
./mail-server-checker example.com --compare base.json --fail-on-regression

# Puerta de CI sin línea base: fallar si algo queda inseguro   # --fail-on-insecure
./mail-server-checker example.com --fail-on-insecure

# Puerta por gravedad absoluta: fallar ante lo crítico # --fail-on
./mail-server-checker example.com --fail-on critical

# Solo el resumen, o con las notas por algoritmo, o con color # -s, --notes, --color
./mail-server-checker -f inventario.txt -s
./mail-server-checker example.com --notes
./mail-server-checker example.com --color always | less -R   # o --color never / --no-color

# Qué se me caduca, y en cuánto tiempo                 # --expiry-window
./mail-server-checker -f inventario.txt                 # los próximos 90 días
./mail-server-checker -f inventario.txt --expiry-window 30   # solo el mes que viene
./mail-server-checker -f inventario.txt --format json -o auditoria
# …y en auditoria.json, la clave `expiring` con la misma lista

# Sin el bloque de configuración sugerida (consola y HTML) # --no-config-suggestions
./mail-server-checker example.com --no-config-suggestions
./mail-server-checker example.com --format text -o informe   # el texto lo lleva siempre

# Serie histórica de notas por servicio, y su movimiento # --history, --history-report
./mail-server-checker -f inventario.txt --history historial.jsonl        # añade al histórico, además del informe
./mail-server-checker -f inventario.txt --history historial.jsonl --history-report
```

### Información

```sh
./mail-server-checker --version                       # --version

# Qué es esto: sin objetivos, sin red                 # --explain
./mail-server-checker --explain SPF-NEUTRAL
./mail-server-checker --explain DMARC-NONE --lang es
./mail-server-checker --explain tls1_0 --explain SWEET32   # repetible
./mail-server-checker --explain nist-sp-800-177       # también una normativa
./mail-server-checker --explain RC4                   # RC4 nombra dos cosas: salen las dos
./mail-server-checker --explain rc4 --format json     # compone con --format
```

## Guías

| Guía | Qué explica |
|---|---|
| [`seguridad-del-correo.md`](seguridad-del-correo.md) | Qué es cada característica de seguridad del correo (STARTTLS, SPF, DKIM, DMARC, DANE, MTA-STS, TLS-RPT), por qué importa, cómo se ve un problema y qué comprueba la herramienta. Para quien no las conoce. |
| [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) | Cómo se convierte lo que ofrece un servicio en la nota A+…F: las clases, los pesos, los topes y la fuerza en bits. |
| [`desarrollo.md`](desarrollo.md) | Cómo está construida la herramienta por dentro (el mapa del paquete, el motor portado, la costura `connect`) y sus puertas de calidad (cero dependencias, ruff/mypy, 100 % de cobertura). |
| [`plugins.md`](plugins.md) | Los **plugins de detección**: lo que una regla de datos no puede calcular ni correlacionar. Las dos garantías, el contrato de la `ServerView`, y los tres tipos (`check`/`vulnerability`/`fleet`), con un manual por tipo ([check](plugin-check.md), [vulnerability](plugin-vulnerability.md), [fleet](plugin-fleet.md)). |
| [`politica-algoritmos.md`](politica-algoritmos.md) | La política de **algoritmos** (`data/algorithms.json`): qué opina la herramienta de cada versión de TLS, suite, grupo, firma y certificado — las seis categorías, la clasificación de suites por etiquetas, la fuerza en bits y los topes de nota. |
| [`politica-puntuacion.md`](politica-puntuacion.md) | La **puntuación** completa: de qué se parte para cada nota (A+…F), los puntos de cada categoría, los pesos, la escala, todos los topes, qué hace «inseguro» un servicio, las notas por servicio y cómo se resumen por dominio y por escaneo (media, peor nota), con ejemplos calculados por el motor. |
| [`politica-configuracion.md`](politica-configuracion.md) | La **configuración sugerida**: de qué hallazgo sale cada directiva de Postfix/Dovecot y cada registro DNS, qué cierra y qué no, cuándo sale en cada formato, el plan de remediación del parque y un ejemplo trabajado. |
| [`politica-vulnerabilidades.md`](politica-vulnerabilidades.md) | La política de **vulnerabilidades**: cómo se escribe cada CVE como un dato (la gramática `protocol`/`cipher_tag`/`version`/`needs_config`/`all`/`any`/`not` y el campo `affects`), las que se observan en el cable, las que se deducen de la versión del saludo (sin determinar si el saludo no trae la revisión del paquete) y las que se dejaron fuera por no poder verificarlas. |
| [`politica-normativas.md`](politica-normativas.md) | La **conformidad** con normas publicadas (Mozilla, BSI, PCI, NIST, FIPS, CNSA, ENS, ANSSI, ISO): qué es un perfil, cómo se usa (`--profile`/`--list-profiles`), los estados cumple/falla/sin-evaluar, y los 12 perfiles cripto que trae. |
| [`uso-avanzado.md`](uso-avanzado.md) | Las opciones **avanzadas** con recetas: sondeo activo (`--active`), vigilancia de regresiones (`--compare`/`--history`/`--fail-on-regression`/`--fail-on-insecure`), reanálisis de un informe guardado (`--reanalyse`), política a medida (`--config`/`--show-policy`), confianza del certificado (`--ca-bundle`/`--no-trust`), concurrencia, SNI y plugins externos. |

> Este índice crece con las fases siguientes (guías de política de conformidad).
