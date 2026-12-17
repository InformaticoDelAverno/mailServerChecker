# Uso avanzado

> **English:** esta guía también está en [inglés](../en/uso-avanzado.md).

El [manual](README.md) cubre el uso básico: pasar dominios o `host:puerto`, elegir
puertos e idioma, y los formatos de informe. Esta guía reúne las opciones avanzadas
—sondeo activo, vigilancia de regresiones, política a medida, confianza del
certificado, concurrencia, SNI y plugins externos— con recetas para cada una.

## Sondeo activo (`--active`)

Por defecto la herramienta es **pasiva**: mide lo que un servidor presenta sin
provocarlo. `--active` añade sondas **manipuladas y potencialmente disruptivas**:
Heartbleed, inyección CCS, ROBOT, renegociación de cliente, Logjam (DH débil),
revocación del certificado (OCSP/CRL), relé abierto y enumeración de usuarios
(`VRFY`/`EXPN`).

La revocación se pregunta para **cada certificado de la cadena enviada**: la hoja y cada
intermedio, a su emisor (el siguiente certificado enviado o, si el servidor no manda la
raíz, la del almacén de confianza), por OCSP o CRL, probando las URL `http://` en orden. Un
intermedio revocado revoca todo lo que emitió (RFC 5280 §6.3): `CERT-REVOKED` y nota F. No
se pregunta por una raíz (autofirmada: el sujeto es el emisor *y* su propia clave verifica la
firma); un certificado autoemitido firmado con otra clave (una renovación de clave de CA) es
un intermedio como cualquier otro.

«No revocado» exige una respuesta auténtica con estado. Una respuesta OCSP sin él
(`tryLater`, no auténtica, caducada, `unknown`) no lo es, y se pregunta la siguiente URL. Una
CRL solo se usa si está vigente, es completa (no una delta), no lleva extensiones críticas
que la herramienta no procese y su punto de distribución emisor es el preguntado y admite
este tipo de certificado (RFC 5280 §5.2, §6.3.3); de una CRL indirecta solo cuentan las
entradas de su propio emisor (`certificateIssuer`), y un punto que nombra otro emisor de CRL
(`cRLIssuer`) no se sigue; las CRL de los puntos de distribución del
certificado tienen que cubrir, juntas, todos los motivos de revocación. Se prueban como mucho
4 URL `http://` de cada tipo (caIssuers, OCSP, CRL) por certificado, y las demás se dicen. Un
certificado cuyo estado no resolvió ninguna fuente da `CERT-REVOCATION-UNKNOWN`, con el
motivo, y `revocation` queda sin medir (informe incompleto) —salvo que solo nombre URL
`ldap://`, o que la confianza no se evalúe (`--no-trust`) y su emisor no se enviara—; nunca
«bueno».

```sh
./mail-server-checker mx.example.com:25 --active
```

**Úsalo solo contra servidores que estés autorizado a probar.** La herramienta
imprime un aviso al activarlo. Ninguna de estas sondas envía un correo real: la de
relé abierto llega hasta `RCPT TO` entre dominios reservados y **nunca** manda `DATA`.

**Cada sonda ofrece lo que el servidor acepta.** Heartbleed, la inyección de CCS, la
renegociación y la inyección STARTTLS saludan con la mejor versión de TLS 1.0-1.2 que el
escaneo midió, las suites y los grupos que el servidor aceptó y, detrás, todo lo que el
cliente de la herramienta sabe completar: ECDHE sobre X25519, P-256, P-384, P-521 y las
Brainpool; DHE; RSA estático; con AES-GCM, ChaCha20-Poly1305 o AES-CBC con HMAC, en TLS
1.0, 1.1 o 1.2. Un servidor que solo acepta CBC, o solo P-384 y AES-256-GCM (lo que
recomienda BSI TR-02102-2), se sondea igual. Si aun así una sonda no completa su saludo, queda
**sin comprobar**, con el motivo: el detalle del servicio lo dice («Sondas activas sin
comprobar»), todos los formatos lo avisan (`probes_not_tested` en JSON y CSV, el aviso
`probes-not-tested` en SARIF y OpenMetrics), las sondas activas quedan sin medir (informe
incompleto, salida 3) y ningún perfil pasa. Nunca se da por «no vulnerable». Un servicio
solo TLS 1.3 no recibe las sondas de TLS 1.0-1.2: lo que buscan no existe en TLS 1.3.

ROBOT se lanza en cada versión de TLS 1.0-1.2 en la que el servicio aceptó una suite de RSA
estático (`TLS_RSA_WITH_*`), ofreciendo esas suites y con los registros y el premaster en esa
versión: se encuentra un oráculo con AES-CBC-SHA256, con 3DES o solo en TLS 1.0. Una sonda que
no llegó a ponerle un padding al servidor (eligió otra suite u otra versión, no hubo vuelo, o
rechazó cada vector con `protocol_version`) queda sin comprobar; un reset tras el
ClientKeyExchange es una respuesta (el oráculo «alerta frente a reset» del artículo ROBOT). Se
manda el vuelo completo (ClientKeyExchange, ChangeCipherSpec y Finished), no el corto: con el
corto, un servidor sano espera el resto en silencio y cada vector cuesta un `--timeout`. La inyección de CCS no da por
vulnerable a un servidor solo porque mantenga la conexión tras el ChangeCipherSpec prematuro:
le manda un registro más, que uno vulnerable no puede descifrar (`bad_record_mac`) y uno que
solo esperaba rechaza; si vuelve a callar, queda sin comprobar. En un servicio solo SSL 3.0,
Heartbleed, CCS, ROBOT y la renegociación, que no hablan SSL 3.0, quedan sin comprobar con el
motivo `version`.

En TLS 1.3 las sondas que completan el saludo (certificado, firmas, grapado OCSP, 0-RTT,
certificado de cliente, SASL dentro de TLS) ofrecen X25519, P-256 y P-384; a un servidor que solo
acepta otro grupo medido (P-521, X448, una curva Brainpool de RFC 8734 o un grupo de RFC 7919) se
lo ofrecen todas a solas, así que todo eso se mide. Toda sonda, también las activas (renegociación, inyección STARTTLS, ROBOT), responde a una
petición de certificado de cliente con un Certificate vacío; si el servidor lo exige, la sonda
queda sin probar con el motivo `client-certificate`. Unos parámetros DHE que no forman un grupo
(generador 1 o p-1, «primo» par) son el grupo `DHE-not-a-group`, inseguro. Las sondas de TLS
1.0-1.2 ofrecen la versión,
las suites y los grupos medidos. Ninguna ofrece ALPN. Si una sonda no completa el saludo, lo que
mide queda sin medir y el escaneo, incompleto, con el motivo real (`unsupported`, `too-long` o
`client-certificate` en `unmeasured_causes`). A una petición de certificado de cliente se
responde con un Certificate vacío: si el servidor solo lo pide, el 0-RTT y los mecanismos SASL
dentro de TLS se leen; si lo exige, quedan sin medir con `client-certificate`. Las suites
Camellia, ARIA y AES-CCM se enumeran tras las del catálogo en cada versión de TLS 1.0-1.2 que
contesta, junto a otras o solas. Toda sonda de TLS 1.0-1.2 (el grupo DHE, la preferencia de
cifrado, las defensas, el certificado, las sondas activas) ofrece primero las suites que aceptó
la enumeración y después las demás que conoce; ninguna lleva una lista propia. Si todas las
versiones rechazan todas las suites, las versiones quedan sin medir. Lo mismo vale para suites,
grupos y firmas, y el inventario da el motivo de cada cosa: el detalle dice «sin medir
(motivo)» y en el JSON `supported: false` con `protocols` en `unmeasured` significa «sin
medir». Nunca salen «ninguna». Lo que no se mide por un motivo que no es la red (un saludo que el cliente propio no
completa, una respuesta demasiado larga) lo dice `SCAN-INCOMPLETE` con su motivo, sin
aconsejar un `--timeout` mayor, y el JSON lo guarda en `unmeasured_causes`.

## Vigilar la regresión en CI (`--compare`, `--history`, `--fail-on-regression`, `--fail-on-insecure`)

Guarda un informe JSON como **línea base** y, en cada ejecución posterior, compara
contra él para ver qué ha cambiado:

```sh
./mail-server-checker example.com --format json -o base.json      # línea base
./mail-server-checker example.com --compare base.json             # qué cambió
```

`--history FICHERO` va **acumulando** cada ejecución en un fichero JSON-Lines, en
silencio; `--history-report` muestra además la tendencia de nota de cada servicio y
cómo se ha movido el parque. Cada línea guarda si el escaneo fue parcial
(`incomplete`, `unmeasured`): su nota es solo un techo y se muestra como `≤A+`, así que un
paso de F a `≤A+` no cuenta como mejora sino como «no comparable», contado aparte; sí cuenta
como empeoramiento un techo por debajo de la nota medida antes. `--compare` hace lo mismo:
con un lado parcial, la nota sale con `≤` y solo se afirma un cambio que se sostiene sea lo
que sea lo no medido, y lo que falta en un escaneo parcial se dice «no aparece, pero este
escaneo es parcial», nunca «resuelto» ni «ya no lo ofrece». Lo no medido sale de una sola
fuente para los dos lados: lo que cada servicio no pudo medir, las sondas activas no lanzadas
(sin `--active`), la confianza sin evaluar (`--no-trust` o sin almacén) y las consultas de la
política del dominio sin respuesta. Así, ni una vulnerabilidad de sonda activa desaparece
«resuelta» porque hoy no se lanzaron las sondas, ni aparece «NUEVA» frente a una línea base
que no las lanzó; pero una vulnerabilidad nueva en algo que la línea base sí midió es
regresión aunque esa línea base esté incompleta en otra cosa (por ejemplo, solo en CAA).
`--fail-on-regression` sigue
saltando con una regresión en lo medido (un hallazgo nuevo, un techo peor que la nota de
antes). El lector es tolerante: una línea dañada (un escaneo
cortado a medias) o ajena se salta, y la siguiente ejecución no se pega a ella. Un
reanálisis no se añade a la serie (`--reanalyse` con `--history` se rechaza con
código `2`): no ha observado nada nuevo. Para una **puerta de CI**, combina
`--compare` con `--fail-on-regression`: el proceso termina con código `1` si algún
servicio o dominio ha empeorado —también un servicio **nuevo** con nota insegura—,
de modo que el *pipeline* falla ante un retroceso.

Si el informe sale por la salida estándar en un formato que lee un programa
(`--format json` sin `-o`, por ejemplo), la comparación y el histórico van a la
salida de error: el JSON sigue siendo JSON.

```sh
./mail-server-checker example.com --compare base.json --fail-on-regression
```

Para que la línea base avance sola, la misma ejecución puede escribir su informe encima:
la línea base se lee **antes** de escribir nada, así que se compara con la ejecución
anterior, nunca consigo misma. Y si la línea base fue parcial, lo que no midió no aparece
ahora como «nuevo» (ni cuenta como regresión): sale como «no comparable».

```sh
./mail-server-checker example.com --format json -o base.json --compare base.json --fail-on-regression
```

`--fail-on-insecure` es una puerta de CI **sin línea base**: el proceso termina
con código `1` si algún servicio escaneado obtiene el veredicto **INSEGURO**,
con independencia de comparaciones. Úsalo para bloquear el *pipeline* en cuanto
un servicio quede inseguro, sin tener que mantener un `base.json`.

```sh
./mail-server-checker example.com --fail-on-insecure
```

## El calendario de caducidades (`--expiry-window`)

Un hallazgo avisa de que un certificado ha caducado, o de que le queda poco. La
pregunta que hace de verdad quien administra es la otra: **«¿qué se me caduca en
los próximos noventa días?»**. Esa respuesta no cabe en un hallazgo, porque un
hallazgo es de un servicio y la respuesta es de toda la ejecución.

Por eso el calendario es una **sección del informe**, justo debajo del resumen:
una sola lista, ordenada por la fecha, con lo más próximo primero y lo que **ya
ha caducado delante y marcado `caducado`**. Cada entrada dice **qué** caduca (el
certificado, por su asunto), **dónde** (el dominio y el servicio que lo presentó)
y **cuándo** (la fecha), con los días que quedan.

```sh
./mail-server-checker -f inventario.txt                       # los próximos 90 días
./mail-server-checker -f inventario.txt --expiry-window 30    # solo el mes que viene
./mail-server-checker -f inventario.txt --expiry-window 365   # el año entero
```

Tres cosas que conviene saber:

- **La sección se dibuja siempre.** Cuando no cae nada en la ventana, lo dice
  («Nada caduca en los próximos 90 días»). Esa frase es la prueba de que la
  comprobación se hizo; sin ella, el lector no puede distinguir un parque limpio
  de una comprobación que nadie ejecutó.
- **Entra la cadena, no solo la hoja.** Un certificado intermedio que caduca tumba
  el servicio exactamente igual que el del servidor, y la herramienta ya lo fecha.
- **Los días se cuentan desde el instante del escaneo**, no desde hoy. Es la
  fecha que guarda el informe (y que un `--reanalyse` conserva apuntando al
  escaneo **original**): rejuzgar un informe de hace seis meses no puede regalarle
  seis meses de vida a un certificado, y dibujar dos veces el mismo informe da los
  mismos días.

En JSON la misma lista viaja en la clave **`expiring`**, sobre la misma ventana,
con `days` **con signo** (negativo = ya caducado) e `expired` al lado; el CSV y el
SARIF no la llevan, porque son formatos de una fila por hallazgo y esto no es un
hallazgo.

```sh
./mail-server-checker -f inventario.txt --format json -o auditoria
```

## Reanalizar un informe guardado (`--reanalyse`)

Cuando sale una CVE o cambia una norma, la pregunta es si el parque sigue
aprobando —y contestarla reescaneando exige acceso, permiso y ventana—. Pero el
informe JSON no guarda solo veredictos: guarda **las observaciones en crudo**
(las versiones y suites que ofrecía cada servicio, su certificado, su estado DANE
y CAA, y el SPF/DKIM/DMARC/MTA-STS/TLS-RPT que publicaba el dominio). Con eso se
puede volver a juzgar, sin red.

```sh
./mail-server-checker example.com --format json -o auditoria.json   # hace meses
./mail-server-checker --reanalyse auditoria.json                    # hoy, sin red
```

La opción es **repetible** (varios informes en una sola salida) y compone con
`--profile`, `--lang`, `--format`, `-o`, `--fail-on`, `--fail-on-insecure` y
`--require-profile`. Es **incompatible** con dar objetivos o `--file`: no hay
escaneo, así que un objetivo se ignoraría en silencio —y un objetivo ignorado es
un servicio que alguien cree auditado—; se rechaza con código `2` explicando cuál
de los dos sobra.

El **asistente** (`-w` / `--wizard`) también lo ofrece: su primera pregunta es si
la ejecución escanea servidores o vuelve a juzgar informes guardados. Si eliges lo
segundo, pide los ficheros de informe —uno por línea— y se salta todo lo que solo
tiene sentido con una conexión viva, así que la orden que construye siempre es una
de las que esta opción admite.

El uso que más vale es enfrentar el veredicto de hoy con el que quedó registrado:

```sh
./mail-server-checker --reanalyse auditoria.json --compare auditoria.json
```

### Las dos reglas de honradez

**Un informe reanalizado nunca puede confundirse con uno recién escaneado.** Los
formatos legibles abren con una cabecera que lo dice, nombra el fichero de origen
y da **la fecha del escaneo original**; el JSON lo lleva en `reanalysed_from`
(cada origen con su fecha y su versión de esquema) y mantiene en `scanned_at` la
fecha en que se observó, no la de hoy. Una auditoría fechada hoy sobre
observaciones de hace seis meses, sin decirlo, es una mentira con formato de
informe.

**Lo que no se puede recalcular se declara, no se omite.** Si el informe guardado
no trae una observación que hoy haría falta —porque la sonda no se ejecutó
entonces, o porque el esquema de entonces no tenía campo para ella—, ese juicio
sale bajo **«Sin reevaluar»**, nunca como «limpio». Esto importa sobre todo en lo
que depende del DNS firmado: si no se guardó si una respuesta venía autenticada,
aquí no se puede volver a afirmar que lo estaba.

Siempre se declaran, porque ninguna de las dos cosas se puede hacer sin red:

| Comprobación (id en JSON) | Por qué no se rehace |
|---|---|
| DNSSEC de la zona (`dnssec-zone`) | Si la zona está firmada, y con qué, se lee en vivo de la delegación. |
| consultas DNS en vivo (`dns-live-lookups`) | El DNS inverso de cada MX, su *aliasing* y la autorización de informes DMARC externos son respuestas de consultas en vivo. |
| autoconfiguración de clientes (`client-provisioning`) | Los extremos SRV/autoconfig/autodiscover hay que descargarlos. |
| certificado de la política MTA-STS (`mtasts-policy-certificate`) | El certificado que sirve la política MTA-STS no está en el informe. |
| sondas activas (`active-probes`) | Las sondas de `--active` envían tráfico. |
| ruta de certificación (`certification-path`) | La cadena de certificados no se guarda, así que la ruta no se reconstruye contra el almacén de confianza de hoy. |
| plugins (`plugins`) | No se ejecutan sin red. |

El informe nombra cada comprobación en su idioma («sondas activas», «ruta de certificación»…); el id de la tabla queda en el JSON y el SARIF.

Lo que esas comprobaciones hallaron en su día **se arrastra** en vez de
desaparecer, y se lee en el idioma del informe como cualquier otro hallazgo: el
identificador que el catálogo conoce se vuelve a decir en castellano —título,
explicación, solución y las líneas de evidencia—, recuperando del texto guardado
los valores que lleva dentro (el host, los bits, la dirección), así que no se
inventa nada. Vale en las dos direcciones: un informe registrado en castellano se
lee igual de bien para rendirlo en inglés.

Solo se **cita** literalmente lo que esta herramienta no sabe decir: un hallazgo
de un plugin de terceros, cuyas palabras son del plugin y no del catálogo. Esos
salen entre comillas angulares y con la marca «cita del escaneo original», para
que se lean como lo que son —una cita— y no como una fuga de idioma.

### Versión de esquema

El JSON lleva `schema_version` en la raíz. Un documento que declare una versión
que esta compilación no entiende —o una más nueva— se rechaza
(«schema_version 99 no admitida»), y uno **sin** la clave también («no lleva schema_version»):
todo informe de esta herramienta la lleva.

Un informe se lee como cualquier entrada: un campo del tipo equivocado, uno obligatorio que
falta, un puerto fuera de 1-65535 o un número de miles de cifras se rechaza con código `2`,
tras «no se puede leer el informe a reanalizar X:» y en el idioma de `--lang` (p. ej. «el
campo 'results[0].endpoints[0].port' tiene un valor de un tipo que no se espera»,
`results[0].endpoints[0].port: puerto fuera de rango` o «el número es demasiado largo»); un
JSON que no es un informe de esta herramienta, «no parece un informe de esta herramienta».
Solo el texto del sistema operativo que no tiene traducción se cita entre paréntesis.

## Política a la carta (`--config`, `--show-policy`)

La nota sale de `data/algorithms.json` (ver [política de algoritmos](politica-algoritmos.md)).
Con `--config` puedes puntuar con tu propia copia —para endurecer la escala, cambiar
pesos o topes, o adaptar la clasificación a tu normativa— sin tocar la incluida:

```sh
./mail-server-checker example.com --config mi-politica.json
```

Sin `--config`, la política se busca —como en las herramientas hermanas— en este
orden, y se usa la primera que exista:

1. el fichero que nombre la variable `MAIL_SERVER_CHECKER_CONFIG`;
2. `./mail-server-checker.json`, en el directorio de trabajo;
3. `~/.config/mail-server-checker/algorithms.json`;
4. `/etc/mail-server-checker/algorithms.json`;
5. la copia incluida en el paquete.

`--export-policy` escribe la copia de partida y recuerda cómo hacerla la de por
defecto. `--show-policy` vuelca lo que la política reconoce (categorías, pesos,
notas, protocolos, grupos, firmas, etiquetas, topes y vulnerabilidades), de qué
fichero se ha leído y el orden de búsqueda con el elegido marcado, y termina;
respeta `--config` y `--lang`, así que sirve para revisar una política a medida
antes de usarla —o para ver por qué no se está usando—. El informe JSON guarda
en `policy` el nombre, la versión y el fichero con que se juzgó.

## Confianza del certificado (`--ca-bundle`, `--no-trust`)

Por defecto la cadena del certificado se valida contra el **almacén de confianza del
sistema**. Con `--ca-bundle` la validas contra un *bundle* de CAs propio (PEM) —útil
para una PKI interna—; con `--no-trust` no se evalúa la confianza contra ningún
almacén y solo se enumera la criptografía (la cadena no puede completarse por AIA ni
recibir la nota de confianza).

Un `--ca-bundle` que no existe, que no se puede leer o que no contiene ningún certificado PEM
es un error de uso (código `2`), no un almacén vacío. Si no hay `--ca-bundle` y el sistema no
tiene almacén de CA, la confianza tampoco se evalúa, pero no en silencio: el informe lleva
`trust_evaluated: false`, el aviso «no se encontró ningún almacén de CA» en todos los formatos,
y cada servicio con certificado queda sin medir del todo (`trust`), así que su nota es solo
un techo. Aun sin almacén (y con `--no-trust`), una firma de la cadena presentada que no
verifica con la clave del siguiente certificado se ve igual: `CERT-BAD-SIGNATURE` y nota F.

```sh
./mail-server-checker mx.interna.example.com:25 --ca-bundle ca-interna.pem
```

## Concurrencia (`--concurrency`)

Cada objetivo es E/S independiente, así que se pueden escanear varios a la vez. El
orden del informe se conserva; los plugins de flota siguen corriendo una sola vez al
final.

```sh
./mail-server-checker -f dominios.txt --concurrency 8
```

## SNI para direcciones fijadas (`--sni`)

Una IP no lleva nombre, así que al auditar `192.0.2.10:25` el servidor no sabe qué
certificado servir. `--sni` envía el nombre esperado en la extensión SNI de TLS para
que presente el certificado correcto:

```sh
./mail-server-checker 192.0.2.10:25 --sni mx.example.com
```

## Plugins desde un directorio (`--plugin-dir`)

Además de los plugins incluidos, `--plugin-dir` (repetible) carga detecciones
propias desde un directorio. Por seguridad (como `StrictModes` de OpenSSH), el
directorio, cada plugin y **todos los directorios por encima** hasta `/` tienen que ser
tuyos o de root y **no ser escribibles por el grupo ni por otros** (un directorio de
root con el bit *sticky*, como `/tmp`, vale como padre); un enlace simbólico se juzga
por su destino. El diseño y los tres tipos de plugin se explican en
[plugins](plugins.md).

```sh
./mail-server-checker example.com --plugin-dir ./mis-plugins
```
