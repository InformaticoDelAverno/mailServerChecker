# Manual de mailServerChecker (español)

> **English:** este manual también está en [inglés](../en/README.md).

**mailServerChecker** audita la seguridad de un servidor de correo: la
**criptografía del transporte** (TLS/STARTTLS en SMTP, IMAP y POP3, el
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

La herramienta separa **dos niveles**, las dos mitades de la seguridad del correo:

- **Por servicio** (cada MX en su puerto) — una línea encabezada por
  `[nota/veredicto]`, con las versiones de TLS, las suites, los grupos, la postura
  post-cuántica, las firmas, la fuerza en bits y el certificado. Debajo, los
  **hallazgos** (`-`) y las **vulnerabilidades** (`!`) de ese servicio. Un servicio
  **sin STARTTLS** es directamente `F / inseguro`.
- **Por dominio** — los registros MX y una línea por cada política (SPF, DMARC,
  TLS-RPT, MTA-STS, DKIM), más los **hallazgos de dominio** (por ejemplo
  `DMARC-NONE`, `SPF-SOFTFAIL`, `MTASTS-MISSING`).

La nota por servicio se explica en detalle en
[**Cómo se calcula la nota**](como-se-calcula-la-nota.md).

## Opciones

| Opción | Qué hace |
|---|---|
| `-p`, `--port` | Puerto(s) por defecto para las metas que no lo fijan (p. ej. `-p 25,465,587`). |
| `-f`, `--file` | Lee metas de un fichero (repetible); `-` es la entrada estándar. |
| `-t`, `--timeout` | Tiempo máximo por conexión, en segundos (por defecto 6). |
| `--format` | Formato(s) del informe: `console` (por defecto), `text`, `html`, `json`, `csv`, `sarif`, `openmetrics` (separados por comas). |
| `-o`, `--output` | Escribe el informe a un fichero (con varios formatos, uno por sufijo). |
| `--lang` | Idioma del texto legible: `en` (por defecto) o `es`. |
| `--list-profiles`, `--list-plugins` | Listan los perfiles de conformidad y los plugins disponibles. |
| `--list-vulnerabilities` | Lista las vulnerabilidades que comprueba la política (id, gravedad, nombre y referencias), y termina. |
| `--wizard` | Construye la orden respondiendo preguntas, y la ejecuta. |
| `--fail-on` | Falla (código `1`) si se informa de algún hallazgo de esa gravedad o superior: `never`, `critical`, `high`, `medium`, `low`, `info` (por defecto `never`). |
| `--require-profile` | Exige que cada objetivo cumpla el perfil nombrado (repetible); falla si alguno no lo cumple. |
| `-q`, `--quiet` / `-v`, `--verbose` | Silencia o expande el progreso por servicio en la salida de error. |
| `--color`, `--no-color` | Fuerza o desactiva el color del informe en la terminal (por defecto, automático según sea un terminal). |
| `--summary-only` | Imprime solo el resumen de una línea por servicio, sin el detalle de cada uno. |
| `--notes` | Añade al informe de texto las explicaciones por algoritmo de la política. |
| `--history-report` | Con `--history`, muestra cómo se movieron las notas del parque entre los escaneos registrados. |
| `--export-policy` | Escribe la política efectiva a un fichero y termina (`--config` elige el origen). |
| `--retries` | Reintenta un objetivo mientras siga inalcanzable (por defecto 1, es decir, sin reintento). |
| `--dns-server` | Resolutor para las consultas MX/SPF/DKIM/DMARC/DANE/DNSSEC (repetible; anula el del sistema). |
| `--version` | Imprime la versión y termina. |

Las opciones **avanzadas** —`--active`, `--compare`/`--history`/`--history-report`/`--fail-on`/`--fail-on-regression`/`--fail-on-insecure`,
`--require-profile`, `--config`/`--show-policy`/`--export-policy`, `--ca-bundle`/`--no-trust`, `--concurrency`,
`--retries`, `--dns-server`, `--sni`, `--summary-only`/`--notes`/`--color`/`--no-color`/`-q`/`-v` y
`--plugin-dir`— se explican con recetas en [**Uso avanzado**](uso-avanzado.md).

## Formatos de informe

- **`console` / `text`** — el resumen legible para una persona en la terminal.
- **`html`** — un informe autocontenido en un fichero (sin recursos externos), para
  compartir o archivar; se adapta al tema claro/oscuro.
- **`json`** — el informe completo, para automatizar (toda la estructura del escaneo).
- **`csv`** — una fila por servicio, para una hoja de cálculo o un inventario.
- **`sarif`** — SARIF 2.1.0, para volcar los hallazgos en la vista de código de un CI.
- **`openmetrics`** — métricas Prometheus (un *gauge* por servicio + totales), para
  un panel que vigila la deriva de las notas y las vulnerabilidades.

```sh
./mail-server-checker example.com --format json -o informe.json
```

## El asistente interactivo

¿No te quieres aprender las opciones? El **asistente** (`-w` / `--wizard`) las
pregunta una a una —objetivos e inventario pegado, SNI y puertos; las normativas a
evaluar; los formatos y el fichero de salida, y si fallar ante un servicio
inseguro; los tiempos, la concurrencia y una política propia; la confianza del
certificado; el sondeo activo; el histórico y la comparación con una línea base; y
los plugins—, **muestra la orden** que ha construido y ofrece ejecutarla:

```sh
./mail-server-checker --wizard
./mail-server-checker -w            # atajo
```

El asistente **no escanea por su cuenta**: ensambla el mismo `argv` que usarías a
mano, lo imprime como una orden copiable y se la pasa a la propia CLI, así que lo
que muestra y lo que ejecuta son lo mismo por construcción. La orden impresa se
puede **guardar y volver a lanzar** después sin el asistente; termina en `--lang`,
para que, copiada a otra máquina, produzca el informe en el mismo idioma. Necesita
un terminal interactivo: si la entrada no es un TTY, sale con un aviso (código 2).

## Códigos de salida e integración en CI

La herramienta está pensada como puerta de una tubería de CI. El código de salida
distingue tres desenlaces:

| Código | Significado |
|---|---|
| `0` | Se escaneó todo y ninguna puerta de CI se disparó (o no se pidió ninguna). |
| `1` | Saltó una puerta que pediste: `--fail-on` con un hallazgo de la gravedad fijada o superior, `--require-profile` con algún objetivo que no cumple el perfil, `--fail-on-insecure` con algún servicio **inseguro**, o `--fail-on-regression` con una **regresión** frente a la línea base. |
| `2` | Error de uso: objetivos ausentes o inválidos, la política no se pudo cargar, `--wizard` sin terminal interactivo, un perfil desconocido, o un fichero de histórico/línea base ilegible. |

Sin ninguna de esas dos banderas, un escaneo con hallazgos —o incluso con notas
F— **sale con `0`**: informar no es fallar. Son las banderas las que convierten un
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
- **`--require-profile <id>`** — falla (código `1`) si algún objetivo no cumple el
  perfil nombrado (repetible). Un objetivo que no se pudo evaluar contra el perfil
  tampoco cuenta como que lo cumple. Implica evaluarlo, como `--profile`.

```yaml
# .gitlab-ci.yml
auditoria-correo:
  image: python:3.12-slim
  script:
    - pip install .
    - mail-server-checker -f inventario.txt --format json,html -o informe
                          --fail-on-insecure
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

Una forma **adicional** de usar la herramienta, no un sustituto: la misma
auditoría, la misma política y los mismos informes, desde un formulario. Cero
dependencias también aquí (el servidor es `http.server` de la biblioteca
estándar). El informe del escaneo se descarga en cualquiera de sus formatos de
fichero (`text`, `html`, `json`, `csv`, `sarif`, `openmetrics`), en el idioma
elegido — un escaneo, todos los formatos.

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
del token pon `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` (rechaza objetivos que
resuelvan a direcciones privadas/loopback/reservadas) y arranca sin ruta a tus
rangos privados (ver «Seguridad de la web» más abajo). La lista completa de
variables de entorno y opciones de despliegue está en `mail_server_checker/web/README.md`.

El formulario cubre lo que tiene sentido en la web: objetivos e inventario
pegado (dominios, `host:puerto` y direcciones de correo, con opciones por línea
como en el fichero), los puertos de correo a sondear (25, 465, 587, 993, 995),
las normativas de conformidad a evaluar, los formatos de informe, las opciones
de escaneo (tiempos, concurrencia, SNI, sondeo activo) y la confianza del
certificado (un *bundle* de CAs propio o no validar la cadena). Se quedan en la
CLI, a propósito: el histórico y la comparación de líneas base
(`--history`/`--compare`), que viven en ficheros del operador.

### Seguridad de la web

La capa web está endurecida contra las clases conocidas de ataque, y hay pruebas
que lo fijan (`tests/test_web.py`):

- **Nada de agotamiento de recursos.** Todo lo que un anónimo podría inflar tiene
  tope: tamaño del cuerpo (2 MB), número de objetivos, concurrencia, timeout y
  los escaneos simultáneos (más allá, `503`). Un `Content-Length` gigante se
  rechaza con `413` **sin leerlo**.
- **Cabeceras defensivas** en cada respuesta: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, una `Content-Security-Policy` estricta y
  `Referrer-Policy: no-referrer`. Los informes se descargan como adjuntos, no se
  renderizan en el origen.
- **El token se compara en tiempo constante** (sin fugas por *timing*), y el
  informe HTML **escapa** todo lo que controla el servidor escaneado — un banner
  hostil no puede inyectar script.

Dos cosas no se arreglan en el código, solo en el **borde del despliegue**:

1. **Escanear hosts arbitrarios es la función de la herramienta.** En una red
  interna de confianza, el modo abierto (arriba) es cómodo y legítimo. Expuesta a
  internet es otra cosa —una máquina de SSRF—: ahí ciérrala con
  `MAIL_SERVER_CHECKER_WEB_TOKEN`, activa `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1`
  (rechaza objetivos que resuelvan a direcciones privadas/loopback/reservadas —
  defensa en profundidad) y, para la garantía dura, colócala **sin ruta de red** a
  tus rangos internos (un cortafuegos de salida es lo único infalible; el filtro
  de la app solo lo aproxima, por el *DNS rebinding*).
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
hay un esquema paralelo que alguien tenga que mantener sincronizado.

### Las herramientas que expone

| Herramienta | Qué hace |
|---|---|
| `scan` | Audita. `args` es el vector de argumentos de la CLI: `["example.com", "--format", "json"]`. Cualquier opción del comando vale. |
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

# Puerto(s) por defecto para las metas que no lo fijan            # -p, --port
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
./mail-server-checker --list-profiles                 # --list-profiles

# Exigir que cada objetivo cumpla un perfil (puerta)  # --require-profile
./mail-server-checker -f inventario.txt --require-profile mozilla-modern

# Puntuar con una política propia, o volcarla y salir  # --config, --show-policy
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
./mail-server-checker -f inventario.txt --format json,html -o auditoria

# Comparar con una línea base y fallar si empeora      # --compare, --fail-on-regression
./mail-server-checker example.com --format json -o base.json
./mail-server-checker example.com --compare base.json --fail-on-regression

# Puerta de CI sin línea base: fallar si algo queda inseguro   # --fail-on-insecure
./mail-server-checker example.com --fail-on-insecure

# Puerta por gravedad absoluta: fallar ante lo crítico # --fail-on
./mail-server-checker example.com --fail-on critical

# Solo el resumen, o con las notas por algoritmo, o con color # --summary-only, --notes, --color
./mail-server-checker -f inventario.txt --summary-only
./mail-server-checker example.com --notes
./mail-server-checker example.com --color        # o --no-color para forzarlo apagado

# Serie histórica de notas por servicio, y su movimiento # --history, --history-report
./mail-server-checker -f inventario.txt --history historial.json
./mail-server-checker -f inventario.txt --history historial.json --history-report
```

### Información

```sh
./mail-server-checker --version                       # --version
```

## Guías

| Guía | Qué explica |
|---|---|
| [`seguridad-del-correo.md`](seguridad-del-correo.md) | Qué es cada característica de seguridad del correo (STARTTLS, SPF, DKIM, DMARC, DANE, MTA-STS, TLS-RPT), por qué importa, cómo se ve un problema y qué comprueba la herramienta. Para quien no las conoce. |
| [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) | Cómo se convierte lo que ofrece un servicio en la nota A+…F: las clases, los pesos, los topes y la fuerza en bits. |
| [`desarrollo.md`](desarrollo.md) | Cómo está construida la herramienta por dentro (el mapa del paquete, el motor portado, la costura `connect`) y sus puertas de calidad (cero dependencias, ruff/mypy, 100 % de cobertura). |
| [`plugins.md`](plugins.md) | Los **plugins de detección**: lo que una regla de datos no puede calcular ni correlacionar. Las dos garantías, el contrato de la `ServerView`, y los tres tipos (`check`/`vulnerability`/`fleet`), con un manual por tipo ([check](plugin-check.md), [vulnerability](plugin-vulnerability.md), [fleet](plugin-fleet.md)). |
| [`politica-algoritmos.md`](politica-algoritmos.md) | La política de **algoritmos** (`data/algorithms.json`): qué opina la herramienta de cada versión de TLS, suite, grupo, firma y certificado — las seis categorías, la clasificación de suites por etiquetas, la fuerza en bits y los topes de nota. |
| [`politica-vulnerabilidades.md`](politica-vulnerabilidades.md) | La política de **vulnerabilidades**: cómo se escribe cada CVE como un dato (la gramática `protocol`/`cipher_tag`/`all`/`any`/`not`) y las diez que trae, todas observadas en el cable. |
| [`politica-normativas.md`](politica-normativas.md) | La **conformidad** con normas publicadas (Mozilla, BSI, PCI, NIST, FIPS, CNSA, ENS, ANSSI, ISO): qué es un perfil, cómo se usa (`--profile`/`--list-profiles`), los estados cumple/falla/sin-evaluar, y los 11 perfiles cripto que trae. |
| [`uso-avanzado.md`](uso-avanzado.md) | Las opciones **avanzadas** con recetas: sondeo activo (`--active`), vigilancia de regresiones (`--compare`/`--history`/`--fail-on-regression`/`--fail-on-insecure`), política a medida (`--config`/`--show-policy`), confianza del certificado (`--ca-bundle`/`--no-trust`), concurrencia, SNI y plugins externos. |

> Este índice crece con las fases siguientes (guías de política de conformidad, a
> imagen de los repos hermanos).
