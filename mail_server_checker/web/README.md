# `mail_server_checker/web/` — la interfaz web

El mismo escaneo que la línea de comandos, servido por HTTP: un formulario con
las mismas opciones, el mismo `scan()` con la misma política, y el mismo
`render()`. El resultado se ve en la propia página (tarjetas, «Arregla primero» y
el informe HTML completo) y se descarga en cualquiera de los ocho formatos, en el
idioma elegido. Cero dependencias: el servidor es `http.server` de la biblioteca
estándar. Se arranca con `python -m mail_server_checker.web` (puerto 8461).

Lo que llega por despliegue y no por formulario (así no viajan secretos ni
ficheros del operador por el navegador):

| Variable | Equivale a | Qué hace |
|---|---|---|
| `MAIL_SERVER_CHECKER_WEB_TOKEN` | — | Exige `X-Auth-Token` en todo `/api/`. Vacía (por defecto): acceso abierto. |
| `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE` | — | `1`: rechaza todo host del escaneo que resuelva a una dirección privada, de loopback, de enlace local o reservada, y los servidores DNS internos que pida el formulario. |
| `MAIL_SERVER_CHECKER_CONFIG` | `--config` | Política propia (la misma variable que la CLI). |
| `MAIL_SERVER_CHECKER_WEB_PLUGIN_DIR` | `--plugin-dir` | Directorios de plugins separados por `:`, cargados al arrancar. Sin ella, la búsqueda de la CLI (incluida `MAIL_SERVER_CHECKER_PLUGIN_DIR`). |
| `MAIL_SERVER_CHECKER_WEB_CA_BUNDLE` | `--ca-bundle` | Raíces propias en PEM (por defecto, el almacén del sistema). Si el fichero no existe, se avisa al arrancar. |
| `MAIL_SERVER_CHECKER_WEB_NO_TRUST` | `--no-trust` | `1`: no se evalúa la confianza de las cadenas. |
| `MAIL_SERVER_CHECKER_WEB_ALLOW_ACTIVE` | permite `--active` | `1`: el formulario ofrece las sondas activas; sin ella, una petición con `active` se rechaza (`active_not_allowed`). |

Lo que se queda en la CLI a propósito: el histórico, la comparación y el
reanálisis (`--history`, `--compare`, `--reanalyse`), que viven en ficheros del
operador.

## Ficheros

| Fichero | Qué es |
|---|---|
| [`__init__.py`](__init__.py) | Exporta `create_server` y `main`. |
| [`__main__.py`](__main__.py) | Permite `python -m mail_server_checker.web`. |
| [`server.py`](server.py) | El servidor: rutas, validación de peticiones con los nombres de la CLI, trabajos en memoria con su progreso por objetivo, el resumen común, la vista del informe, el token, los límites y el filtro de direcciones internas sobre toda conexión del escaneo. Las secciones marcadas COMMON son las que comparten los tres checkers; las marcadas MAIL son de este dominio. |
| `page.html` | La página única: formulario corto con opciones avanzadas plegadas, progreso, resultado e historial de la sesión, bilingüe (EN/ES), claro/oscuro. Autocontenida, sin dependencias externas. Mismas marcas COMMON / MAIL. |

## Contrato común

Los tres checkers de la familia (SSH, servidores web y correo) llevan la misma
interfaz web, **copiada, no compartida**:
son proyectos independientes. Este es el contrato que cumplen los tres; quien
porte la interfaz a otro de ellos copia las secciones COMMON de `server.py` y
`page.html` tal cual y escribe solo las de su dominio.

### Rutas

| Método y ruta | Token | Respuesta |
|---|---|---|
| `GET`/`HEAD /` (y `/index.html`) | no | La página. Se lee del disco una vez, al arrancar. |
| `GET`/`HEAD /healthz` | no | `200 ok\n`, `text/plain`. No lee disco: es para las sondas de Kubernetes y el `HEALTHCHECK` del Dockerfile. |
| `GET /api/meta?lang=` | sí | `{tool, version, languages, formats[{id, extension, description}], profiles[{id, name, authority, edition, summary}], options, settings[{id, state, env[], …}], list_limit, and_more}`. El primer perfil es el sintético `all`. `list_limit` es el tope común de las listas (`reporting.common.LIST_LIMIT`, 5) y `and_more`, su «y {n} más» en el idioma pedido (`rep.val.and_more`): la página corta solo con ellos (el progreso y los objetivos de cada entrada del historial, «a, b, c, d, e y N más», compuesto al pintar la entrada, así que cambia con el idioma) y, mientras no ha cargado la meta, no corta. `options.numbers` da `{default, min, max}` de cada número; `options.flags`, las casillas; `settings`, la configuración del servidor (abajo). |
| `POST /api/scan?lang=` | sí | Cuerpo JSON con los nombres de la CLI (abajo). `202 {id}`. |
| `GET /api/scan/<id>?lang=` | sí | `{id, status, done, total, started_at, lang, recent[], summary?, error_code?, message?}`. `status` es `running`, `done` o `error`; `recent` son los últimos objetivos terminados `{target, ok, grade, score}`; `summary` aparece al terminar. |
| `GET /api/scan/<id>/view?lang=` | sí | El informe HTML de `reporting/html.py`, en línea, con su propia CSP (`default-src 'none'; style-src/script-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox`) y `X-Frame-Options: SAMEORIGIN`. Lleva un script de una línea que manda su altura a la página (`postMessage({reportHeight})`) al cargar y cada vez que cambia (un `ResizeObserver` sobre el cuerpo: un marco más estrecho, una sección que se abre). |
| `GET /api/scan/<id>/report?format=&lang=` | sí | Descarga (`attachment`), `Content-Type` por formato, nombre `<herramienta>-<id><extensión>` (único por formato: `console` → `.console.txt`). |

`lang` acepta `en`, `es` y formas como `es_ES`; sin él, el del cuerpo, y si no,
`Accept-Language`; **nunca** el locale del servidor. En `view` y `report`, un
idioma distinto del del escaneo se obtiene **juzgando otra vez las mismas
observaciones** con la política de ese idioma (`reanalysis.rejudge`), sin
volver a escanear; el resultado se guarda.

### Resumen común (`summary`)

```json
{
  "total": 2, "reachable": 1, "unreachable": 1,
  "unreachable_targets": [{"target": "mx.example.com:25", "error": "…"}],
  "unreachable_targets_more": "",
  "average_score": 70.0, "worst_grade": "C", "grades": {"C": 1},
  "fix_first": [{"target": "mx.example.com:25", "severity": "critical", "title": "…"}],
  "fix_first_more": "",
  "profiles": {"ens": {"pass": 0, "fail": 1, "not_assessed": 0}},
  "required": ["ens"], "required_met": [], "required_met_more": "",
  "required_failed": ["ens"], "required_failed_more": "",
  "required_unassessed": [], "required_unassessed_more": "",
  "unassessed_targets": [], "unassessed_targets_more": "",
  "active_probes": false
}
```

Las listas del resumen (`unreachable_targets`, `incomplete_targets`,
`target_errors`, `fix_first`, `required_failed` y el `where` de cada aviso de
`not_checked`) nombran como mucho cinco, con el mismo tope que los informes
(`reporting.common.capped`, `LIST_LIMIT`). Cada una va con su `<lista>_more`
(`where_more` en cada aviso): el «y N más» ya traducido, o `""` si no se deja
ninguno fuera. La página lo pone al final de la frase en una lista en línea y en
una línea aparte (`class="more"`) tras una lista con viñetas, nunca como una
viñeta más. Los recuentos (`unreachable`, `incomplete`…) cuentan todos. Un
`POST /api/scan` con objetivos no válidos responde con los cinco primeros errores
y «y N más».

`fix_first` son como mucho cinco hallazgos críticos o altos, el peor primero
(`reporting.common.fix_first`); `fix_first_more` dice «y N más» cuando hay más
críticos o altos que los cinco mostrados. `grades` sigue el orden de la escala
de la política. `required_failed` son las normativas exigidas con estado `incumple`
en algún objetivo; exigir `all` es exigir todas las evaluadas. Una exigida que
ningún objetivo incumple pero que no se pudo evaluar en alguno (un servicio que
no se pudo escanear, que no se evalúa contra ninguna normativa; o un resultado
`sin evaluar`) va en `required_unassessed`, y esos sitios en `unassessed_targets`. Con `all` exigidas
cuentan todas las pedidas, también las que ningún objetivo pudo juzgar (si nada se
escaneó, todas quedan `sin evaluar`):
la tarjeta dice `sin evaluar`, nunca `cumple` ni `incumple`. Para el código de
salida de `--require-profile` cuenta como no satisfecha, igual que una incumplida.

Todo texto del resumen va en el idioma pedido: los títulos de `fix_first` y el
motivo de cada `unreachable_targets`, que no es el error del sistema operativo
en inglés sino su explicación traducida (`web.unreach.<motivo>`: rechazada, sin
respuesta, el nombre no resuelve, sin ruta, cortada, dirección privada; otro
error sale tras «No se pudo analizar:»).

`active_probes` dice si el escaneo lanzó las sondas activas (`false`: no se
lanzaron, y la página y el informe lo dicen; `null`: un informe que no lo sabe).

### Configuración del servidor (`settings`)

Lo que decide quien despliega la web para todos los escaneos: se muestra en la
sección «Configuración del servidor» de la página y **nunca** se ofrece en el
formulario. Una entrada por ajuste, en este orden: `active_probes`, `chain_validation`, `block_private` y `token`.

```json
{"id": "block_private", "state": "off", "env": ["MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE"]}
```

`state` es `on` u `off`; `chain_validation` puede ser además `empty`. `env` son las variables de entorno que lo
cambian, con los nombres que lee `server.py` (las constantes `*_VAR`): la página
los enseña tal cual, así que nunca puede citar una que no exista. La página pone
el nombre, el estado con texto («Activado»/«Desactivado», no solo color), qué
supone para el escaneo de quien la usa y, en letra pequeña, cómo lo cambia el
administrador.

`chain_validation` lleva también `source` (`system`, `bundle` o `none`) y
`roots`, cuántas raíces de confianza hay: está `on` solo si hay alguna. Un
almacén que sale vacío (no hay almacén del sistema, o `MAIL_SERVER_CHECKER_WEB_CA_BUNDLE`
nombra un fichero que no existe o que no trae ningún certificado) «valida»
contra nada y toda cadena sale como no confiable: es `empty`, nunca `on`, y el
servidor lo avisa al arrancar.

### Errores

Toda negativa es `{"error_code": "…", "message": "…"}`: el código es estable
(la parte final de la clave `web.err.<código>` del catálogo) y el mensaje va en
el idioma de la petición. Estados: `400` petición mala, `401` token, `404` ruta o
escaneo que no existe (el servidor guarda los últimos 64), `409` informe pedido
antes de terminar, `413` cuerpo de más de 2 MiB, `503` demasiados escaneos a la
vez.

### Token

`MAIL_SERVER_CHECKER_WEB_TOKEN` (en cada checker, `<PAQUETE>_WEB_TOKEN`) exige la
cabecera `X-Auth-Token` en todo `/api/`. Se compara en tiempo constante **sobre
bytes** (la cabecera, que `http.server` decodifica como Latin-1, se vuelve a
bytes; el token configurado, en UTF-8). La página lee `?token=` una sola vez, lo
guarda en `sessionStorage`, lo quita de la barra con `history.replaceState` y lo
manda siempre en la cabecera; descargas y vista van por `fetch` → `blob:`.

### Página

- Tokens CSS en `:root` con la paleta de `reporting/html.py`, claro/oscuro por
  `prefers-color-scheme`. Sin CDN, sin fuentes externas, sin imágenes.
- Cabecera: nombre, versión e idioma (EN/ES); cambiar de idioma no pierde lo
  marcado y vuelve a pedir el resultado en pantalla en el idioma nuevo.
- `<form>` real (Enter envía) con `fieldset`/`legend`: objetivos, una lista de
  normativas con «evaluar» y «exigir» por fila y una fila «todas» (`all`), y el
  botón. El resto en `<details>` «Opciones avanzadas».
- Progreso en un panel `role="status" aria-live="polite"`, «n de N», el botón
  deshabilitado, desplazamiento al panel. El sondeo nunca lanza: los fallos de
  red y los 5xx se reintentan seis veces con espera creciente, y cualquier otro
  error se muestra traducido en un `role="alert"` y devuelve el botón.
- Resultado: tarjetas (alcanzables, inalcanzables en rojo con el motivo, peor
  nota y media, normativas exigidas), «Arregla primero», botones de descarga con
  una línea que explica cada formato (la descripción viene de `/api/meta`) y el
  informe completo en un `<iframe sandbox="allow-scripts allow-popups
  allow-popups-to-escape-sandbox">` cargado desde un `blob:`, cuya altura ajusta
  el mensaje `reportHeight`.
- Historial de los escaneos de la sesión, en memoria, para volver a uno.
- «Configuración del servidor», al final de la página: una fila por ajuste de
  `settings`; «Opciones avanzadas» remite a ella.
- Una respuesta pedida en un idioma no se pinta después de cambiar a otro: el
  resultado se vuelve a pedir en el idioma nuevo.
- Usable a 390 px sin desplazamiento horizontal, y el informe también: sus
  cadenas largas (huellas, nombres de algoritmo, URL) se parten, cada tabla se
  desplaza dentro de su propia caja (en un móvil, las de algoritmos y de detalle
  de conformidad pasan a tarjetas) y los bloques `<pre>` se desplazan solos.

### Qué es de cada dominio

En `server.py`: los nombres (`TOOL_SLUG`, variables de entorno, puerto),
`LIMITS`/`DEFAULTS`/`FLAGS`, `_parse_request`, el filtro de direcciones privadas
aplicado a **todo host que el escaneo vaya a contactar**, `_start_scan` (de la
petición a los argumentos de `scan()`), `_equivalent_command` (la orden de la CLI
que se guarda en el informe), `_meta_options` y `_settings` (los ajustes del
servidor: sondas activas, validación de la cadena con sus raíces, rechazo de
direcciones internas y token). En `page.html`: los campos de «Opciones
avanzadas», sus textos en `I18N` (también los de cada ajuste), `requestBody()`,
`applyDomainOptions()`, `settingVars()`, `renderActiveNotice()` y
`resultMeta()`. El informe HTML recibe `surface="web"`
(`render(..., surface="web")`), que cambia el aviso que cita `--profile` por su
equivalente en el formulario.

### Lo propio del correo

- **La unidad que cuentan las tarjetas es el servicio** (`host:puerto`): un
  dominio llega o no servicio a servicio (su MX en el 25, su IMAP…).
  `total`/`reachable`/`unreachable` cuentan servicios, `unreachable_targets`
  nombra servicios con su error, y el resumen añade `targets`, el número de
  dominios y hosts pedidos. En el progreso (`recent`) cada línea es un objetivo:
  alcanzable si algún servicio respondió, con la peor nota y la menor puntuación.
- **Exigir una normativa** la da por incumplida si algún dominio o servicio no
  la **cumple**: una normativa que no se pudo evaluar tampoco está cumplida, como
  en `--require-profile` de la CLI.
- **Opciones**: `targets`, `inventory`, `port` (lista con comas, el `-p` de la
  CLI), `timeout`, `concurrency`, `retries` (intentos, de 1 a 5), `sni`,
  `dns_servers` (IPv4, hasta 8), `active`, `profiles`, `require`, `lang`,
  `summary_only`, `notes`, `no_config_suggestions` y `expiry_window`.
- **Varios escaneos a la vez**: el servidor DNS que pide un escaneo es de ese
  escaneo; `dns.configure_resolvers` guarda la elección por hilo y `scan()` la
  pasa a cada hilo de su pool.
- **El filtro de direcciones internas** no puede quedarse en los objetivos: los
  MX, los SRV, `mta-sts.<dominio>`, autoconfig/autodiscover y las URL de OCSP,
  CRL y AIA los decide quien controla el DNS del dominio escaneado. Con
  `BLOCK_PRIVATE` el servidor pone el filtro de `egress.py` en el hilo del
  escaneo (y `scan()` lo pasa a los hilos de su pool): toda conexión TCP de esos
  hilos resuelve, se rechaza si alguna dirección es interna y conecta a la
  dirección comprobada; el servicio queda inalcanzable con el motivo «refused by
  this deployment». El resto del proceso (los hilos del propio servidor, un
  cliente en el mismo proceso) conecta como siempre. Los objetivos se comprueban
  además antes de empezar, para responder con un error claro.
