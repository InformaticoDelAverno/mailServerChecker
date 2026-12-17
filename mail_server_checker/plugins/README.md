# `mail_server_checker/plugins/` — comprobaciones que necesitan código

Una regla de la política *empareja* (un nombre, una etiqueta, una versión). Lo
que no puede hacer es **calcular** ni **correlacionar** (un servicio con STARTTLS
*y* un dominio que no lo obliga). Para eso están los plugins: un fichero que se
deja en un directorio de plugins y ya se ejecuta. Dos garantías, y están
comprobadas:

- **Un plugin no puede cambiar la nota.** Recibe una `ServerView` de lo
  *observado* en un servicio de correo —nunca la nota, el grado ni el veredicto—,
  y su resultado se añade al informe *después* de calcular la nota.
- **Un plugin no puede tumbar el escaneo.** Lo que lance se captura y se informa
  como un hallazgo que lo nombra.

La unidad que ve un plugin es un **servicio de correo** —un host en un puerto (un
MX en el 25, un endpoint de envío en el 465…)— con la política del dominio a la
que pertenece (SPF/DKIM/DMARC/MTA-STS/TLS-RPT) al lado, de solo lectura, para
poder cruzar el transporte con lo que el dominio publica.

Cargar código es cargar código, así que los directorios son explícitos, nunca el
directorio de trabajo, y uno que otros puedan escribir se rechaza.

## Ficheros

| Fichero | Qué contiene |
|---|---|
| `__init__.py` | El contrato: `ServerView` (las observaciones de un servicio + la política del dominio, sin la nota), `FleetView`/`ScannedServer`/`ForTarget` (para el tipo `fleet`), `Detected`/`Undetermined`, el tipo `Plugin` y el cargador seguro (`load_plugins`, que rechaza plugins de otro usuario o escribibles por otros, también por un directorio padre). El directorio extra se da con `--plugin-dir` o la variable `MAIL_SERVER_CHECKER_PLUGIN_DIR`. |
| `runner.py` | Ejecuta los plugins tras calcular la nota y pliega sus resultados en hallazgos (`check`) y vulnerabilidades (`vulnerability`) de cada servicio; `run_fleet` corre los `fleet` una vez sobre todo el escaneo. Traduce por **superposición**: si el catálogo trae `plg.<id>.name`/`.description`/`.remediation` para un plugin, gana el idioma del lector; si no —un plugin de terceros—, se conserva el literal del módulo. Lo mismo con las frases inglesas de sus evidencias. |

## Subdirectorios

| Directorio | Qué contiene |
|---|---|
| [`builtin/`](builtin/README.md) | Las detecciones que vienen de serie, cargadas igual que un plugin de terceros. |
