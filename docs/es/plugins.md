# Plugins de detección

Volver al [manual](README.md) · relacionado:
[la seguridad del correo](seguridad-del-correo.md) · [English](../en/plugins.md).

La mayoría de las comprobaciones se emparejan de forma declarativa desde la
política (un nombre, una etiqueta, una versión). Lo que una regla no puede hacer
es **calcular** ni **correlacionar**: medir los días entre dos fechas, cruzar una
observación del transporte con lo que el dominio publica, decidir a partir de una
aritmética. Para eso están los plugins.

## Dos garantías

- **Un plugin no puede cambiar la nota.** Recibe una `ServerView` de lo
  *observado* en un servicio de correo —nunca la nota, el grado ni el veredicto—,
  y su resultado se añade al informe *después* de calcular la nota. Por eso es el
  sitio seguro para lo que hay que calcular: como observación no puede provocar un
  falso suspenso.
- **Un plugin no puede tumbar el escaneo.** Lo que lance se captura y se informa
  como un hallazgo que lo nombra.

Cargar código es cargar código: los directorios de plugins son **explícitos**
(nunca el directorio de trabajo), y uno que el grupo u otros puedan escribir se
**rechaza** (evita que alguien ejecute código como quien lanza el escaneo).

## Un plugin es un fichero

```python
ID = "EXAMPLE-1"
NAME = "Algo que una regla no puede expresar"
SEVERITY = "high"          # info | low | medium | high | critical
DESCRIPTION = "Qué está mal y por qué importa."
REMEDIATION = "Qué hacer al respecto."   # opcional
KIND = "vulnerability"     # opcional: "vulnerability" (por defecto), "check" o "fleet"
REFERENCES = ["RFC 7672"]                # opcional

def check(service):
    # `service` es una ServerView de solo lectura.
    if service.offers_cipher("TLS_RSA_WITH_RC4_128_SHA"):
        return Detected(evidence=["RC4 ofrecido"])
    return None            # None = nada que informar
```

Campos obligatorios: `ID`, `NAME`, `SEVERITY`, `DESCRIPTION` y una función
`check(service)`. Si al plugin le faltan datos para decidir, puede devolver
`Undetermined(needs=[...])` en lugar de `Detected(...)`, diciendo qué lo
resolvería (mejor que un falso negativo silencioso).

## Qué ve `check(service)`

La unidad que ve un plugin es **un servicio de correo**: un host en un puerto (un
MX en el 25, un endpoint de envío en el 465…). La `ServerView` expone **lo
observado, y nada de lo concluido**:

- El servicio: `service.host`, `service.port`, `service.protocol` (`"smtp"`,
  `"imap"`, `"pop3"`), `service.implicit_tls`, `service.starttls_advertised`,
  `service.address()` (`host:port`).
- El transporte: `service.supported_protocols` / `service.supports(id)`,
  `service.offered_ciphers` / `service.offers_cipher(nombre)`,
  `service.cipher_tags(nombre)`, `service.key_exchange_groups`,
  `service.signature_algorithms`, `service.certificate()` (la hoja) y
  `service.dane`.
- La **política del dominio** al que pertenece, de solo lectura:
  `service.policies` (SPF/DKIM/DMARC/MTA-STS/TLS-RPT), `service.dkim_keys()`,
  `service.mx_records`, `service.domain`.
- Las clasificaciones: `service.assessment(clave)` y `service.assessments`.

No hay ahí ninguna nota, grado ni veredicto: esa frontera es el punto. Y es lo
que hace de los plugins el sitio de las detecciones **propias del correo**, que
cruzan las dos cosas —el TLS del servicio y la política del dominio— algo que
ninguna regla de datos, mirando solo una tabla, sabe hacer.

## Los tres tipos

- `check` (y `vulnerability`) miran **un** servicio: reciben la `ServerView` de
  arriba, una vez por servicio alcanzable. Es el 90 % de los casos. La diferencia
  entre los dos es solo dónde acaba el resultado: `vulnerability` en la lista de
  vulnerabilidades, `check` en los hallazgos. Ver [`plugin-check.md`](plugin-check.md)
  y [`plugin-vulnerability.md`](plugin-vulnerability.md).
- `fleet` mira **todos los servicios del escaneo a la vez**, una sola vez, para
  lo que no es propiedad de una máquina sino del conjunto (dos MX de un dominio
  que comparten certificado, por ejemplo). Recibe un `FleetView`, no una
  `ServerView`, y se explica aparte en [`plugin-fleet.md`](plugin-fleet.md).

## Cargarlos

```bash
mail-server-checker example.com --plugin-dir ./mis-plugins
mail-server-checker --list-plugins        # ver los que se cargarían, y salir
```

También se puede añadir un directorio con la variable
`MAIL_SERVER_CHECKER_PLUGIN_DIR` (separada por `:`). La
[interfaz web](README.md) y la MCP corren los de serie sobre el mismo escaneo.

## Los de serie

Vienen tres, uno por tipo, cargados igual que un plugin de terceros (así son
también ejemplos trabajados):

- **Vigencia del certificado** (`check`): una hoja válida más de 398 días (el
  tope del CA/Browser Forum). Es un plugin porque hay que **calcular** los días
  entre dos fechas.
- **STARTTLS despojable** (`vulnerability`): un MX que ofrece STARTTLS pero cuyo
  dominio no lo obliga —ni MTA-STS en `enforce` ni un DANE/TLSA validado por
  DNSSEC— es vulnerable a que un atacante activo elimine el STARTTLS y fuerce la
  entrega en claro. **Correlaciona** el transporte con la política: el ejemplo de
  por qué existe el tipo. Ver [`plugin-vulnerability.md`](plugin-vulnerability.md).
- **Certificado compartido** (`fleet`): el mismo certificado —y por tanto la
  misma clave privada— presentado por más de un servicio del escaneo (típico
  entre los MX de un dominio). Ver [`plugin-fleet.md`](plugin-fleet.md).
