# Manual de plugins de tipo `check`

> Antes de esto, lee [`plugins.md`](plugins.md): los metadatos, lo que se puede
> devolver y las dos garantías (un plugin no cambia la nota, un plugin no tumba
> el escaneo) son comunes a los tres tipos. · [English](../en/plugin-check.md).

Un `check` mira **un servicio de correo** y opina sobre él. Su resultado aparece
en el informe como un hallazgo (`Finding`), junto a los que produce el análisis
del núcleo.

```python
KIND = "check"

def check(service):   # `service` es un ServerView
    ...
```

---

## Qué es `service`

Un `ServerView`: **lo que se observó** en un servicio (un host en un puerto), y
nada de lo que se concluyó. No tiene puntuación, ni grado, ni veredicto, y nunca
los tendrá. Esa frontera es el punto: como observación, un plugin no puede
provocar un falso suspenso.

Todo lo de abajo tiene respuesta aunque el escaneo recogiera poco. Un servicio
que no negoció nada da listas vacías, no un error.

### El servicio

| | |
|---|---|
| `service.host`, `service.port` | El host y el puerto sondeados. `service.address()` los une como `host:port`, tal y como el informe los imprime. |
| `service.protocol` | `"smtp"`, `"imap"` o `"pop3"`, según el puerto. |
| `service.implicit_tls` | `True` si el puerto es TLS desde el primer byte (465/993/995); `False` si sube con STARTTLS. |
| `service.starttls_advertised`, `service.starttls_accepted` | Si el servicio anunció y aceptó la subida STARTTLS. `None` en un puerto de TLS implícito. |

### Los protocolos y las suites

| | |
|---|---|
| `service.supported_protocols` / `service.supports("tls1_0")` | Las versiones aceptadas (`"tls1_0"`…`"tls1_3"`), y si acepta una concreta. |
| `service.offered_ciphers` / `service.offers_cipher(nombre)` | Los nombres de las suites aceptadas, y si ofrece una concreta. |
| `service.cipher_tags(nombre)` | Las **etiquetas de forma** de una suite, leídas mecánicamente de su nombre: `cbc`, `aead`, `rc4`, `3des`, `des`, `md5`, `sha1`, `null`, `anon`, `export`, y `pfs` o `no-forward-secrecy`. Razonar por etiqueta en vez de por nombre hace que tu plugin siga valiendo cuando aparezca una suite que hoy no existe. |
| `service.key_exchange_groups`, `service.signature_algorithms` | Los grupos de intercambio y los algoritmos de firma anunciados. |

### El certificado y DANE

`service.certificate()` (equivale a `service.leaf`) es el certificado hoja, o
`None` si no se recogió ninguno. **Comprueba `None` antes de usar el resto.** El
objeto es un `CertificateInfo` ([`../../mail_server_checker/models.py`](../../mail_server_checker/models.py));
los campos que más se usan:

| | |
|---|---|
| `leaf.subject`, `leaf.issuer`, `leaf.sans` | Los DN y los nombres alternativos. |
| `leaf.key_type`, `leaf.key_bits`, `leaf.curve` | `"RSA"`/`"EC"`/`"Ed25519"`, el tamaño y la curva. |
| `leaf.not_before`, `leaf.not_after` | Validez, **en tiempo Unix** (`int`) o `None`. La aritmética de fechas es tuya. |
| `leaf.fingerprint_sha256` | La huella, para citarla como evidencia. |
| `leaf.roca_vulnerable`, `leaf.is_self_signed`, `leaf.is_ca` | Marcas de la clave y del rol del certificado. |

`service.dane` es el `DaneInfo` del servicio (los registros TLSA, si el par
`matches` y si `dnssec_validated`), o `None`.

### La política del dominio

Lo que hace especial a este proyecto: junto al transporte, la vista trae —de solo
lectura— la política que publica el dominio.

| | |
|---|---|
| `service.policies` | Un `DomainPolicies` con `spf`, `dmarc`, `tlsrpt`, `mtasts` y `dkim`, o `None` para un host fijado sin dominio. |
| `service.dkim_keys()` | Las claves DKIM encontradas (lista, vacía si no hay o no se miró). |
| `service.mx_records`, `service.domain` | Los MX del dominio y su nombre. |

### Las clasificaciones

`service.assessment(clave)` devuelve cómo quedó una clase contra la política, o
`None` si no se evaluó. Las claves son `"protocol"`, `"cipher"`, `"group"`,
`"signature"` y `"certificate"`. El objeto (`ClassAssessment`) trae
`worst_category`, `score` y, lo más útil para un plugin, `preferred`: **la
primera elección del servidor**, que es lo que negocia un cliente permisivo.

---

## Un ejemplo completo

Un servicio puede ofrecer una suite AEAD moderna y aun así **preferir** una en
modo CBC. Detectarlo no es «ofrece CBC» (eso es una regla de la política): es
correlacionar lo que prefiere con lo que tiene disponible, que solo se puede
hacer con código. Fíjate en que razona por **etiquetas**, así que seguirá
valiendo cuando alguien añada una suite que hoy no existe.

```python
"""El servicio prefiere una suite CBC teniendo AEAD disponibles."""

from mail_server_checker.plugins import Detected, ServerView

ID = "prefers-cbc-over-available-aead"
NAME = "El servicio prefiere una suite CBC pudiendo preferir AEAD"
KIND = "check"
SEVERITY = "low"
DESCRIPTION = (
    "La primera elección del servidor es una suite en modo CBC, pese a ofrecer "
    "también suites AEAD que un cliente moderno preferiría."
)
REMEDIATION = (
    "Ordena la lista de suites del servidor para preferir las AEAD "
    "(GCM o ChaCha20-Poly1305) por delante de las CBC."
)


def check(service):
    cifrados = service.assessment("cipher")
    if cifrados is None or not cifrados.preferred:
        return None
    preferida = cifrados.preferred
    if "aead" in service.cipher_tags(preferida):
        return None                    # ya prefiere un AEAD, nada que decir
    aead = [c for c in service.offered_ciphers if "aead" in service.cipher_tags(c)]
    if not aead:
        return None                    # no tiene alternativa mejor: no es esto
    return Detected(evidence=[
        f"preferida: {preferida} [{', '.join(service.cipher_tags(preferida))}]",
        f"AEAD disponibles: {', '.join(sorted(aead))}",
    ])
```

Fíjate en las tres decisiones:

1. **Devuelve `None` cuando no hay nada que decir**, que es lo normal.
2. **La alternativa se comprueba antes de informar**: quejarse de una suite CBC
   preferida cuando no hay AEAD que ofrecer sería ruido, y el ruido hace que se
   ignore el resto.
3. **La evidencia dice qué suites exactamente**, no «prefiere CBC».

---

## Envolver siempre la evidencia en `Detected`

El *runner* solo entiende cuatro respuestas ([`../../mail_server_checker/plugins/runner.py`](../../mail_server_checker/plugins/runner.py)):

- `None` o `False` — nada que informar.
- `Detected(evidence=[...], severity=None, note="")` — un hallazgo, con su
  evidencia. `severity` opcional sobreescribe la del plugin; `note` añade texto.
- `Undetermined(needs=[...])` — no se pudo decidir, y con qué se decidiría.
- Cualquier otro valor verdadero — se toma como «afectado, sin evidencia».

Esa última fila es la trampa: **devolver una lista de cadenas no adjunta
evidencia**, se lee como un `True` pelado. Si quieres que las líneas de
evidencia salgan en el informe, van dentro de `Detected(evidence=[...])`. Y un
fichero produce **un** hallazgo con el `ID` del plugin; no hay forma de emitir
varios con identificadores distintos desde el mismo fichero.

---

## Cuándo **no** escribir un `check`

- **Si la comprobación es «esta suite o esta versión es mala»**: eso es una regla
  declarativa de la política (`data/algorithms.json`), no código —un nombre, una
  etiqueta, una ventana de versión—, y la puede añadir alguien que no programe.
- **Si solo es leer un campo y compararlo con un valor fijo**: casi siempre cabe
  también como regla. Escribe un plugin cuando haya que **calcular**: aritmética
  de fechas, correlacionar el transporte con la política, interpretar bytes.
