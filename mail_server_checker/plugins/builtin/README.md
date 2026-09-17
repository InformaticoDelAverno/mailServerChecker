# `mail_server_checker/plugins/builtin/` — las detecciones de serie

Se cargan igual que un plugin de terceros —un fichero, descubierto por el
cargador—, así que son también ejemplos trabajados de cómo escribir uno: **uno
por tipo** (`check`, `vulnerability` y `fleet`).

## Ficheros

| Fichero | Qué comprueba |
|---|---|
| `__init__.py` | Marca el directorio como paquete; los plugins de serie se cargan por fichero, como cualquier plugin de terceros. |
| `certificate_lifetime.py` | Tipo `check`: un certificado válido más de 398 días (el máximo del CA/Browser Forum). Es un plugin y no una regla porque hay que **calcular** los días entre dos fechas —justo lo que el lenguaje de la política no puede expresar—. Aplica a cualquier endpoint TLS, MX incluidos. |
| `starttls_stripping.py` | Tipo `vulnerability`, y la razón de que el tipo exista: **correlaciona** el transporte con la política del dominio. Un MX que ofrece STARTTLS pero cuyo dominio no lo obliga —ni MTA-STS en `enforce` (RFC 8461) ni un DANE/TLSA validado por DNSSEC (RFC 7672)— es vulnerable a que un atacante activo **elimine el STARTTLS** y fuerce la entrega en claro. Ninguna regla de datos expresa ese cruce (propiedad del servicio + política del dominio). |
| `shared_certificate.py` | Tipo `fleet`: el mismo certificado —y por tanto la misma clave privada— presentado por **más de un servicio** del escaneo (típico entre los MX de un dominio). No es propiedad de una máquina sino del conjunto, así que ningún `check` por servicio lo encontraría. A menudo es deliberado; es una observación (INFO). El primer `fleet`, y la razón de que el tipo exista. |
| `client_simulation.py` | Tipo `check` (INFO): qué clientes de correo bien conocidos —MTAs emisores como Postfix/Exim/Microsoft, y clientes como Thunderbird/Outlook— **no** podrían negociar con el servicio, calculado sobre los protocolos y suites ya enumerados (un cliente conecta si comparte versión y familia de cifrado). Modelo aproximado, nunca cambia la nota; hace visible el compromiso de compatibilidad (para un MX, «no conecta» suele significar entrega oportunista en claro). |
| `caa_issuer.py` | Tipo `check` (LOW): el **emisor real** del certificado frente al conjunto de CAs que la política **CAA** del host autoriza. El núcleo no lo decide (no hay mapa algorítmico CA↔identificador CAA; una tabla incompleta que moviera la nota sería engañosa), pero un plugin solo observa. Heurística **conservadora**: salta solo si el emisor es una CA muy conocida (por el nombre de la organización) cuyos identificadores CAA están **todos ausentes** del conjunto autorizado; ante cualquier duda, calla. Distinto de los `CAA-FORBIDS-*` del núcleo (que miran la política CAA, no el emisor servido). |
