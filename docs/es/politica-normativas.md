# Manual de política — normativas (conformidad)

Volver al [manual](README.md) · relacionado:
[algoritmos](politica-algoritmos.md) ·
[cómo se calcula la nota](como-se-calcula-la-nota.md) ·
[English](../en/politica-normativas.md).

La **nota** (A+…F) es el criterio propio de la herramienta. La **conformidad** es
distinta: mide un servicio contra un **documento que mantiene otra persona** —Mozilla,
BSI, PCI, NIST…— y responde *cumple* / *falla* / *sin evaluar* para esa norma en
concreto. Una cosa no sustituye a la otra: un servicio puede sacar una A y aun así
fallar PCI DSS (que exige, por ejemplo, un mínimo de fuerza de 112 bits que la nota
no impone como umbral duro).

---

## Qué es un perfil

Un perfil es una norma codificada como datos, no como código: vive en su propio fichero
bajo
[`mail_server_checker/data/profiles/`](../../mail_server_checker/data/profiles/README.md).
Hay dos familias, según qué capa gobierne el documento.

**Perfiles de la capa cripto/TLS.** La mayoría. Como estas normas gobiernan la capa
**TLS**, se aplican a un servicio de correo (SMTP/IMAP/POP3 sobre STARTTLS o TLS
implícito) igual que a cualquier otro extremo TLS. El perfil dice qué versiones de TLS
permite, qué formas de suite prohíbe o qué suites exactas autoriza, qué grupos y firmas
admite, cuánta fuerza debe tener la clave del certificado (y la fuerza efectiva), y si el
servidor debe grapar OCSP. Se mide **por servicio**.

**Perfiles de conformidad de correo (`mail-conformance`).** Miden el **dominio**, no un
servicio: leen la capa de autenticación de correo publicada en el DNS —SPF, DKIM, DMARC,
DNSSEC— y si los intercambiadores anuncian STARTTLS y señalizan TLS (DANE o MTA-STS en
modo *enforce*). Se juzga **una vez por dominio**, porque esa política es del dominio
entero, no de cada MX. `nist-sp-800-177` es el primero.

**Un directorio por norma, un fichero por edición.** Se pide una edición concreta
escribiéndola (`--profile ens@2022-05`); un id a secas (`--profile ens`) es la
edición en vigor. Añadir la del año que viene es añadir un fichero; la del año pasado
se queda, para seguir midiendo contra ella.

---

## Cómo se usa

```sh
./mail-server-checker --list-profiles                       # los perfiles disponibles
./mail-server-checker mx.example.com:25 --profile mozilla-modern
./mail-server-checker example.com --profile bsi-tr-02102-2 --profile pci-dss-4
./mail-server-checker example.com --profile nist-sp-800-177   # conformidad de correo
./mail-server-checker example.com --profile all             # todas las incluidas
```

**Sin `--profile` no se evalúa ninguna normativa.** Medir contra un estándar es una
decisión del auditor —cada uno dice cosas distintas y no todos aplican a un mismo
parque—, así que la herramienta no elige por ti: donde iría la sección imprime una
línea que recuerda cómo pedirla («Conformidad con normativas: sin evaluar. Usa
`--profile <id>` … o `--profile all`»).

`--profile` es repetible, acepta varios ids separados por comas y `all` como atajo de
«todas las incluidas». Un perfil cripto/TLS se mide contra **cada servicio** y añade,
por servicio, la sección «Conformidad normativa» con los requisitos incumplidos. Un
perfil `mail-conformance` se mide contra el **dominio**, así que su sección cuelga del
bloque del dominio, no de un servicio.

En la sección, **primero va lo que incumple**: cada perfil que falla, y debajo cada
requisito incumplido con el **texto de la regla entrecomillado**, tal y como lo publica
la normativa (por eso aparece en el idioma del estándar, aunque el informe esté en
castellano). Después, los perfiles que cumplen se listan juntos en una sola línea, y
los que quedaron sin evaluar en otra. En el informe HTML, si la sección pasa de seis
filas se pliega.

---

## Los tres estados

- **cumple** (*pass*): el servicio satisface **todas** las reglas comprobables del
  perfil.
- **falla** (*fail*): al menos una regla se incumple —una violación es una prueba y
  zanja la cuestión—.
- **sin evaluar** (*not-assessed*): el perfil exige algo que el escaneo **no pudo
  observar** (p. ej. una lista de suites concreta cuando no se vio ninguna, o —en un
  perfil de correo— cuando no se pudo resolver la política del dominio). Un
  requisito que no se pudo comprobar **no** se ha cumplido: se ha saltado, y darlo por
  bueno sería certificar un servidor que no se ha entendido. Por eso *sin evaluar*
  nunca se cuenta como *cumple*. Lo mismo cuando el escaneo del servicio quedó
  incompleto: si no se pudo medir algo de lo que dependen las reglas (las versiones,
  las suites, los grupos, las firmas, el certificado…), el perfil sale *sin evaluar*
  con lo que faltó, salvo que lo medido ya lo incumpla.

---

## Los perfiles que trae

Los de la capa **cripto/TLS** son: **Mozilla** (Intermediate y Modern), **BSI** TR-02102-2, **PCI DSS**, **NIST** SP
800-52r2 y SP 800-131A, **FIPS** 140-3, **CNSA** 1.0 y 2.0, **ENS**, **ANSSI** e **ISO/IEC**
27002 (control 8.24). A ellos se suma **NIST SP 800-177** («Trustworthy Email»), el
primer perfil propio del correo. Cada uno cita la sección o tabla exacta del documento en
su `reference` y sus `notes`; los documentos están archivados en el almacén de estándares
con su SHA-256, y cada regla se traza en el `CITATION_MAP` de desarrollo.

**CNSA 2.0** (`cnsa-2.0@draft-06`) codifica el perfil TLS 1.3 de los autores de la NSA,
draft-becker-cnsa2-tls-profile-06, que sigue siendo un borrador del IETF: solo TLS 1.3, solo
`TLS_AES_256_GCM_SHA384`, solo ML-KEM-1024 puro (`MLKEM1024`; el híbrido
`SecP384r1MLKEM1024` no vale, §7.2.1), firmas y certificado ML-DSA-87, un punto de CRL u OCSP
en la hoja (§11), sin 0-RTT (§12) y `require_post_quantum`: un servidor sin ningún grupo
post-cuántico, o sin TLS 1.3, falla. Hoy no lo cumple ningún servidor de correo: mide lo que
falta para migrar, no un error de configuración.

La mayoría son de tipo `algorithm-strength` (miden lo que el servidor ofrece contra las
reglas del documento). `iso-27002-8-24` es `policy-conformance`: ISO/IEC 27002 no nombra
algoritmos, así que ese perfil mide el servidor contra **las propias categorías de la
herramienta**, marcando lo que la política clasifica como débil o inseguro.
`nist-sp-800-177` es `mail-conformance`: mide el **dominio** contra «Trustworthy Email»
—SPF, DKIM, DMARC, DNSSEC, STARTTLS y señalización TLS (DANE o MTA-STS)—, la única capa
de correo que hoy se puede citar contra un documento de política. STARTTLS y la señalización TLS se
exigen **en todos los MX** del dominio (Rec. 5-3, p. 69); un MX al que no se llegó deja
STARTTLS **sin evaluar**, con su nombre, nunca aprobado ni suspendido. La señalización TLS se
exige **en todos los MX** del dominio (Rec. 5-3, p. 69): todos los del RRset MX, también
uno al que el escaneo no llegó o que no intentó (pasado el tope de diez). Un MX alcanzable
lo protege DANE cuando su certificado casa con un TLSA autenticado con DNSSEC; uno que no
respondió, solo lo que se sabe sin conectar —un TLSA autenticado, o que se haya establecido
que no lo hay— o MTA-STS. MTA-STS cuenta exactamente como lo cuenta la comprobación
STARTTLS-STRIPPABLE (`mtasts.protects`): un único registro `_mta-sts` (RFC 8461 §3.1),
`enforce`, un certificado de la política que validó (§3.3) y el MX en su lista `mx` (§4.1);
la misma regla vale para `require_mta_sts`. Un MX del que no se sabe nada, o una política
cuyo certificado no se comprobó (sin almacén de confianza, `--no-trust`, una recuperación sin
respuesta) o cuya descarga no obtuvo respuesta (puede estar en `enforce`), dejan el requisito
**sin evaluar**, con los nombres, nunca aprobado. DKIM cuenta solo con una clave sin
revocar de RSA ≥ 2048 (Rec. 4-3, p. 37, y tabla 4-3: Ed25519 no está aprobado para uso
federal), un SPF que autoriza a cualquiera (`+all`, un rango más ancho que /8 o /16, un `a`/`mx` con
un prefijo así como `a/0`, un `include` de un registro así) no cuenta como SPF, y si DNSSEC no se pudo
verificar el requisito queda **sin evaluar**, nunca aprobado.

**Cada categoría que la norma regula tiene su regla.** Un test recorre los perfiles con la
lista de lo que regula cada norma (versiones, suites, grupos y DH, firmas, certificado,
revocación, 0-RTT, extensiones, renegociación, post-cuántico) y falla si a un perfil le falta
la regla de una de ellas; un perfil nuevo no se incluye sin declarar antes qué regula su
norma. Los grupos los cubre una regla de grupos o la fuerza mínima (`minimum_security_strength`,
que un P-192 o un primo DHE de 1024 bits no alcanzan); donde la norma no da una cifra única
(ANSSI, Mozilla), hay reglas de tamaño propias del intercambio de claves:
`groups.min_ec_bits` (la curva, o la mitad clásica de un híbrido) y `groups.min_dh_bits` (los
`ffdhe*` y el primo `DHE-<bits>` medido). ANSSI-PG-083 exige 2048 bits al primo
(RègleLogDiscretGFp, p. 29) y 250 a la curva (RègleCourbeElliptiqueGFp, p. 30) también en el
intercambio, no solo en la clave del certificado; Mozilla 5.7, `ecdh_param_size` 256 y
`dh_param_size` 2048 (Modern no admite grupos de campo finito), y además los tipos y firmas
de certificado de su configuración (`certificate_types`, `certificate_signatures`). NIST SP
800-52r2 exige la renegociación segura y el secreto maestro extendido (§3.4.1), el grapado
OCSP cuando la hoja nombra un respondedor (§3.4.1.5) y no aceptar 0-RTT (§3.4.3.2); BSI
TR-02102-2, la renegociación segura, el secreto maestro extendido y Encrypt-then-MAC (este
solo donde hay una suite CBC), sin 0-RTT (§3.4.1) y que el servidor rechace la renegociación
que inicia el cliente (§3.3.4.1).

**Lo que solo miden las sondas activas queda sin evaluar sin ellas.** Que el servidor rechace
la renegociación del cliente (BSI) solo lo pregunta la sonda activa, y la revocación de la
hoja, que lee la clase certificado de `iso-27002-8-24`, solo la consultan las sondas activas
(OCSP y CRL). Sin `--active` esas reglas dejan el perfil **sin evaluar**, con el motivo,
nunca *cumple*. Lo mismo cuando las sondas se lanzaron y alguna no preguntó nada (no completó
su saludo, o se perdió su medida): **una sola lista** de lo no medido vale para todas las
reglas de todos los perfiles, sin excepción para las sondas activas, y cualquier entrada de
ella deja el perfil sin evaluar (un test recorre cada perfil con cada entrada).

**Lo que aún no está:** los **RFC** de SPF/DKIM/DMARC/DANE/MTA-STS son especificaciones de
protocolo, no políticas de conformidad citables, así que no se codifican como perfil (la
herramienta ya comprueba esos mecanismos como *findings*, con su nota y sus avisos). Los
**CIS** de servidores de correo (Postfix/Exim/Dovecot) no existen en el catálogo CIS. Los
perfiles de servidor **web** (CIS Apache/IIS/NGINX) no aplican a un servidor de correo y
se dejan fuera a propósito.
