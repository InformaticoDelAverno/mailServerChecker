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
```

`--profile` es repetible. Un perfil cripto/TLS se mide contra **cada servicio** y añade,
por servicio, una línea `compliance <id>: <estado>` con cada requisito incumplido si
falla. Un perfil `mail-conformance` se mide contra el **dominio**, así que su línea
`compliance <id>: <estado>` cuelga del bloque del dominio, no de un servicio.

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
  nunca se cuenta como *cumple*.

---

## Los perfiles que trae

Los de la capa **cripto/TLS** (portados del hermano web, que audita el mismo transporte)
son: **Mozilla** (Intermediate y Modern), **BSI** TR-02102-2, **PCI DSS**, **NIST** SP
800-52r2 y SP 800-131A, **FIPS** 140-3, **CNSA** 1.0, **ENS**, **ANSSI** e **ISO/IEC**
27002 (control 8.24). A ellos se suma **NIST SP 800-177** («Trustworthy Email»), el
primer perfil propio del correo. Cada uno cita la sección o tabla exacta del documento en
su `reference` y sus `notes`; los documentos están archivados en el almacén de estándares
con su SHA-256, y cada regla se traza en el `CITATION_MAP` de desarrollo.

La mayoría son de tipo `algorithm-strength` (miden lo que el servidor ofrece contra las
reglas del documento). `iso-27002-8-24` es `policy-conformance`: ISO/IEC 27002 no nombra
algoritmos, así que ese perfil mide el servidor contra **las propias categorías de la
herramienta**, marcando lo que la política clasifica como débil o inseguro.
`nist-sp-800-177` es `mail-conformance`: mide el **dominio** contra «Trustworthy Email»
—SPF, DKIM, DMARC, DNSSEC, STARTTLS y señalización TLS (DANE o MTA-STS)—, la única capa
de correo que hoy se puede citar contra un documento de política.

**Lo que aún no está:** los **RFC** de SPF/DKIM/DMARC/DANE/MTA-STS son especificaciones de
protocolo, no políticas de conformidad citables, así que no se codifican como perfil (la
herramienta ya comprueba esos mecanismos como *findings*, con su nota y sus avisos). Los
**CIS** de servidores de correo (Postfix/Exim/Dovecot) no existen en el catálogo CIS. Los
perfiles de servidor **web** (CIS Apache/IIS/NGINX) no aplican a un servidor de correo y
se dejan fuera a propósito.
