# La seguridad de un servidor de correo, explicada

Esta guía explica, desde cero, las características de seguridad que
**mailServerChecker** comprueba en un servidor de correo. Está pensada para quien
no conoce todavía SPF, DKIM, DMARC o MTA-STS: cada apartado dice **qué es** el
mecanismo, **por qué importa**, **cómo se ve un problema** y **qué comprueba la
herramienta**.

El correo electrónico es antiguo y confiado: el protocolo original (SMTP) no cifra
nada ni comprueba quién envía. Todo lo que sigue son **capas** que se han ido
añadiendo encima para tapar esos dos agujeros —que el correo viaje en claro y que
cualquiera pueda hacerse pasar por tu dominio—. Un servidor de correo bien
configurado las tiene todas; la herramienta te dice cuáles faltan.

Hay dos grandes familias:

- **El transporte** (cómo viaja el correo entre servidores): TLS y STARTTLS,
  las formas de **exigir** ese cifrado —DANE y MTA-STS— y de **restringir quién
  emite** su certificado —CAA—.
- **La autenticación del remitente** (quién puede enviar en tu nombre): SPF,
  DKIM y DMARC.

Y una capa de **informes** (TLS-RPT) para enterarte de los fallos, un
**incentivo** (BIMI) que solo recompensa a quien ya autentica bien, y una señal de
**reputación** (FCrDNS) que mira el DNS inverso de la IP desde la que envías.

---

## El transporte: TLS y STARTTLS

**Qué es.** Cuando el servidor de correo de origen entrega un mensaje al de
destino, abre una conexión SMTP. Por defecto esa conexión es **texto en claro**:
cualquiera que esté en medio de la red (un operador, un wifi, un router
comprometido) puede leer el correo entero. **STARTTLS** (RFC 3207) es un comando
que, nada más saludarse los dos servidores, **sube la conexión a TLS** —el mismo
cifrado que usa la web con `https`— antes de enviar el mensaje. También existe el
**TLS implícito**: puertos que hablan TLS desde el primer byte (465 para envío,
993 para IMAP, 995 para POP3), sin comando previo.

**Por qué importa.** Sin STARTTLS, el correo entre servidores viaja legible. Con
él, va cifrado. Es la diferencia entre mandar una postal y mandar un sobre
cerrado.

**Cómo se ve un problema.** Un servidor que **no ofrece STARTTLS** solo puede
recibir correo en claro: es el fallo más grave del transporte. Igual de grave es
**anunciar STARTTLS pero rechazar el comando**, o aceptarlo y que luego no se complete
ningún handshake TLS (`STARTTLS-BROKEN`): promete cifrado que no funciona y el correo acaba en claro. También cuenta:
ofrecer versiones viejas de TLS (1.0/1.1, retiradas), o suites de cifrado débiles
(RC4, 3DES, cifrados «export»), o un certificado caducado, auto-firmado, con el
nombre que no coincide, **firmado con SHA-1/MD5** (algoritmos rotos), con una **clave
RSA vulnerable a ROCA** (CVE-2017-15361, la privada es recuperable), con un **exponente
público RSA de 1 o par** (cualquiera firma por ella: F, también en un intermedio) o fuera de
FIPS 186-5 A.1.1 (impar y 2^16 < e < 2^256; `CERT-RSA-EXPONENT`, que nombra la hoja o el
intermedio), **sin el uso
`serverAuth`** (mal emitido para TLS de servidor), con un **Key Usage que no deja firmar**
el apretón (sin `digitalSignature`, RFC 8446 §4.4.2.2), **a punto de caducar** (aviso
`CERT-EXPIRING-SOON`), servido con la **cadena incompleta** (sin los intermedios;
`CERT-INCOMPLETE-CHAIN`, que rompe a los clientes que no completan por AIA), o con un
**intermedio débil** en la cadena (una clave RSA de menos de 2048 bits o una firma
SHA-1/MD5 en un certificado intermedio; `CERT-WEAK-INTERMEDIATE`): una cadena es tan
fuerte como su eslabón más débil, así que un intermedio flojo socava la hoja por muy
buena que sea. También comprueba dos reglas de validez de la cadena (RFC 5280): que cada
intermedio esté **autorizado a firmar certificados** —si su extensión *KeyUsage* no
incluye `keyCertSign` pero aun así firmó el de abajo, un validador estricto rechaza la
cadena; `CERT-INTERMEDIATE-NO-KEYCERTSIGN`— y que se respete el **`pathLenConstraint`**
—si un CA limita cuántos intermedios pueden colgar de él y la cadena lo excede,
`CERT-PATH-LENGTH-EXCEEDED`—.

**Qué comprueba la herramienta.** Negocia STARTTLS en cada servicio (SMTP, IMAP,
POP3) y, una vez dentro de TLS, **enumera** todo lo que el servidor ofrece:
versiones de TLS, suites de cifrado, grupos de intercambio de claves (incluida la
**preparación post-cuántica**) y algoritmos de firma; recupera y analiza el
**certificado**; y detecta **vulnerabilidades conocidas** (POODLE, DROWN,
SWEET32…). Sondea **SSL 2.0 aparte** (usa un marco propio, no un registro TLS): si
el servidor lo habla, es DROWN, y si además ofrece cifrados de exportación de 40
bits, el ataque es **práctico** (`SSLV2-EXPORT-CIPHERS`). Con todo eso pone una
**nota A+…F**. Un servicio sin STARTTLS es directamente **F / inseguro**.

---

## Inyección de comandos en STARTTLS

**Qué es.** STARTTLS parte de una conversación **en claro** (el saludo, el `EHLO`, el
propio comando `STARTTLS`) y solo después salta a TLS. La regla es tajante: en cuanto el
servidor acepta `STARTTLS`, **tiene que descartar** todo lo que quede en su búfer de
entrada antes del *handshake* (RFC 3207 para SMTP, RFC 2595/8314 para IMAP/POP3). Un
servidor con este fallo **no lo descarta**: guarda esos bytes y los ejecuta **dentro** de
la sesión ya cifrada. Así, un atacante en la ruta puede escribir en claro `STARTTLS`
seguido de un comando suyo, y ese comando se ejecuta luego como si viniera del cliente
autenticado, por el canal seguro (CVE-2011-1575 y toda la familia de *plaintext injection*
de 2021).

**Por qué importa.** Es una grieta en la frontera misma entre el claro y el cifrado:
permite colar comandos en la sesión autenticada de la víctima —robar credenciales,
redirigir correo, manipular el buzón— pese a que todo «parece» ir por TLS.

**Cómo se ve un problema.** La herramienta lo **prueba activamente** (solo con `--active`):
abre la conversación, envía `STARTTLS` con un comando **inofensivo** (`NOOP`) pegado detrás
—nunca un mensaje, nunca llega a `DATA`: audita, no ataca—, completa el *handshake* y,
**sin enviar ningún comando propio**, se queda escuchando. Si el servidor responde por TLS
a ese `NOOP` que se coló antes del cifrado, es que no vació su búfer: vulnerable
(`STARTTLS-INJECTION`, **alta**). La solución es actualizar el servidor de correo; uno
corregido descarta todo lo recibido entre el `STARTTLS` y el *handshake*.

---

## El endurecimiento del handshake TLS

**Qué es.** Además de la versión y la suite, el handshake TLS lleva una serie de
**extensiones y protecciones** que endurecen la conexión frente a ataques
concretos. No son «encender/apagar TLS», sino los pequeños refuerzos que separan un
TLS correcto de uno robusto. Los que la herramienta comprueba, sondeando el
handshake (también sobre STARTTLS):

- **Renegociación segura** (RFC 5746): sin ella, si el servidor renegocia, es
  vulnerable a la inyección de texto plano de CVE-2009-3555. → `TLS-INSECURE-RENEGOTIATION`.
- **Extended Master Secret** (RFC 7627): ata el secreto maestro a todo el handshake y
  cierra el *Triple Handshake*. → `TLS-NO-EXTENDED-MASTER-SECRET`.
- **Encrypt-then-MAC** (RFC 7366): en suites CBC, cifra antes de autenticar y evita el
  oráculo de relleno de **Lucky13**. → `TLS-NO-ENCRYPT-THEN-MAC`.
- **Compresión TLS** (CRIME): si está activa, un atacante puede recuperar secretos
  observando el tamaño comprimido. → `TLS-COMPRESSION` (grave).
- **Protección de degradación**: el **fallback SCSV** (RFC 7507) y el **centinela de
  degradación** de TLS 1.3 (RFC 8446) impiden que un atacante fuerce una versión
  vieja. → `TLS-NO-FALLBACK-SCSV`, `TLS-NO-DOWNGRADE-SENTINEL`.
- **Preferencia de cifrado del servidor**: que mande el orden del servidor, no el del
  cliente, para que no se pueda arrastrar la conexión a la suite más débil. →
  `TLS-NO-CIPHER-PREFERENCE`.
- **Tolerancia a GREASE** (RFC 8701): que ignore valores desconocidos, señal de una
  pila que no se romperá según crezca TLS. → `TLS-GREASE-INTOLERANT`.
- **0-RTT / early data** (TLS 1.3): acelera la reconexión, pero permite el **replay**
  de la petición inicial; conviene **desactivarlo** salvo que todo lo que se mande en
  0-RTT sea idempotente. → `TLS-0RTT-ENABLED`.

**Por qué importa.** Cada uno tapa un ataque real y publicado. Un servidor puede
ofrecer TLS 1.3 y aun así arrastrar una debilidad de estas en sus suites 1.2.

**Qué comprueba la herramienta.** Cada refuerzo se sondea con un handshake que lee la
respuesta del servidor sin completar la conexión. Distingue **«ausente»** de **«no
medido»**: solo avisa cuando el servidor confirma que le falta, nunca cuando no se
pudo determinar.

También detecta el **TLS mutuo (mTLS)**: si el servicio **pide** un certificado de
cliente en el handshake y si lo **exige** (rechaza el handshake sin él). No es un
fallo —es una forma fuerte de autenticar clientes, útil en el puerto de envío (587)—,
así que se registra como dato, sin penalizar la nota.

---

## SPF — quién puede enviar correo en tu nombre

**Qué es.** SPF (*Sender Policy Framework*, RFC 7208) es un registro **TXT** en el
DNS de tu dominio que enumera **qué servidores tienen permiso para enviar correo**
como tu dominio. Empieza por `v=spf1` y termina con un mecanismo `all` con un
signo delante que dice qué hacer con todo lo que no encaje:

- `-all` (**hard-fail**): rechaza cualquier otro remitente. Es lo correcto.
- `~all` (**soft-fail**): lo marca como sospechoso pero lo deja pasar. Flojo.
- `?all` (**neutral**) o `+all`: no protege nada. `+all` es un error grave.

**Por qué importa.** Sin SPF, cualquiera puede enviar un correo poniendo tu
dominio como remitente y el servidor de destino no tiene forma de saber que es
falso. SPF le da esa forma: «solo estos servidores hablan por mí».

**Cómo se ve un problema.** No tener SPF; tenerlo con `~all` o `?all` (no rechaza
a los suplantadores); tener **más de un** registro SPF (es un error de
configuración —*permerror*— y ninguno se aplica); o superar el **límite de 10
búsquedas DNS** que el estándar impone. Este último es de los fallos más comunes y
más invisibles: cada `include`, `a`, `mx`, `ptr`, `exists` y `redirect` cuenta, y el
límite es **recursivo** —los `include:` de tus proveedores traen los suyos—, así que
un registro que parecía correcto deja de aplicarse (*permerror*) en cuanto la suma
pasa de 10, sin que nada te avise. También cuenta usar el mecanismo `ptr`, **obsoleto**
(RFC 7208 §5.5): es lento, poco fiable y muchos receptores lo saltan (`SPF-PTR`).

**Qué comprueba la herramienta.** Lee el registro, mira el cualificador de `all`,
avisa si hay varios registros, marca el mecanismo `ptr` obsoleto, y —siguiendo cada
`include` y `redirect`— **cuenta las búsquedas DNS recursivas**: si pasan de 10, marca
el `[>10 consultas]` que anticipa el *permerror*. Al seguirlos comprueba además que cada
`include`/`redirect` **apunte a un dominio que sí publique SPF**: si el destino resuelve
pero no tiene registro (un `include:` mal escrito, o un proveedor que retiró el suyo),
es otro *permerror* y avisa con `SPF-INCLUDE-BROKEN`. También lo es **un error de sintaxis en
cualquier parte del registro** o de uno que incluye (RFC 7208 §4.6): un mecanismo desconocido
(`ipv4:`), un `include` sin dominio, un prefijo `ip4` mayor que /32, un segundo `redirect=`. El
receptor ignora el registro entero, así que la herramienta avisa con `SPF-PERMERROR`, con los
términos culpables, y ningún perfil da ese SPF por desplegado. Una consulta que no obtiene
respuesta (SERVFAIL, un plazo agotado) no es «no hay SPF»: es `DNS-LOOKUP-FAILED`, no se
sugiere nada y el dominio queda como escaneado solo en parte.

Un registro también puede **autorizar a cualquiera sin escribir `+all`**, y la herramienta
lo marca igualmente como `SPF-PASS-ALL` (alto), con los términos culpables: un rango
`ip4`/`ip6` que aprueba y es más ancho que /8 (IPv4) o /16 (IPv6), como `ip4:0.0.0.0/0`;
un `a` o `mx` con un prefijo así, como `a/0`, `mx/0` o `a:host.example//0` (RFC 7208 §5.3
y §5.4 comparan al remitente con ese prefijo, así que `a/0` da por bueno a cualquier
remitente IPv4 en cuanto el nombre tiene una dirección); o un `include` de un registro que
a su vez lo permite todo. Un registro así tampoco cuenta como SPF en los perfiles de
conformidad. Solo cuenta lo que un receptor evalúa: los mecanismos **posteriores al primer
`all`** no se alcanzan nunca (RFC 7208 §4.6.2), así que ni dan `SPF-PASS-ALL` ni gastan
consultas DNS (§4.6.4), y el registro sugerido los quita en vez de llevarlos delante del
nuevo `-all`.

---

## DKIM — la firma que prueba que el correo es tuyo

**Qué es.** DKIM (*DomainKeys Identified Mail*, RFC 6376) hace que tu servidor
**firme criptográficamente** cada correo que envía. La **clave pública** para
verificar esa firma se publica en el DNS, en un nombre con un **selector**:
`<selector>._domainkey.tu-dominio`. El servidor de destino recalcula la firma con
esa clave pública: si cuadra, sabe que el correo **viene de verdad de tu dominio**
y que **nadie lo ha manipulado** por el camino.

**Por qué importa.** SPF dice qué servidor puede enviar; DKIM va más allá y prueba
que el contenido no se ha tocado y que la firma la puso quien tiene la clave
privada del dominio. Es la base sobre la que DMARC decide.

**Cómo se ve un problema.** No publicar ninguna clave DKIM; publicar una clave
**revocada** (con el campo `p=` vacío); usar una clave **RSA demasiado corta**
(por debajo de 1024 bits el estándar RFC 8301 la considera insegura; hoy se
recomiendan 2048); o dejar la clave en **modo de pruebas** (`t=y`, que le dice al
receptor que ignore los fallos de firma → la firma no se aplica de verdad,
`DKIM-TESTING`). Ojo: el selector no se puede descubrir solo con el DNS —va en
la cabecera de los correos firmados—, así que la herramienta **sondea los
selectores más comunes** de los grandes proveedores; no encontrar ninguno no
prueba que no uses DKIM, solo que no está en la lista habitual.

**Qué comprueba la herramienta.** Prueba una lista de selectores comunes, y de
cada clave que encuentra saca el **algoritmo** (RSA o Ed25519) y su **tamaño**, y
detecta claves revocadas o en modo de pruebas. Una clave **malformada** (base64
inválido, una clave Ed25519 que no mide 32 bytes o un RSA que no se puede leer) se
avisa con `DKIM-INVALID`: es inservible, así que una firma hecha con ella no verifica y
el correo queda de hecho sin firmar —no se confunde con «no hay DKIM»—. Además mira el
tag `h=` (los hashes que la clave admite): si solo ofrece hashes **débiles**
(`sha1`/`md5`) y ninguno fuerte, avisa con `DKIM-WEAK-HASH` —la RFC 8301 prohíbe
`rsa-sha1`, así que un verificador conforme rechazaría esa firma y el correo quedaría de
hecho sin firmar—.

---

## DMARC — qué hacer cuando SPF o DKIM fallan

**Qué es.** DMARC (RFC 7489) es un registro TXT en `_dmarc.tu-dominio` que **ata
SPF y DKIM** y, sobre todo, le dice al servidor de destino **qué hacer con el
correo que falla** esas comprobaciones. Su parte clave es `p=`:

- `p=none`: no hagas nada, solo **infórmame** (modo de observación).
- `p=quarantine`: mándalo a spam.
- `p=reject`: recházalo del todo. Es lo más fuerte.

También pide informes (`rua=`) que te llegan por correo con un resumen de quién
envía en tu nombre.

**Por qué importa.** SPF y DKIM detectan la suplantación, pero sin DMARC el
servidor de destino no sabe qué hacer con ella, y no recibes informes. DMARC
cierra el círculo: detecta **y actúa**.

**Cómo se ve un problema.** No tener DMARC (`DMARC-MISSING`); tener **más de un**
registro (un *permerror*: el receptor no aplica ningún DMARC, `DMARC-MULTIPLE`);
publicar un registro **sin la etiqueta `p=`**, que es inválido y el receptor descarta
(`DMARC-INVALID`), de modo que no hay protección alguna pese a tener registro;
tenerlo en `p=none`, que solo monitoriza y **no frena** el correo falso (`DMARC-NONE`); aplicarlo solo a
una parte del correo con `pct<100` (`DMARC-PARTIAL`, un hueco por el que se cuela lo
suplantado); dejar los subdominios sin proteger con `sp=none` bajo una política
exigida (`DMARC-SUBDOMAIN-UNPROTECTED`); no publicar destino de informes `rua=`
(`DMARC-NO-RUA`), con lo que no ves quién suplanta tu dominio ni puedes endurecer la
política con seguridad; o apuntar el `rua=` a **otro dominio** (un servicio de
informes externo) que **no ha autorizado** recibirlos: el RFC 7489 §7.1 exige que ese
dominio publique un registro `<tu-dominio>._report._dmarc.<destino>` con `v=DMARC1`, y
sin él un emisor conforme no envía los informes, así que crees que tienes reporting y
en realidad no llega nada (`DMARC-EXTERNAL-RUA-UNAUTHORIZED`).

**Qué comprueba la herramienta.** Lee la política `p=`, la de subdominios `sp=`,
el porcentaje `pct=`, los modos de alineación y los destinos de informe, avisa de
cada una de esas debilidades, y para cada `rua=` en un dominio externo comprueba en el
DNS que ese dominio haya publicado la autorización RFC 7489 §7.1. (Sin lista de
sufijos públicos, «mismo dominio» se aproxima por la relación de subdominio.) También
comprueba el **esquema** de cada `rua=`: si no es `mailto:` ni `https:` los informes no
pueden entregarse —y un `http://` iría en claro—, así que avisa con `DMARC-RUA-INVALID`.

---

## DNSSEC — la firma que hace fiables tus registros DNS

**Qué es.** Todo lo anterior que vive en el DNS —SPF, DKIM, DMARC, MTA-STS, y sobre
todo DANE— se apoya en una suposición: que las respuestas del DNS son auténticas. Por
defecto **no lo son**: el DNS no está firmado, y un atacante en la ruta puede
**falsificar** cualquier registro. **DNSSEC** firma criptográficamente la zona con una
cadena de confianza que sube hasta la **raíz** de IANA, de modo que un resolver puede
verificar que un registro es genuino y no ha sido manipulado.

**Por qué importa.** Es la **base** de las demás capas del DNS. Sin DNSSEC, tu SPF,
DKIM, DMARC y MTA-STS son falsificables, y **DANE no se puede usar en absoluto** (su
huella TLSA solo vale si está firmada). Firmar la zona convierte todos esos registros
de «un dato que hay que creerse» en «un dato verificable».

**Cómo se ve un problema.** Que la zona del dominio **no esté firmada** con DNSSEC; o
que esté firmada pero con **cripto débil** —un **algoritmo obsoleto** (RSASHA1, RSAMD5
o DSA — RFC 8624) o una **clave RSA de menos de 2048 bits** (aunque el hash sea
moderno)—, que deja el DNSSEC (y el DANE que se apoya en él) tan fuerte como SHA-1/MD5
o una clave factorizable.

**Qué comprueba la herramienta.** **Valida por sí misma** la cadena DNSSEC del dominio
hasta la raíz (autenticando su RRset de MX). Distingue dos casos cuando no valida: si el
padre **no publica DS**, el dominio simplemente no está firmado (`DNSSEC-UNSIGNED`); pero si
**sí hay DS** y aun así la cadena no valida (falta un DNSKEY, no cuadra, o una firma
caducó), es **DNSSEC roto** (`DNSSEC-BROKEN`, **alta**): todo resolver validante responde
SERVFAIL, así que el dominio **deja de resolver** para ellos y el correo no llega —un fallo
mucho más grave que estar sin firmar—. Si valida pero con un algoritmo obsoleto, avisa con
`DNSSEC-WEAK-ALGORITHM`; y si el DS del padre usa **solo** un resumen SHA-1 (sin SHA-256),
con `DNSSEC-WEAK-DS-DIGEST` (medio: el RFC 8624 §3.3 dice que un DS SHA-1 **no** se debe
publicar). Y cuando **no puede saberlo** —una consulta DS o DNSKEY sin respuesta, unas
claves de la raíz que no casan con el ancla de la ejecución (una zona interna con ancla
propia) o un algoritmo que el validador no implementa, como Ed448— no afirma ni «rota» ni
«sin firmar»: lo dice con `DNSSEC-UNVERIFIED` (informativo, RFC 4035 §4.3 y §5.2), y nada
de lo que depende de DNSSEC (DANE, una CAA auténtica) se da por probado. Una respuesta
sintetizada de un **comodín** solo vale con la prueba NSEC o NSEC3 de que el nombre exacto no
existe (RFC 4035 §5.3.4, RFC 5155 §8.8): sin ella, una firma de comodín repetida para un
nombre que sí existe pasaría por la suya. Y un NSEC3 con **Opt-Out** sobre el nombre más
cercano no prueba que falte un TLSA: puede haber debajo una delegación sin firmar (RFC 5155
§6 y §8.3), así que esa ausencia no cuenta como autenticada. La misma
validación es la que sostiene DANE y CAA más abajo; el CAA que cuenta es el del host o, si
no tiene, el del antecesor más cercano que lo publique (RFC 8659 §3).

---

## DANE — fijar el certificado del servidor con DNSSEC

**Qué es.** STARTTLS tiene una debilidad: un atacante en medio puede **quitarlo**
(un ataque de *downgrade*), y el servidor de origen, al no ver STARTTLS, entrega
el correo en claro creyendo que no había más remedio. **DANE** (RFC 7672 para
correo, sobre RFC 6698) lo evita publicando en el DNS, en un registro **TLSA**
firmado con **DNSSEC**, una **huella del certificado** que el servidor de correo
debe presentar. Como está firmado por DNSSEC, no se puede falsificar: el servidor
de origen sabe de antemano que **tiene que** haber TLS y con **este** certificado.

**Por qué importa.** Convierte el cifrado de «si se puede» a «obligatorio y
autenticado». Es la defensa contra el *downgrade* de STARTTLS.

**Cómo se ve un problema.** No publicar TLSA (no hay DANE); publicarlo **sin DNSSEC**,
en cuyo caso la huella es falsificable y no se puede confiar en ella
(`DANE-NOT-DNSSEC`); que la huella **no cuadre** con el certificado que el servidor
presenta (`DANE-MISMATCH`), un fallo grave: quien exija DANE no te entregará el correo;
o —el propio *downgrade* que DANE debía frenar— que haya un TLSA publicado y firmado
pero el servicio **no ofrezca TLS usable** (STARTTLS despojado o rechazado, handshake
fallido, o el puerto ni siquiera responde): quien exija DANE no puede conectar, y bajar
a texto claro es justo el ataque que DANE existe para impedir (`DANE-TLS-UNAVAILABLE`).
Esto vale para **cualquier** puerto con TLSA, y pega especialmente a los de cliente con
STARTTLS (submission 587, IMAP 143, POP3 110), donde el *downgrade* es más fácil.

Hay además una cuestión de **qué tipo de huella** se publica. Un TLSA lleva un campo de
*uso del certificado*: `DANE-EE(3)` y `DANE-TA(2)` fijan directamente el certificado del
servidor o su ancla, mientras que `PKIX-EE(1)` y `PKIX-TA(0)` exigen **además** que la
cadena valide contra una CA pública. Para el correo entre servidores (SMTP en el 25), la
RFC 7672 §3.1.3 dice que estos dos últimos **no deberían usarse**: el servidor de origen
autentica de forma oportunista y no tiene una ruta de confianza fiable con la CA pública
para el nombre del MX, así que el requisito PKIX no aporta seguridad y puede hacer que la
entrega falle. Por eso la herramienta avisa con `DANE-TLSA-PKIX-USAGE` (**baja**) si un MX
publica un TLSA con uso 0 o 1; la solución es usar `DANE-EE(3)` o `DANE-TA(2)`.

Y una cuestión menor de formato: el *tipo de coincidencia* del TLSA puede ser un **resumen
SHA-256** (lo recomendado) o el **certificado entero** (`Full(0)`). Publicar el certificado
completo abulta la respuesta DNS sin ninguna ventaja y obliga a regenerar el TLSA cada
renovación, así que la RFC 7671 §3.1.2 lo desaconseja; la herramienta lo señala con
`DANE-TLSA-FULL-MATCH` (**informativo**).

**Qué comprueba la herramienta.** Consulta el registro TLSA de cada servicio (en
`_<puerto>._tcp.<host>`, así que vale para el MX y también para submission/IMAP/POP3),
**valida la firma DNSSEC hasta la raíz** ella misma (no se fía del bit AD de un
resolver ajeno), comprueba que la huella cuadra con el certificado que el servidor
presenta de verdad, y avisa de una huella sin firmar, que no cuadra, o publicada para
un servicio que no llegó a ofrecer TLS.

---

## CAA — qué autoridades pueden emitir tu certificado

**Qué es.** Mientras DANE fija **qué** certificado, CAA (*Certification Authority
Authorization*, RFC 8659) fija **quién** puede emitirlo. Es un registro **CAA** en
el DNS del host que enumera las autoridades de certificación (CA) autorizadas a
emitir certificados para ese nombre: `issue` para certificados normales, `issuewild`
para comodines (`*.dominio`). Una CA que respeta el estándar consulta el CAA antes
de emitir y se niega si no está en la lista.

**Por qué importa.** Sin CAA, **cualquier** CA pública puede emitir un certificado
válido para tu dominio —basta con que alguien la engañe—, y ese certificado serviría
para suplantar tu servidor de correo. CAA reduce esa superficie a las CA que tú
elijas. Un valor de `issue` **vacío** (`issue ";"`) prohíbe la emisión por completo.
Pero solo es de fiar si el registro está firmado con **DNSSEC**: si no, un atacante
puede quitarlo en el momento de la emisión y la restricción no vale de nada.

**Cómo se ve un problema.** No firmar el CAA con DNSSEC (es esquivable); o —lo más
grave— que el certificado que el servidor presenta **contradiga** el CAA: la política
prohíbe emitir y sin embargo hay un certificado, señal de posible **mala emisión** o
de una política que se endureció después de emitir.

**Qué comprueba la herramienta.** Lee el CAA del host, **valida su DNSSEC hasta la
raíz**, y lo cruza con el certificado servido: avisa con `CAA-NOT-DNSSEC` si la
política no está firmada, y con `CAA-FORBIDS-ISSUANCE`/`CAA-FORBIDS-WILDCARD` si un
CAA auténtico prohíbe justo el certificado (o comodín) que se está presentando.

---

## OCSP grapado — probar en el handshake que el certificado sigue vivo

**Qué es.** Un certificado puede **revocarse** antes de caducar (por ejemplo si se
filtra su clave). Para saberlo, un cliente tendría que preguntar al **OCSP** de la
CA en cada conexión —lento y una fuga de privacidad—. El **grapado OCSP** (*OCSP
stapling*, RFC 6066) le da la vuelta: es el **servidor** quien pide periódicamente a
la CA una respuesta OCSP firmada y la **adjunta** («grapa») al certificado durante el
handshake TLS. El cliente la valida sin hablar con la CA. Un certificado puede además
llevar la extensión **must-staple**, que le dice al cliente «exígeme siempre una
grapa; si falta, rechaza».

**Por qué importa.** Sin grapado, la comprobación de revocación es frágil: muchos
clientes la omiten («soft-fail») ante un OCSP lento o caído, así que un certificado
robado y revocado se sigue aceptando. El grapado la hace fiable y barata. Y un
certificado **must-staple** que se sirve **sin** grapa está roto: los clientes
conformes rechazan la conexión.

**Cómo se ve un problema.** Grapar una respuesta que **no valida** (firma incorrecta
o caducada), o —peor— que el servidor **no grape** un certificado marcado como
must-staple. Una grapa que dice **revoked** es directamente un certificado revocado.

**Qué comprueba la herramienta.** Ofrece `status_request` en el handshake (también
sobre STARTTLS) y, si el servidor grapa una respuesta, **valida su firma y frescura**
contra el emisor —sin red, con lo que ya vino—. Avisa con `OCSP-STAPLE-INVALID` si no
valida, `OCSP-MUST-STAPLE-VIOLATED` si un must-staple no grapa, y trata una grapa
`revoked` como certificado revocado (penaliza la nota igual que la revocación por
OCSP/CRL).

---

## MTA-STS — exigir TLS por una política publicada

**Qué es.** MTA-STS (RFC 8461) resuelve el mismo problema que DANE —evitar que se
quite el TLS— pero **sin necesitar DNSSEC**, que muchos dominios no despliegan.
Tiene dos partes: un registro TXT en `_mta-sts.tu-dominio` que avisa de que existe
una política, y la **política en sí**, servida por **HTTPS** en
`https://mta-sts.tu-dominio/.well-known/mta-sts.txt`. Que la política se sirva por
HTTPS es justo lo que la hace difícil de falsificar —pero solo si el **certificado**
de `mta-sts.tu-dominio` es válido y de confianza: un emisor descarta una política que
no puede autenticar—. La política dice el `mode`:

- `enforce`: **exige** TLS válido; si no lo hay, no entrega el correo.
- `testing`: solo informa de los fallos, no bloquea.
- `none`: retirada.

**Por qué importa.** Es la alternativa práctica a DANE para la mayoría de los
dominios. Sin uno de los dos (DANE o MTA-STS), el cifrado del correo entrante es
«oportunista» y se puede degradar.

**Cómo se ve un problema.** No publicar MTA-STS; publicar **más de un** registro
`v=STSv1`, que hace que el emisor asuma que no hay política (RFC 8461 3.1), así que no
protege nada (`MTASTS-MULTIPLE`); publicar el TXT pero que la
política **no se pueda descargar** (mala configuración del HTTPS); que el
**certificado** de `mta-sts.tu-dominio` no valide (caducado, no confiable, autofirmado
o con el nombre equivocado), en cuyo caso un emisor descarta la política y MTA-STS no
protege nada en silencio (`MTASTS-POLICY-CERT-INVALID`); publicar una política
**malformada** —a la que le falta un campo obligatorio (`version: STSv1`, un `mode`
válido, un `max_age` positivo o algún `mx` cuando el modo aplica TLS)— o un TXT sin `id`
válido, que un emisor conforme descarta (RFC 8461 3.1 y 3.2) y deja el dominio sin protección (`MTASTS-INVALID`);
tenerla en `testing`/`none`,
que no obliga a nada; con un `max_age` **muy corto** (`MTASTS-SHORT-MAXAGE`), que hace
que los remitentes la cacheen poco tiempo y sea más fácil despojarla (el RFC recomienda
al menos dos semanas); o que la lista `mx` de la política **no cubra** algún servidor MX
real (`MTASTS-MX-MISMATCH`), un auto-DoS: quien exija MTA-STS rechazará el correo a ese MX.

**Qué comprueba la herramienta.** Lee el TXT y, si está, **descarga la política
por HTTPS** (servida como `text/plain`, que un emisor debe comprobar, RFC 8461 §3.2: con
otro tipo la descarta, y sale `MTASTS-UNREACHABLE` con el motivo) y comprueba el `mode`, los
`mx` autorizados y el `max_age`; además
**valida el certificado** del endpoint `mta-sts.` contra el almacén de confianza del
sistema y el nombre del host (RFC 8461 3.3), avisando si no es válido. Lo que no contestó no
es un defecto: una descarga de la política o una recuperación del certificado que agotan el
plazo, se cortan o dan con un servidor que acepta y calla no dan `MTASTS-UNREACHABLE` ni
`MTASTS-POLICY-CERT-INVALID`, sino una consulta sin respuesta (`DNS-LOOKUP-FAILED` o
`DOMAIN-LOOKUP-FAILED`): el dominio sale incompleto, la política ni protege ni deja de
proteger, y STARTTLS-STRIPPABLE no se afirma. Lo mismo si el certificado no se comprobó
(`--no-trust`).

---

## TLS-RPT — enterarte de los fallos de TLS

**Qué es.** TLS-RPT (RFC 8460) es un registro TXT en `_smtp._tls.tu-dominio` que
pide a los servidores que te envían correo que te manden un **informe** cuando no
consiguen entregarte por TLS (porque el certificado está mal, porque se degradó,
etc.).

**Por qué importa.** DANE y MTA-STS **bloquean** las entregas inseguras; TLS-RPT
te hace **visible** que eso está pasando, para que no falles en silencio. Es el
bucle de realimentación que hace que las otras dos capas se puedan mantener.

**Qué comprueba la herramienta.** Mira si el registro existe y a dónde pide que se
manden los informes; avisa (`TLSRPT-NO-RUA`) si el registro existe pero **no nombra
ningún destino** `rua=`, con lo que no sirve de nada; (`TLSRPT-RUA-INVALID`) si un
`rua=` no usa `mailto:` ni `https:` —no se podrían entregar los informes, y un `http://`
los mandaría en claro (RFC 8460 §3)—; y (`TLSRPT-MULTIPLE`) si hay **más de un** registro
`v=TLSRPTv1`, que hace que el emisor asuma que no hay TLS-RPT en absoluto (RFC 8460 §3).

---

## BIMI — tu logo junto al correo, pero solo si autenticas

**Qué es.** BIMI (*Brand Indicators for Message Identification*) es un registro TXT
en `default._bimi.tu-dominio` que apunta a un logo (`l=`, un SVG con un perfil muy
concreto) y, opcionalmente, a un **certificado de marca** o VMC (`a=`, un
*Verified Mark Certificate* que acredita que ese logo es de verdad tuyo). Los
buzones que lo admiten enseñan ese logo junto a tus mensajes.

**Por qué importa.** BIMI **no es un control de transporte** como los anteriores:
no cifra ni bloquea nada. Es un incentivo. Su condición de entrada es que el
dominio tenga un **DMARC exigido** (`p=quarantine` o `p=reject`): un buzón solo
muestra el logo cuando el mensaje ha pasado la autenticación *y* la política manda
actuar sobre lo que falla. Por eso publicar BIMI es, en la práctica, una señal de
que alguien ya se ha tomado en serio SPF, DKIM y DMARC — y publicarlo **sin** ese
DMARC exigido no sirve de nada: el logo no aparecerá.

**Qué comprueba la herramienta.** Lee el registro, extrae la URL del logo (`l=`) y
la del VMC (`a=`) si la hay, y — esto es lo importante — avisa con
`BIMI-INEFFECTIVE` cuando hay BIMI publicado pero el DMARC del dominio no está en
`quarantine` ni `reject`: es un registro que no llegará a hacer nada. También avisa
con `BIMI-NO-VMC` si hay logo pero **sin VMC** (`a=`), porque algunos buzones (como
Gmail) exigen el VMC para mostrarlo. Y con `BIMI-INSECURE-URL` si la URL del logo o
del VMC **no es `https`**: la especificación de BIMI exige `https` en `l=` y `a=`, y
descargar el logo o el certificado en claro deja que un atacante en la ruta los cambie.

---

## FCrDNS — el DNS inverso de tu servidor, confirmado

**Qué es.** FCrDNS (*Forward-Confirmed reverse DNS*) es una comprobación en dos
pasos sobre la dirección IP de tu servidor de correo. Primero se busca el registro
**PTR** de la IP (el DNS *inverso*: de `203.0.113.10` a un nombre como
`mx.tu-dominio`); después se resuelve ese nombre hacia delante y se confirma que
**vuelve** a la misma IP. Si las dos direcciones coinciden, la IP está
«forward-confirmed».

**Por qué importa.** No es un registro que publiques en tu zona como SPF o DMARC:
es una propiedad de la IP desde la que envías. Casi todos los servidores que
reciben correo lo comprueban en la IP que se conecta, porque las botnets y los
hosts comprometidos rara vez tienen un PTR bien puesto. Una IP **sin PTR**, o con
un PTR que **no vuelve** a ella, es una de las señales de spam más usadas: tu
correo legítimo acaba en gris o rechazado aunque SPF, DKIM y DMARC estén perfectos.
El PTR lo pone quien controla la IP —tu proveedor de alojamiento—, no el registrador
del dominio, y por eso se olvida con frecuencia.

**Cómo se ve un problema.** El host MX resuelve a una IP que no tiene PTR, o cuyo
PTR apunta a un nombre genérico del proveedor que resuelve a otra IP (o a ninguna).

**Qué comprueba la herramienta.** Para **cada host MX** del dominio resuelve sus
direcciones A/AAAA, busca el PTR de cada una y comprueba que vuelve a la misma
dirección. Avisa con `FCRDNS-NO-PTR` (sin DNS inverso), `FCRDNS-MISMATCH` (hay PTR
pero no se confirma), `MX-NO-ADDRESS` (el host MX ni siquiera resuelve a una IP) y
`MX-PRIVATE-IP` (el host MX **sí** resuelve, pero a una dirección **interna** —RFC 1918,
loopback o link-local—, inalcanzable desde internet, salvo que sea un dominio solo interno).
También comprueba que cada registro MX **nombre un host y no una IP** (`MX-IP-LITERAL`,
inválido según RFC 5321 5.1). Y si el dominio publica un **MX nulo** (un único `MX 0 .`,
RFC 7505) lo informa con `MX-NULL`: ese registro declara que el dominio **no recibe
correo**, así que no hay servidores que sondear; un dominio que no recibe correo debería
además blindar su nombre contra la suplantación con SPF `-all` y DMARC `p=reject`.
Por último, comprueba que cada MX **nombre un host canónico y no un alias** (`MX-POINTS-TO-CNAME`):
la RFC 2181 §10.3 prohíbe que el valor de un MX sea un CNAME —algunos emisores lo tratan
mal y, sobre todo, rompe DANE, cuyo registro TLSA se ancla en el nombre del propio
intercambiador—.

---

## Registros SRV — cómo los clientes descubren tus servidores

**Qué es.** En vez de configurar a mano el servidor de envío o de buzón, un cliente
de correo puede **descubrirlo solo** preguntando al DNS por registros SRV (RFC 6186):
`_submission._tcp`, `_imap._tcp`, `_pop3._tcp` para las variantes en claro, y
`_submissions._tcp`, `_imaps._tcp`, `_pop3s._tcp` para las de **TLS implícito**
(puertos 465/993/995, cifrados desde el primer byte).

**Por qué importa.** El RFC 8314 —el mismo que empuja el TLS implícito frente a
STARTTLS— recomienda en su §3.3 anunciar **solo** las variantes con TLS implícito y
publicar las de texto claro apuntando a la raíz (`.`), el marcador de «servicio no
disponible». Anunciar `_imap._tcp` o `_submission._tcp` invita al cliente a conectarse
por un puerto en claro y a intentar STARTTLS, justo el escalón que un atacante puede
tumbar con un *downgrade*.

**Cómo se ve un problema.** Que el dominio publique registros SRV de servicio en claro
con un destino real (un nombre de host, no `.`).

**Qué comprueba la herramienta.** Consulta los tres SRV en claro del dominio y, si
alguno resuelve a un destino real, avisa con `SRV-CLEARTEXT-ADVERTISED` (informativo):
conviene anunciar las variantes de TLS implícito y apuntar las de texto claro a `.`.
Un destino raíz (`.`) se lee como «sin servicio» y **no** se marca.

**Además, estos SRV sirven para descubrir servicios.** Al auditar un **dominio**, la
herramienta no se queda en el MX (la recepción entre servidores, en el puerto 25):
lee los seis SRV RFC 6186 —incluidos los de TLS implícito— para encontrar los
servicios de **cliente** (submission, IMAP, POP3) que el dominio anuncia, con su host
y su puerto, y los audita también: nota TLS, certificado y **DANE**. Así el informe de
un dominio cubre tanto la recepción como el acceso de los usuarios, sin tener que fijar
cada host a mano. (Si el dominio no publica esos SRV, no hay nada que descubrir.)

---

## Autoconfiguración de clientes — el aprovisionamiento automático

**Qué es.** Para que el usuario no tenga que teclear servidores y puertos, los clientes
de correo se **autoconfiguran**: con solo la dirección de correo, descargan un pequeño
documento XML que les dice qué servidores usar, en qué puertos, con qué cifrado y qué
método de autenticación. Thunderbird lo busca en
`https://autoconfig.<dominio>/mail/config-v1.1.xml` (y en
`https://<dominio>/.well-known/autoconfig/…`); Outlook usa un mecanismo equivalente,
*autodiscover*.

**Por qué importa.** Ese documento se descarga **antes de que el usuario tenga
credenciales**, así que el cliente confía en él ciegamente. Si se sirve por un canal
**sin autenticar** —HTTP en claro—, un atacante en la ruta puede sustituirlo por otro
que apunte el cliente a **servidores controlados por él** o que le diga que autentique
**en claro**: en cuanto el usuario teclea su contraseña, la entrega al atacante. Es un
robo de credenciales que ocurre sin que nada se lo advierta al usuario.

**Cómo se ve un problema.** Que `autoconfig.<dominio>` responda el documento de
configuración por **HTTP** (puerto 80, sin TLS), no solo por HTTPS.

**Qué comprueba la herramienta.** Si `autoconfig.<dominio>` resuelve, hace un `GET`
**pasivo** (sin credenciales) del documento por HTTP en claro; si vuelve un autoconfig
reconocible, avisa con `AUTOCONFIG-CLEARTEXT`. La solución es servir la
autoconfiguración **solo por HTTPS** con un certificado válido y dejar de responderla
por HTTP.

**Y aunque venga por HTTPS: qué configuración anuncia.** Un documento servido
correctamente por HTTPS todavía puede **provisionar en claro**. Cada servidor que
describe lleva un `socketType`: `SSL` (TLS implícito), `STARTTLS` o `plain`. Si declara
`plain`, le está diciendo al cliente que se conecte **sin ningún cifrado**, y las
credenciales y el correo viajan en claro en **cada** conexión, por muy bien entregada
que estuviera la propia configuración. La herramienta descarga la config por HTTPS
—probando las **dos ubicaciones** que usan los clientes: el subdominio
`autoconfig.<dominio>` y la ruta `/.well-known/autoconfig/` del propio dominio (hoy la
más habitual)— y, si algún `socketType` es `plain`, avisa con `AUTOCONFIG-PLAIN-SOCKET`.
La solución es anunciar solo `SSL` o `STARTTLS`, nunca `plain`.

**Y el equivalente de Microsoft: *autodiscover*.** Outlook descubre la configuración
en `https://autodiscover.<dominio>/autodiscover/autodiscover.xml`, pero si no la
encuentra prueba la versión en `http://` y **sigue la redirección** que reciba. Ese
salto por HTTP en claro es un método estándar de Microsoft, pero **falsificable**: un
atacante en la ruta puede responder la redirección con un servidor suyo y quedarse con
las credenciales que Outlook envíe a continuación. La herramienta hace un `GET` pasivo
(sin credenciales, sin `POST`) que solo lee la **línea de estado**; si `autodiscover.
<dominio>` responde con una redirección, avisa con `AUTODISCOVER-HTTP-REDIRECT`
(**informativo**, porque el método es de uso legítimo y muy extendido). Conviene
preferir el punto final HTTPS o el método por registro SRV (`_autodiscover._tcp`) y no
depender de la redirección en claro.

Pero **ese método por SRV también hay que publicarlo bien**: Outlook consulta
`_autodiscover._tcp.<dominio>`, obtiene un `destino:puerto` y se conecta ahí, y
Microsoft exige que ese destino sirva **HTTPS en el puerto 443**. Si el SRV anuncia el
**puerto 80**, dirige el intercambio de aprovisionamiento a HTTP en claro —el mismo
riesgo de la redirección, ahora en el propio registro—, así que la herramienta avisa con
`AUTODISCOVER-SRV-CLEARTEXT` (**baja**). La solución es apuntar el SRV a un host HTTPS en
el 443.

---

## Higiene del servidor SMTP

**Qué es.** Más allá del cifrado y el DNS, la propia **conversación SMTP** revela
malas configuraciones clásicas. La herramienta mira tres:

- **Relé abierto** (*open relay*): un servidor que acepta correo de un remitente
  externo hacia un destinatario externo se convierte en un **cañón de spam** a nombre
  de tu dominio. La sonda hace `MAIL FROM`/`RCPT TO` entre dos dominios reservados
  (RFC 2606) y **nunca envía DATA** —no se relaya nada—; si el `RCPT` se acepta, es un
  relé abierto. → `OPEN-RELAY` (crítico).
- **Autenticación en claro**: si el servicio ofrece autenticar credenciales **antes**
  de STARTTLS, un cliente puede mandar usuario y contraseña por una conexión sin cifrar
  —justo lo que STARTTLS evita—. Cada protocolo lo delata distinto: SMTP anunciando
  `AUTH` (RFC 3207/8314), IMAP **sin** `LOGINDISABLED` (RFC 2595, acepta `LOGIN` en
  claro), POP3 ofreciendo `USER`/`SASL` antes de `STLS`. → `SMTP-AUTH-CLEARTEXT`,
  `IMAP-CLEARTEXT-LOGIN`, `POP3-CLEARTEXT-LOGIN`.
- **Mecanismo SASL obsoleto**: aun con TLS, anunciar `CRAM-MD5` o `DIGEST-MD5` es un
  problema: usan MD5 y obligan al servidor a guardar las credenciales de forma
  **recuperable**, así que una fuga del buzón las expone (RFC 8314 recomienda `PLAIN`
  sobre TLS o `SCRAM-SHA-256`). Los mecanismos se leen antes de TLS y **también dentro**
  (tras STARTTLS y en 465/993/995, con `EHLO`, `CAPABILITY` o `CAPA`): un servidor con
  `smtpd_tls_auth_only` o con los valores de Dovecot solo los anuncia ahí, y esconderlos tras
  TLS no impide usarlos. → `WEAK-SASL-MECHANISM`.
- **Enumeración de usuarios** (`VRFY`/`EXPN`): si el servidor **confirma** direcciones
  con `VRFY` o expande listas con `EXPN`, un atacante puede cosechar destinatarios
  válidos para *spear-phishing*. Un servidor endurecido responde `252`/`502`. →
  `SMTP-VRFY-ENABLED`, `SMTP-EXPN-ENABLED`.

**Por qué importa.** Son fallos de configuración del propio servidor, no del cifrado
ni del DNS: un servidor con TLS impecable puede seguir siendo un relé abierto o filtrar
sus usuarios.

**Qué comprueba la herramienta.** El **AUTH en claro** se lee de las capacidades EHLO
que ya se capturan (pasivo). El **relé abierto** y la **enumeración VRFY/EXPN** hablan
comandos SMTP al servidor, así que son sondas **activas** —solo con `--active`, y solo
contra servicios SMTP—.

---

## Cómo se combina todo en la nota

La herramienta separa dos niveles:

- **Por servicio** (cada servidor MX en su puerto): pone una **nota A+…F** al
  **transporte**, según lo que ofrece (protocolos, suites, grupos, firmas y
  certificado), con **topes**: cualquier cosa insegura, un certificado inválido o
  **la ausencia de STARTTLS** bajan la nota a F. Añade las **vulnerabilidades**
  conocidas que detecte.
- **Por dominio**: convierte las debilidades de la **política** (SPF, DKIM, DMARC,
  MTA-STS, TLS-RPT) en una lista de **hallazgos**, cada uno con su gravedad.

Así, un vistazo te dice a la vez si el **canal** va cifrado y autenticado y si el
**dominio** está protegido contra la suplantación —las dos mitades de la
seguridad del correo—. Cómo sale exactamente cada nota, con todos los topes y ejemplos
calculados, está en [puntuación y notas](politica-puntuacion.md).
