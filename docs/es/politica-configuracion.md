# Manual de política — la configuración sugerida

Volver al [manual](README.md) · relacionado:
[puntuación y notas](politica-puntuacion.md) ·
[algoritmos](politica-algoritmos.md) ·
[seguridad del correo](seguridad-del-correo.md) ·
[English](../en/politica-configuracion.md).

Además de la nota y los hallazgos, cada informe trae **qué cambiar**: un bloque de
configuración para el servidor (Postfix o Dovecot) y los registros DNS del dominio. Esta
página explica de dónde sale cada línea, qué cierra y qué no, y cómo se controla. Es lo
que hacen hoy `build_recommendations` en
[`assessment.py`](../../mail_server_checker/assessment.py) y `build_dns_records` en
[`policy_findings.py`](../../mail_server_checker/policy_findings.py).

---

## Tres reglas

1. **Solo para problemas presentes.** Ninguna línea es una plantilla: cada una responde a
   un hallazgo de ese servicio o dominio. Un servicio sin nada que cambiar no tiene bloque.
2. **Cada línea dice qué cambia y qué retira.** El comentario nombra las versiones o
   suites que desaparecen («Esto retira TLS 1.0…»), y avisa de si se puede aplicar ya
   (el servidor ya admite todo lo que la línea conserva) o si no queda nada después.
3. **Nunca promete de más.** Lo que no se arregla con una directiva (renovar un
   certificado, actualizar el software) sale como **comentario sin directiva**, y una
   línea solo cuenta como que «cierra» un hallazgo si de verdad retira **todo** lo que lo
   provoca. El plan de remediación del parque se apoya en eso.

---

## Para qué software

El bloque se escribe para **Postfix** (SMTP) o **Dovecot** (IMAP y POP3). Si el saludo del
servidor nombra uno de los dos, ese; si nombra otro (Exim, por ejemplo) o ninguno, el
habitual para el servicio, y el bloque lo dice en su primera línea («no se identificó el
software; directivas de Postfix…»). Las directivas usan la forma `nombre = valor` de
`main.cf` y de la configuración de Dovecot; la única excepción es exigir TLS en el 587, que
es una opción del servicio `submission` en `master.cf` (`-o smtpd_tls_security_level=encrypt`):
en `main.cf` también obligaría al relé del puerto 25 a exigir STARTTLS, lo que el RFC 3207 §4
prohíbe.

**Dovecot 2.3 y 2.4.** La 2.4 renombró varios ajustes y cada versión se niega a arrancar
con un ajuste que no conoce, así que una línea con el nombre equivocado tumba IMAP y POP3.
El saludo de Dovecot no dice su versión; la única señal en la red es `IMAP4rev2`, que solo
anuncia la 2.4. Con ella, el bloque usa los nombres de la 2.4; sin ella, los ajustes que
cambian van como **comentario con los dos nombres** (y el bloque avisa de que la versión no
se pudo saber), y solo son líneas para pegar los que se escriben igual en las dos
(`ssl = required`, `ssl_min_protocol`, `ssl_cipher_list`).

---

## Del hallazgo a la directiva

| Problema (hallazgo) | Postfix | Dovecot | Cierra |
|---|---|---|---|
| Sin STARTTLS (`NO-STARTTLS`) | `smtpd_tls_security_level = may` (en el 587, `-o smtpd_tls_security_level=encrypt` en `master.cf`) | `ssl = required` | ese hallazgo |
| STARTTLS roto (`STARTTLS-BROKEN`) | comentario: revisar certificado, clave y registro (el nivel ya está puesto) | igual | ese hallazgo, como acción |
| SSL 2/3 o TLS 1.0/1.1 aceptados | `smtpd_tls_protocols` y `smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1` | `ssl_min_protocol = TLSv1.2` | `protocol-weak` / `protocol-insecure`, si retira todos los débiles o inseguros |
| Suites débiles o inseguras | `smtpd_tls_ciphers` y `smtpd_tls_mandatory_ciphers = high` + `smtpd_tls_exclude_ciphers` con las familias | `ssl_cipher_list = HIGH:!…` con las familias | `cipher-insecure` si retira todas las inseguras y `cipher-weak` si retira todas las débiles (cada una por su lado), y las vulnerabilidades de esas familias (`ANON-CIPHER`, `RC4`, `SWEET32`…) |
| El servidor no impone su orden de suites (`TLS-NO-CIPHER-PREFERENCE`) | `tls_preempt_cipherlist = yes` | 2.3: `ssl_prefer_server_ciphers = yes`; 2.4: `ssl_server_prefer_ciphers = server` | ese hallazgo |
| AUTH en claro antes de STARTTLS (`SMTP-AUTH-CLEARTEXT`) | `smtpd_tls_auth_only = yes` | — | ese hallazgo |
| Autenticación con contraseña antes de TLS (`IMAP-CLEARTEXT-LOGIN`: sin `LOGINDISABLED` o con un `AUTH=` de contraseña; `POP3-CLEARTEXT-LOGIN`: `USER` o `SASL` con algún mecanismo; `MANAGESIEVE-CLEARTEXT-AUTH`) | — | 2.3: `disable_plaintext_auth = yes`; 2.4: `auth_allow_cleartext = no` | esos hallazgos |
| DH débil (`WEAK-DH`) o Logjam confirmado | `smtpd_tls_eecdh_grade = auto` + `smtpd_tls_dh1024_param_file = /etc/postfix/dh2048.pem` | 2.3: `ssl_dh = </etc/dovecot/dh.pem`; 2.4: `ssl_server_dh_file = /etc/dovecot/dh.pem` | `WEAK-DH`, `LOGJAM` |
| Compresión TLS (`TLS-COMPRESSION`) | `tls_ssl_options = NO_COMPRESSION` | 2.3: `ssl_options = no_compression`; 2.4: no hay ajuste (comentario: actualizar OpenSSL) | ese hallazgo |

**Las familias de suites.** Las exclusiones solo usan palabras clave de OpenSSL que
retiran una familia entera, a partir de las etiquetas de la suite: `anon` → `aNULL`,
`null` → `eNULL`, `export` → `EXPORT`, `rc4` → `RC4`, `3des` → `3DES`, `des` → `DES`,
`md5` → `MD5`. Una suite débil o insegura que ninguna familia cubre (por ejemplo, una
CBC con SHA-1, débil por la política pero sin palabra clave propia) **no se adivina**: se
nombra en el comentario para que la quites a mano, y entonces la línea no cuenta como
que cierra `cipher-weak`. Qué es débil o inseguro lo decide la política de
[algoritmos](politica-algoritmos.md): si cambias una categoría, cambia el bloque.

**Solo comentario** (no hay directiva que lo arregle):

- mecanismos SASL obsoletos (`WEAK-SASL-MECHANISM`: `CRAM-MD5`, `DIGEST-MD5`): se nombran
  para quitarlos de la lista de mecanismos;
- cadena incompleta (`CERT-INCOMPLETE-CHAIN`): servir la cadena completa;
- Heartbleed, inyección CCS e inyección STARTTLS: solo los cierra **actualizar** el
  software;
- todo lo del certificado (`certificate-weak`/`-insecure`, caducidad cercana,
  intermedios débiles, *must-staple* incumplido, CAA que prohíbe la emisión…): renovar o
  volver a emitir.

---

## Los registros DNS del dominio

Para un dominio (no para un `host:puerto` fijado), los hallazgos de su capa DNS traen el
registro que los cierra, **construido a partir de lo que ya publica**, no de una
plantilla:

| Hallazgos | Registro sugerido |
|---|---|
| `SPF-MISSING`, `SPF-PASS-ALL`, `SPF-NEUTRAL`, `SPF-SOFTFAIL` | `dominio TXT` con el SPF actual término a término: el `all` pasa a `-all` y se quitan los términos que autorizan a cualquiera (rangos más anchos que /8 o /16, `include` de un registro que lo permite todo); a un `a` o `mx` con un prefijo así solo se le quita el prefijo (`a/0` → `a`), porque nombra un emisor real. Los mecanismos posteriores al primer `all` se quitan: ningún receptor los evalúa y, delante del nuevo `-all`, sí lo haría. Si no hay SPF, o no queda ningún emisor real, `v=spf1 mx -all`, y el comentario lo dice (un `-all` a secas prohibiría el correo del propio dominio). Un registro con `redirect=` y sin `all` no lleva línea: un `all` añadido anularía la redirección (RFC 7208 §6.1), así que el comentario remite al registro de destino |
| `DMARC-MISSING`, `-NONE`, `-INVALID`, `-PARTIAL`, `-SUBDOMAIN-UNPROTECTED`, `-NO-RUA`, `-MULTIPLE` | `_dmarc.dominio TXT` con `p=reject` (o la que ya imponga), subdominios cubiertos, sin `pct`, y la dirección de informes que ya tenga o `dmarc@dominio` |
| `MTASTS-MISSING`, `-MULTIPLE`, `-UNREACHABLE`, `-INVALID`, `-NOT-ENFORCE`, `-SHORT-MAXAGE`, `-MX-MISMATCH` | `_mta-sts.dominio TXT "v=STSv1; id=<fecha>"` y, en el comentario, el fichero de política: `mode: enforce`, un `mx:` por intercambiador real y `max_age: 1209600` (dos semanas) |
| `TLSRPT-MISSING`, `-MULTIPLE`, `-NO-RUA`, `-RUA-INVALID` | `_smtp._tls.dominio TXT "v=TLSRPTv1; rua=…"` |
| `DANE-MISMATCH` en un servicio | `_<puerto>._tcp.<host> TLSA 3 1 1 <SPKI-SHA256>`, con la receta para calcular el resumen |
| `DANE-NOT-DNSSEC`, `DNSSEC-UNSIGNED` | comentario: firmar la zona con DNSSEC (sin eso, DANE no vale) |

---

## Cuándo sale y cómo se apaga

| Formato | Bloque de servidor y registros DNS |
|---|---|
| `console`, `html` | sí, salvo con `--no-config-suggestions` (o la casilla equivalente de la web) |
| `text` | **siempre**: es el informe que se guarda para trabajar con él |
| `json` | el **plan de remediación** (`remediation_plan`) del parque, vacío con `--no-config-suggestions` (`--summary-only` acorta la pantalla, no el JSON); cada servicio lleva además sus `recommendations` |
| `csv`, `sarif`, `openmetrics`, `inventory` | no: son formatos por hallazgo o de inventario |

Con más de un servicio (un solo dominio con dos MX ya cuenta), el **plan de
remediación** agrupa los cambios por lo que se aplicaría (el mismo **bloque** de directivas
con los mismos valores —las dos de protocolos de Postfix son un solo cambio, porque una sin
la otra no cierra nada—, el mismo registro DNS o la misma acción), suma lo que cierra donde aplica y
lo ordena por la gravedad más alta que retira, luego por cuánto retira y por en cuántos
sitios aplica. Un hallazgo que ninguna línea cierra pero que dice qué hacer entra también,
para que el plan no pierda el trabajo que la configuración no hace.

---

## Ejemplo trabajado

Un Postfix en el 25 que acepta TLS 1.3, 1.2 y 1.0, ofrece
`TLS_RSA_WITH_3DES_EDE_CBC_SHA` junto a dos suites AEAD y anuncia `AUTH` antes de
STARTTLS. Nota **C** (protocolo y cifrado débiles: base 70, y TLS 1.0 topa en C; ver
[puntuación](politica-puntuacion.md)); hallazgos `protocol-weak`, `cipher-weak` y
`SMTP-AUTH-CLEARTEXT`. El bloque que sale, con sus comentarios:

```
# Acepta solo TLS 1.2 y 1.3. Se puede aplicar ya: el servidor ya admite todo lo que esta
# línea conserva. Esto retira TLS 1.0: comprueba que ningún cliente ni remitente dependa
# aún de ello.
smtpd_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
# Excluye las familias a las que pertenecen las suites débiles o inseguras. Se puede
# aplicar ya: […] Esto retira TLS_RSA_WITH_3DES_EDE_CBC_SHA: […]
smtpd_tls_ciphers = high
smtpd_tls_mandatory_ciphers = high
smtpd_tls_exclude_ciphers = 3DES
# Anuncia AUTH solo dentro de TLS, para que las credenciales nunca viajen en claro.
smtpd_tls_auth_only = yes
```

Aplicado, el servicio se queda con TLS 1.3 y 1.2 y dos suites AEAD; con la firma
`rsa_pss_rsae_sha256` y un certificado válido, la clase protocolo vale 80 y las demás 100:
(80·3 + 100·3 + 100·2 + 100·1 + 100·3) / 12 = 1140 / 12 = **95** → **A+**, sin topes.
