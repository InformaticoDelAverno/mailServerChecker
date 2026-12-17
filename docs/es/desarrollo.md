# Desarrollo

> **English:** esta guía también está en [inglés](../en/desarrollo.md).

Cómo está construida la herramienta por dentro y qué se le exige a cualquier
cambio. mailServerChecker se rige por un listón de calidad estricto: cobertura al
100 %, cero dependencias de ejecución y análisis estático sin excepciones.

## Los principios

- **Cero dependencias de ejecución.** Solo la biblioteca estándar de Python. No se
  usa `import ssl`, ni un cliente de DNS externo, ni una biblioteca de cripto: el
  motor TLS, el resolutor DNS con validación DNSSEC y las primitivas
  criptográficas están hechos a mano. La única dependencia de desarrollo es
  `coverage`.
- **Python 3.9 en adelante.** El código se escribe para el 3.9; la CI corre la
  suite en un 3.9 real.
- **Puertas duras, no consejos.** `ruff` y `mypy` (estricto) a **cero** avisos, y
  el **100 % de cobertura** de sentencias *y* ramas, sin exclusiones. No son metas:
  un cambio que las rompa no entra.

## El mapa del paquete

`mail_server_checker/` se divide en dos mitades:

**El motor cripto/TLS**: las primitivas de `crypto/`, el motor TLS de `tls/` (códec de wire,
sondeo, enumeración de versiones/suites/grupos/firmas, handshake 1.2 y 1.3,
detección de características y de vulnerabilidades activas), el análisis de
certificados de `pki/` (X.509, cadena, confianza, CT, OCSP, CRL, ROCA), y el
`resolver.py` + `dnssec.py` (resolución iterativa y validación DNSSEC hasta el
ancla raíz IANA).

**La capa propia del correo**: el diálogo STARTTLS por protocolo (`smtp.py`,
`imap.py`, `pop3.py`, sobre `starttls.py`), el cliente DNS de correo (`dns.py`:
MX, TXT, TLSA y la evaluación DANE), las cinco políticas (`spf.py`, `dkim.py`,
`dmarc.py`, `mtasts.py`, `tlsrpt.py`), el orquestador (`scanner.py`), y la nota
(`policy.py` sobre `data/algorithms.json`, `assessment.py`, `strength.py`,
`vulnerabilities.py`). Encima, tres interfaces (`cli.py`, `mcp/`, `web/`) y los
formatos de informe (`reporting/`).

**La costura `connect`.** Para que la misma enumeración TLS del motor funcione
tanto sobre TLS implícito como sobre un *upgrade* STARTTLS, el sondeo acepta un
parámetro opcional `connect` —un abridor de conexión— que por defecto conecta
directo, y que la capa de transporte del correo rellena con uno que conduce el
diálogo STARTTLS y devuelve el socket ya cebado.

## Correr las pruebas

Solo la biblioteca estándar:

```sh
python -m unittest discover -s tests -t .
```

Con cobertura de ramas (la puerta):

```sh
make coverage-unit                 # tiene que dar 100 %
```

Eso es exactamente lo que mide el trabajo `coverage:unit` del CI, en cada push:
la cifra de los **tests unitarios solos**, sin laboratorio. La combinada (unitarios
+ laboratorio) la mide `make ci-lab`, y no es la misma promesa: el laboratorio
puede alcanzar un camino que la suite unitaria haya dejado de alcanzar, y
entonces la combinada sigue en 100 mientras la unitaria baja.

En el CI el laboratorio se reparte: `lab:base` (las posturas y el DNS del laboratorio base) y
`lab:catalogo`, un trabajo por grupo del **catálogo** de servidores reales
(`lab/CATALOGO.md`: Postfix, Exim, Dovecot, OpenSMTPD, Sendmail, Cyrus, Courier, maddy,
Stalwart y Apache James en muchas versiones, y dominios con DNSSEC de verdad). Cada uno
mide y falla si un veredicto no cuadra; `coverage:lab` junta después la cobertura de todos y
aplica las dos puertas (el suelo e2e por módulo y la combinada al 100 %). Un grupo se corre
en local con `make lab-catalogo GRUPO=exim`.

La suite trae **meta-suites** que se vigilan a sí mismas: `test_documentation`
(cada directorio con un fichero versionado tiene un README que lo nombra, y ningún
enlace roto), `test_portability` (cada `.py` parsea y cada módulo importa),
`test_packaging` (la versión se declara una sola vez), `test_release` (`make dist`
produce un árbol público sano) y `test_coverage_gates` (que `.coveragerc` no se ha
aflojado y que ningún test queda tapado por otro del mismo nombre).

### El corpus de política: una puerta sobre `data/algorithms.json`

`data/algorithms.json` es la opinión de la herramienta metida en un fichero, y
hasta ahora nada la sujetaba a sus consecuencias: cambia una categoría, un peso o
un extremo del escalón y decenas de veredictos se mueven sin que un solo test se
ponga rojo. El **corpus de política** cierra ese hueco.

`tests/policy-corpus/*.json` son **informes guardados** comiteados, cada uno con
una postura distinta (un dominio bien configurado, uno con la política publicada
floja, uno cuyo problema es el transporte, un host que no contestó y uno escrito
con un esquema antiguo). La puerta los **reanaliza** con la política incluida
—sin red y de forma determinista— y compara el resultado, caso por caso, con
`tests/policy-corpus/expected.json`, que guarda por fichero, dominio y extremo la
nota, el veredicto, los identificadores de hallazgo ordenados y las
comprobaciones que el reanálisis declaró **no haber podido hacer**.

```sh
python3 tools/policy_corpus.py            # comprueba; falla nombrando lo que se movió
python3 tools/policy_corpus.py --update   # re-marca (con una razón en el commit)
```

El fallo dice **qué veredicto se movió y en qué caso**, porque la única pregunta
que plantea es «¿querías esto?»; responderla no debería exigir una
investigación. El test `tests/test_policy_corpus.py` corre lo mismo en la suite,
llamando a la herramienta en lugar de reimplementarla. Los informes del corpus
son la **entrada** de la puerta y esta nunca los reescribe: una puerta que
regenera aquello contra lo que mide no mide nada.

## Lo que no se pudo saber nunca es «no existe»

Cada consulta DNS, HTTP o TLS cuyo resultado alimenta un hallazgo, un perfil, el veredicto, la
comparación o los formatos distingue dos cosas: **«no existe», demostrado** (NXDOMAIN, un
NOERROR vacío, una conexión rechazada, una alerta TLS, un estado HTTP) y **«no se pudo saber»**
(SERVFAIL, REFUSED, un plazo agotado, un corte, un servidor que acepta y calla). Lo segundo
nunca se lee como ausencia: lo que dependía de esa consulta queda **sin evaluar**, con el motivo,
el objetivo o el servicio sale incompleto (salida 3) y todos los formatos lo dicen. La tabla
recorre todos esos puntos; `tests/test_query_points.py` la compara con las llamadas reales, así
que un punto nuevo sin su fila rompe la integración continua. El test encuentra las consultas
por sí mismo, sin lista escrita a mano (la recuperación del certificado de MTA-STS se escapó de
una, R5-01 de mail-BC), recorriendo el árbol sintáctico del paquete:

- **Funciones de red**: las que llegan a los que abren red en `budget` (`connect`, `stream`,
  `datagram`, `resolve`, `open_connection`) o a una llamada de `socket` que abre conexión,
  directamente o a través de cualquier cadena de llamadas.
- **Sondas**: las marcadas `@budget.probe`, y las funciones de red que solo llegan a la red a
  través de ellas. Llamadas mientras se escanea un servicio (lo que alcanza
  `scanner.scan_endpoint`), no llevan fila: corren bajo `budget.measure`, lo que sigue fallando
  por la red tras sus reintentos se apunta como no medido por fase (`unmeasured`), un plazo o una
  cancelación que corta una espera es un corte y no un silencio del servidor, y
  `budget.mark`/`budget.lost_since` impiden que una sonda activa cuya medida se perdió confirme
  nada. Llamadas desde fuera (una comprobación del dominio), son un punto de consulta más.
- **Puntos de consulta**: cada llamada a una función de red que no es una sonda, definida en otro
  módulo que abre red por sí mismo (los clientes DNS, DNSSEC y HTTP, las capas TLS y SMTP...); y
  cada llamada a una sonda desde fuera del escaneo del servicio y de esos módulos. Las llamadas
  dentro de un módulo son su fontanería: la fila es la llamada desde fuera.

| Punto de consulta | Qué pregunta | «No existe» demostrado | «No se pudo saber» |
|---|---|---|---|
| `autoconfig.py:cleartext_provisioning → http_request` | GET http de la configuración | conexión rechazada, 404 o un cuerpo que no es autoconfig | plazo, corte o respuesta ilegible (`webclient.undetermined`): PROVISIONING-LOOKUP-FAILED |
| `autoconfig.py:cleartext_provisioning → query_a` | A de autoconfig.<dominio> | NXDOMAIN o sin A: no hay autoconfig | PROVISIONING-LOOKUP-FAILED |
| `autodiscover.py:http_redirect_method → query_a` | A de autodiscover.<dominio> | NXDOMAIN o sin A | PROVISIONING-LOOKUP-FAILED |
| `bimi.py:evaluate → query_txt` | TXT default._bimi | NXDOMAIN o sin registro BIMI | `BimiPolicy.error`: DNS-LOOKUP-FAILED |
| `dkim.py:evaluate → query_txt` | TXT de cada selector | ningún selector publica clave: DKIM-NONE | `dkim_error`: DNS-LOOKUP-FAILED, sin DKIM-NONE |
| `dmarc.py:_lookup → query_txt` | TXT _dmarc (y el del dominio padre) | sin registro: DMARC-MISSING | `DmarcPolicy.error`: DNS-LOOKUP-FAILED, perfil sin evaluar |
| `dns.py:_authenticated_fetch → fetch_with_fallback` | DNSKEY/DS de la cadena DNSSEC, por los servidores de `--dns-server` y, si no contestan, iterando desde la raíz | — (es transporte: cada firma se verifica contra la clave de la raíz) | sin respuesta: la cadena queda INDETERMINATE y cada llamador lo dice (sin medir, no «sin firmar») |
| `dns.py:_authenticated_fetch → iterative_fetch` | DNSKEY/DS de la cadena DNSSEC, iterando desde la raíz (sin `--dns-server`) | — (transporte) | sin respuesta: INDETERMINATE, como arriba |
| `dns.py:_authenticated_fetch → live_fetch` | DNSKEY/DS de la cadena DNSSEC por los resolutores configurados | — (transporte) | sin respuesta: INDETERMINATE, como arriba |
| `dns.py:check_caa → validation_status` | DNSSEC de la CAA | cadena rota: CAA-NOT-DNSSEC | indeterminado: `dnssec_validated` None, no se afirma nada |
| `dns.py:check_dane → validate_denial` | negación autenticada del TLSA (NSEC/NSEC3) | negación validada hasta la raíz: no hay DANE | sin validar: no se afirma la ausencia (`DaneInfo` sin registros ni negación probada) |
| `dns.py:check_dane → validation_status` | DNSSEC del TLSA | cadena rota: DANE-NOT-DNSSEC | indeterminado: DANE-UNVERIFIED, señalización TLS sin evaluar |
| `dns.py:domain_dnssec_status → validation_status` | DNSSEC del conjunto MX | BOGUS con el DS respondido: DNSSEC-UNSIGNED/BROKEN | INDETERMINATE: DNSSEC-UNVERIFIED |
| `dns.py:tlsa_pin → validation_status` | DNSSEC de ese TLSA | autenticado o negación autenticada | indeterminado: `None`, como arriba |
| `domain_findings.py:_autoconfig_findings → advertised_socket_types` | GET https de autoconfig y .well-known | rechazo, alerta TLS o estado distinto de 200 en los dos sitios | plazo o corte: `None`, PROVISIONING-LOOKUP-FAILED con solo los sitios que no contestaron |
| `domain_findings.py:_autodiscover_findings → http_redirect_method` | GET http de Autodiscover (y la A de autodiscover.<dominio>) | NXDOMAIN, rechazo o un estado que no es 3xx | aceptó y calló, plazo o corte: PROVISIONING-LOOKUP-FAILED |
| `domain_findings.py:_autodiscover_srv_findings → query_srv_records` | SRV _autodiscover._tcp | NXDOMAIN o sin SRV | PROVISIONING-LOOKUP-FAILED |
| `domain_findings.py:_dnssec_findings → domain_dnssec_status` | estado DNSSEC del dominio | ver `dns.py:domain_dnssec_status` | DNSSEC-UNVERIFIED |
| `domain_findings.py:_dnssec_findings → ds_digest_types` | DS del dominio | sin DS | con estado BOGUS: DNSSEC-UNVERIFIED, nunca «sin firmar» |
| `domain_findings.py:_dnssec_findings → uses_weak_dnssec_algorithm` | DNSKEY del dominio | algoritmos modernos | `None`: DOMAIN-LOOKUP-FAILED |
| `domain_findings.py:_mx_cname_findings → is_cname_alias` | A de cada MX (¿CNAME?) | respuesta sin CNAME | `None`: DOMAIN-LOOKUP-FAILED |
| `domain_findings.py:_report_authorized → query_txt` | TXT <dominio>._report._dmarc.<destino> | sin registro DMARC: DMARC-EXTERNAL-RUA-UNAUTHORIZED | `None`: DOMAIN-LOOKUP-FAILED |
| `domain_findings.py:_srv_findings → query_srv` | SRV de los servicios en claro | NXDOMAIN, sin SRV o «.» | DOMAIN-LOOKUP-FAILED |
| `fcrdns.py:_addresses → query_a` | A de un MX o de un nombre PTR | sin direcciones: MX-NO-ADDRESS | `lookup_error`: FCRDNS-LOOKUP-FAILED |
| `fcrdns.py:_addresses → query_aaaa` | AAAA de lo mismo | como arriba | como arriba |
| `fcrdns.py:evaluate → query_ptr` | PTR de cada dirección | sin PTR: FCRDNS-NO-PTR | FCRDNS-LOOKUP-FAILED, ni NO-PTR ni MISMATCH |
| `mtasts.py:evaluate → _fetch_policy` | GET https de la política (TLS 1.3 y 1.2) | el servidor contesta y no la sirve: rechazo, alerta TLS, un estado HTTP distinto de 200 o un tipo que no es text/plain: MTASTS-UNREACHABLE con el motivo | plazo, corte o un HTTPS que acepta y calla en alguna versión (`mtasts.fetch_undetermined`): DNS-LOOKUP-FAILED, ni MTASTS-UNREACHABLE ni STARTTLS-STRIPPABLE (puede estar en enforce), perfiles «sin evaluar» |
| `mtasts.py:evaluate → query_txt` | TXT _mta-sts | sin registro: MTASTS-MISSING | `MtaStsPolicy.error` sin registro: DNS-LOOKUP-FAILED, señalización TLS sin evaluar, STARTTLS-STRIPPABLE no se afirma |
| `pki/crl.py:ask_crl → http_request` | GET de la CRL de cada punto de distribución de cada certificado de la cadena (hoja e intermedios, preguntada a su emisor); las URL `http://` de un punto, en orden, hasta 4 por certificado | «no revocado» solo con CRL auténticas, vigentes y completas (ni delta ni con extensiones críticas desconocidas) cuyo `IssuingDistributionPoint` casa con el punto y el tipo de certificado y que, juntas, cubren todos los motivos (RFC 5280 §5.2, §6.3.3); «revocado» con cualquiera que lo liste | sin estado (sin respuesta, CRL fuera de ámbito, caducada, ilegible o que no cubre todos los motivos): `revocation` sin medir y `CERT-REVOCATION-UNKNOWN`; solo `ldap://` se dice, no es un corte |
| `pki/ocsp.py:check_ocsp → http_request` | POST OCSP de cada certificado de la cadena (hoja e intermedios), cada URL `http://` en orden | respuesta auténtica con estado `good` o `revoked`; una sin estado (`tryLater`, no auténtica, caducada, `unknown`, HTTP de error) no lo es y se pregunta la siguiente URL | ninguna con estado (y ninguna CRL que lo diga): `revocation` sin medir y `CERT-REVOCATION-UNKNOWN` |
| `scanner.py:_build_and_complete_chain → http_request` | GET del intermedio por AIA (lo hace su `fetch`, abajo) | — | `aia` sin medir solo si ninguna URL se pudo descargar; la cadena lo dice (`aia_unanswered`), y para la política MTA-STS es `DOMAIN-LOOKUP-FAILED`, nunca «certificado no válido» |
| `scanner.py:_discover_srv_endpoints → query_srv_records` | SRV RFC 6186 | NXDOMAIN o sin SRV | error del objetivo (salida 3) |
| `scanner.py:_measure_certificate → check_caa` | CAA del host y sus ancestros, y su DNSSEC | ninguno publica CAA; cadena rota: CAA-NOT-DNSSEC | `CaaInfo.error`: CAA-LOOKUP-FAILED, `caa` sin medir; DNSSEC indeterminado: `dnssec_validated` None, no se afirma nada |
| `scanner.py:_measure_certificate → check_dane` | TLSA _puerto._tcp.host y su DNSSEC | sin TLSA; cadena rota: DANE-NOT-DNSSEC | `DaneInfo.error`: DANE-LOOKUP-FAILED, `dane` sin medir, señalización TLS sin evaluar; DNSSEC indeterminado: DANE-UNVERIFIED |
| `scanner.py:_mtasts_cert_findings → retrieve_certificate` | certificado de mta-sts.<dominio>:443, para autenticar la política MTA-STS | un certificado que no valida para ese host, una conexión rechazada o una alerta TLS: MTASTS-POLICY-CERT-INVALID | plazo, corte o un servidor que acepta y calla (`webclient.undetermined`): DOMAIN-LOOKUP-FAILED, la política ni autenticada ni refutada (`authenticated` None), STARTTLS-STRIPPABLE no se afirma, perfiles «sin evaluar» |
| `scanner.py:_record_tlsa_pin → tlsa_pin` | TLSA de un servicio sin TLS, y su DNSSEC | ausencia autenticada: `tlsa_absent` | `None`: ni `dane_downgrade` ni `tlsa_absent`, el perfil lo da por no medido |
| `scanner.py:_resolve_hosts → query_mx` | MX del dominio | NOERROR vacío o NXDOMAIN: MX implícito (RFC 5321 §5.1) | no se escanea nada, `mx_lookup_failed`, error del objetivo |
| `scanner.py:_run_active_probes → check_open_relay` | relé abierto (con `--active`): RCPT a un dominio ajeno | el servidor rechaza el destino | corte o plazo: la sonda se pierde (`budget.lost_since`) y no confirma nada; `active` sin medir |
| `scanner.py:_run_active_probes → check_starttls_injection` | inyección STARTTLS (con `--active`) | el servidor no ejecuta lo que llegó en claro | sin saludo TLS o corte: la sonda se pierde y no confirma nada; `active` sin medir |
| `scanner.py:_run_active_probes → check_user_enumeration` | VRFY/EXPN (con `--active`) | el servidor no confirma usuarios | corte o plazo: la sonda se pierde y no confirma nada; `active` sin medir |
| `scanner.py:fetch → http_request` | GET del intermedio por AIA, cada URL `http://` en orden (dentro de `_build_and_complete_chain`) | — | `aia` sin medir solo si ninguna URL se pudo descargar (`webclient.is_fetch_failure`); una que contesta con otra cosa es una respuesta |
| `spf.py:_count_domain → query_txt` | TXT de un include/redirect | sin SPF: SPF-INCLUDE-BROKEN (permerror) | `lookup_errors`: DNS-LOOKUP-FAILED, SPF sin evaluar (temperror) |
| `spf.py:_redirected_all_qualifier → query_txt` | TXT del destino de redirect | sin `all`: neutral | la recoge `_count_domain`; sin SPF-NEUTRAL |
| `spf.py:evaluate → query_txt` | TXT del dominio | sin SPF: SPF-MISSING | `SpfPolicy.error`: DNS-LOOKUP-FAILED, nada sugerido |
| `tlsrpt.py:evaluate → query_txt` | TXT _smtp._tls | sin registro: TLSRPT-MISSING | `TlsRptPolicy.error`: DNS-LOOKUP-FAILED |

## La distribución pública

`make dist` (que corre `tools/release.py`) ensambla el árbol **público** —el
paquete, el lanzador, las docs y los ficheros de contenedor— dejando fuera lo
interno (tests, laboratorio, utillaje) y verificando que ningún enlace de las docs
queda roto, que no hay páginas huérfanas, que no se filtra infraestructura privada
y que `docs/es` y `docs/en` tienen los mismos ficheros. Nunca sube nada: solo
escribe bajo `dist/`.

## Las convenciones de idioma

La prosa de usuario va en los **dos idiomas** (español e inglés), emparejada por
nombre de fichero. Los comentarios del código y las claves de los formatos de
máquina (JSON, SARIF…) van en **inglés**. Los README de código interno
(`tests/`, `tools/`, `lab/`) van en castellano y están marcados **Interno**.

Todo lo que lee una persona sale del **catálogo** (`messages.py`), nunca de un
literal dentro del motor que lo levanta. Eso vale también para los **errores**:
una excepción no lleva una frase ya redactada, lleva una **clave y sus
argumentos** (`TranslatableError`, en `errors.py`). Quien la imprime elige el
idioma con `exc.localised(t)`; quien la maneja compara `exc.key`, que es un
identificador estable, en lugar de prosa inglesa; y los datos —una ruta, una
especificación, un puerto, el texto de un error del sistema operativo— viajan
como argumentos y no se traducen. `str(exc)` da la entrada en inglés del
catálogo, para quien use la biblioteca sin traductor, así que la redacción
inglesa vive en un solo sitio.

La regla la vigila `tests/test_i18n_reports.py`, que renderiza en castellano el
informe más rico que la herramienta sabe producir y marca cualquier línea que
lea como prosa inglesa. Su vocabulario está partido en dos: las palabras que el
castellano correcto no escribe jamás («the», «must», «without», «cannot»), de
las que **una sola** basta para marcar la línea, y las ambiguas —castellano,
clases DNS, identificadores de categoría, préstamos del oficio— que siguen
exigiendo **dos**. El umbral único de dos era demasiado flojo: el inglés que se
cuela es corto («empty target», «cannot read the policy») y rara vez lleva dos
palabras de una lista pensada para prosa de informe.
