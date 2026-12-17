# Cómo se calcula la nota

> **English:** esta guía también está en [inglés](../en/como-se-calcula-la-nota.md).

Cada servicio de transporte (cada MX en su puerto) recibe una **nota de A+ a F** y
un **veredicto** (seguro / aceptable / débil / inseguro). Esta guía explica, paso a
paso, cómo se llega a ellos. Todo lo que la herramienta considera «recomendado»,
«débil» o «inseguro» vive en un fichero de datos editable (`data/algorithms.json`),
no en el código: cambiar el criterio es editar ese fichero.

## El atajo: sin STARTTLS, F

Antes de medir nada, hay un corte tajante: un servicio que **no ofrece STARTTLS**
(ni TLS implícito) transporta el correo en claro, así que no hay seguridad de
transporte que pesar. Se le pone **F / inseguro** directamente y se añade el
hallazgo `NO-STARTTLS`. Todo lo que sigue solo se aplica a un servicio que sí
alcanza TLS.

## Paso 1 — clasificar lo que se ofrece

Una vez dentro de TLS, la herramienta enumera lo que el servidor ofrece y lo
reparte en **cinco clases**:

- **protocolo** — las versiones de TLS (1.3, 1.2, 1.1…).
- **cifrado** — las suites de cifrado.
- **grupo** — los grupos de intercambio de claves (curvas, DH, PQ).
- **firma** — los esquemas de firma.
- **certificado** — la hoja que presenta el servidor.

Cada elemento se clasifica en una **categoría**, según la política:

| Categoría | Qué significa |
|---|---|
| **Recomendado** | La opción moderna y correcta. |
| **Aceptable** | Válido, sin ser lo mejor. |
| **Débil** | Desaconsejado; se puede atacar con esfuerzo. |
| **Inseguro** | Roto; no debe ofrecerse. |
| *Informativo / desconocido* | No puntúa: la nota mide lo que la política tiene opinión. |

Un atacante negocia **lo peor** que se le permita, así que cada clase se queda con
la categoría de su **peor** elemento (por ejemplo, ofrecer TLS 1.3 **y** SSL 3.0
deja la clase «protocolo» en *inseguro*).

## Paso 2 — de las categorías a una puntuación

Cada categoría tiene una **puntuación** (por ejemplo, recomendado = 100,
aceptable = 80…), también en el fichero de política. La puntuación de una clase es
la de su peor categoría. La puntuación base del servicio es la **media ponderada**
de las cinco clases, con los **pesos** que la política asigna a cada una (el
protocolo y el cifrado pesan más que, por ejemplo, la firma).

Una clase en la que no hay nada clasificado (todo informativo o desconocido, o nada
enumerado) no puntúa y sale de la media. La media se redondea al entero.

Esa media, de 0 a 100, se traduce a una **letra** con una escala de tramos
(A+ para lo más alto, bajando hasta F).

## Paso 3 — los topes

Una buena media no debe tapar una debilidad grave. Por eso, ciertas condiciones
**limitan** la nota por arriba, por muy alta que fuese la media:

- cualquier elemento **inseguro** ofrecido (como mucho F);
- **SSLv2** o **SSLv3** admitido (F);
- no ofrecer **ninguna** versión TLS 1.2 o superior (F);
- admitir TLS 1.0 / 1.1, retirados (C);
- un **certificado inválido**: caducado, revocado, cuyo nombre no cuadra con el host o
  cuya cadena no llega a una raíz de confianza (F);
- un certificado **autofirmado** (C).

Cada tope fija un máximo; se aplican todos los que se cumplen y gana el más severo. Un
tope solo baja la nota, nunca la sube. La lista exacta de condiciones, con ejemplos
calculados, está en [puntuación y notas](politica-puntuacion.md).

## El veredicto y la fuerza

- El **veredicto** (seguro / aceptable / débil / inseguro) sale de la **peor
  categoría** entre todas las clases: es «lo peor que hay sobre la mesa». Además, una
  nota F es siempre **inseguro** (por ejemplo, un certificado inválido topa en F aunque
  su clase solo sea débil). Un servicio que no responde no tiene nota: su veredicto es
  «error».
- La **fuerza en bits** es la *effective security strength* de NIST (SP 800-57):
  se traduce cada clase a sus bits equivalentes —el cifrado por su tamaño de clave,
  el grupo y la firma por los suyos, el certificado por la clave y el resumen de la
  firma de cada hoja e intermedio, de la cadena que puntúa **y** de las que el servicio
  sirve a clientes de otra familia de clave (la raíz no cuenta, como en la nota)— y se
  toma el **mínimo**, el eslabón más débil. Un certificado que no se pudo leer vale 0
  bits. Es una segunda lente, independiente de la letra.

## El certificado

Al certificado hoja se le miran, entre otras, cuatro cosas que bajan su categoría:
una clave **RSA por debajo de 2048 bits** (inseguro), un **nombre que no cuadra** con el
host (débil), estar **autofirmado** (débil) y estar **caducado** (inseguro). También
bajan a inseguro una firma SHA-1, MD5, MD4 o MD2, una clave EC de menos de 224 bits, una clave DSA,
una clave ROCA, un certificado revocado (la hoja o un intermedio) o un intermedio con alguno de esos defectos; y a
débil un EKU sin `serverAuth`, un *Key Usage* que no deja hacer el apretón que sirve, una hoja que es CA, una cadena sin raíz de confianza y una
clave o firma que la herramienta no reconoce (la lista completa, en
[puntuación y notas](politica-puntuacion.md)). Además de bajar la categoría, el nombre
que no cuadra, el caducado, el revocado, el EKU sin `serverAuth`, ese *Key Usage* y la cadena sin raíz
(un autofirmado que no está en el almacén incluido) son el tope «certificado inválido»
(F), y el autofirmado el suyo (C); lo inseguro topa en F por sí mismo. En el puerto 25,
un TLSA DANE validado con DNSSEC que casa sustituye lo que DANE autentica (ver el
manual).

En TLS 1.2 puntúa la firma que el servidor elige ante la oferta de un cliente actual; un PKCS#1
v1.5 o una SHA-1 que solo usa cuando el cliente no ofrece nada mejor no puntúa. La SHA-1 así es el hallazgo `signature-sha1-on-request` (bajo, sin tope); si la elige ante una oferta
habitual, es insegura (detalle en [puntuación y notas](politica-puntuacion.md)).

Si el servicio tiene un certificado por familia de clave (RSA y ECDSA), se piden todos y se
juzga el **peor**, porque es el que reciben los clientes que solo pueden usar ese (detalle
en [puntuación y notas](politica-puntuacion.md)).

## Lo que NO entra en esta nota: el dominio

La nota A+…F es del **transporte** de un servicio. Las capas de seguridad del
**dominio** —SPF, DKIM, DMARC, MTA-STS, TLS-RPT— no puntúan aquí: se informan
aparte, como una lista de **hallazgos** de dominio con su gravedad (`DMARC-NONE`,
`SPF-SOFTFAIL`, `MTASTS-MISSING`…). Son las dos mitades de la seguridad del correo,
y la herramienta las mantiene separadas a propósito: el **canal** cifrado por un
lado, el **dominio** protegido contra la suplantación por otro.
