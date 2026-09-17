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

Esa media, de 0 a 100, se traduce a una **letra** con una escala de tramos
(A+ para lo más alto, bajando hasta F).

## Paso 3 — los topes

Una buena media no debe tapar una debilidad grave. Por eso, ciertas condiciones
**limitan** la nota por arriba, por muy alta que fuese la media:

- cualquier elemento **inseguro** ofrecido;
- **SSLv2** o **SSLv3** admitido;
- no ofrecer **ninguna** versión TLS 1.2 o superior;
- admitir TLS 1.0 / 1.1 (retirados);
- un **certificado inválido** (caducado, o cuyo nombre no cuadra con el host) o
  **autofirmado**.

Cada tope fija un máximo (por ejemplo, «como mucho F»); se aplica el más severo.

## El veredicto y la fuerza

- El **veredicto** (seguro / aceptable / débil / inseguro) sale de la **peor
  categoría** entre todas las clases: es «lo peor que hay sobre la mesa».
- La **fuerza en bits** es la *effective security strength* de NIST (SP 800-57):
  se traduce cada clase a sus bits equivalentes —el cifrado por su tamaño de clave,
  el grupo y la firma por los suyos, el certificado por su clave— y se toma el
  **mínimo**, el eslabón más débil. Es una segunda lente, independiente de la letra.

## El certificado

Al certificado hoja se le miran cuatro cosas que bajan su categoría: una clave
**RSA por debajo de 2048 bits** (débil), un **nombre que no cuadra** con el host
(débil), estar **autofirmado** (débil) y estar **caducado** (inseguro). Las tres
primeras, además, son topes de la nota (ver arriba).

## Lo que NO entra en esta nota: el dominio

La nota A+…F es del **transporte** de un servicio. Las capas de seguridad del
**dominio** —SPF, DKIM, DMARC, MTA-STS, TLS-RPT— no puntúan aquí: se informan
aparte, como una lista de **hallazgos** de dominio con su gravedad (`DMARC-NONE`,
`SPF-SOFTFAIL`, `MTASTS-MISSING`…). Son las dos mitades de la seguridad del correo,
y la herramienta las mantiene separadas a propósito: el **canal** cifrado por un
lado, el **dominio** protegido contra la suplantación por otro.
