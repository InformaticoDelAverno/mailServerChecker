# Desarrollo

> **English:** esta guía también está en [inglés](../en/desarrollo.md).

Cómo está construida la herramienta por dentro y qué se le exige a cualquier
cambio. mailServerChecker es el tercer hermano de la familia `checkers` (junto a
`sshCryptoChecker` y `webServerCryptoChecker`) y comparte su listón de calidad.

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

**El motor compartido**, portado byte a byte del hermano web (mismo código, mismos
tests): las primitivas de `crypto/`, el motor TLS de `tls/` (códec de wire,
sondeo, enumeración de versiones/suites/grupos/firmas, handshake 1.2 y 1.3,
detección de características y de vulnerabilidades activas), el análisis de
certificados de `pki/` (X.509, cadena, confianza, CT, OCSP, CRL, ROCA), y el
`resolver.py` + `dnssec.py` (resolución iterativa y validación DNSSEC hasta el
ancla raíz IANA). Estos ficheros se mantienen **idénticos** a los del web a mano.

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
diálogo STARTTLS y devuelve el socket ya cebado. Es la única divergencia del motor
respecto al web, y está anotada como deuda de convergencia de la familia.

## Los gemelos

Como los tres proyectos comparten ese motor a mano, un script consultivo en el
directorio padre (`check-twin-drift.py`) compara los ficheros gemelos entre los
tres clones y avisa de la deriva. No es una puerta: solo lee y siempre sale con
éxito. La regla es que los gemelos se mantienen **iguales**; cuando uno tiene que
cambiar en uno, cambia en todos.

## Correr las pruebas

Solo la biblioteca estándar:

```sh
python -m unittest discover -s tests -t .
```

Con cobertura de ramas (la puerta):

```sh
python -m coverage run --branch --source=mail_server_checker -m unittest discover -s tests -t .
python -m coverage report -m       # tiene que dar 100 %
```

La suite trae **meta-suites** que se vigilan a sí mismas: `test_documentation`
(cada directorio con un fichero versionado tiene un README que lo nombra, y ningún
enlace roto), `test_portability` (cada `.py` parsea y cada módulo importa),
`test_packaging` (la versión se declara una sola vez), `test_release` (`make dist`
produce un árbol público sano) y `test_coverage_gates` (que `.coveragerc` no se ha
aflojado y que ningún test queda tapado por otro del mismo nombre).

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
