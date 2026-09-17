# Uso avanzado

> **English:** esta guía también está en [inglés](../en/uso-avanzado.md).

El [manual](README.md) cubre el uso básico: pasar dominios o `host:puerto`, elegir
puertos e idioma, y los formatos de informe. Esta guía reúne las opciones avanzadas
—sondeo activo, vigilancia de regresiones, política a medida, confianza del
certificado, concurrencia, SNI y plugins externos— con recetas para cada una.

## Sondeo activo (`--active`)

Por defecto la herramienta es **pasiva**: mide lo que un servidor presenta sin
provocarlo. `--active` añade sondas **manipuladas y potencialmente disruptivas**:
Heartbleed, inyección CCS, ROBOT, renegociación de cliente, Logjam (DH débil),
revocación del certificado (OCSP/CRL), relé abierto y enumeración de usuarios
(`VRFY`/`EXPN`).

```sh
./mail-server-checker mx.example.com:25 --active
```

**Úsalo solo contra servidores que estés autorizado a probar.** La herramienta
imprime un aviso al activarlo. Ninguna de estas sondas envía un correo real: la de
relé abierto llega hasta `RCPT TO` entre dominios reservados y **nunca** manda `DATA`.

## Vigilar la regresión en CI (`--compare`, `--history`, `--fail-on-regression`, `--fail-on-insecure`)

Guarda un informe JSON como **línea base** y, en cada ejecución posterior, compara
contra él para ver qué ha cambiado:

```sh
./mail-server-checker example.com --format json -o base.json      # línea base
./mail-server-checker example.com --compare base.json             # qué cambió
```

`--history FICHERO` va **acumulando** cada ejecución en un fichero JSON-Lines y
muestra la tendencia de nota de cada servicio a lo largo del tiempo. Para una
**puerta de CI**, combina `--compare` con `--fail-on-regression`: el proceso termina
con código ≠ 0 si algún servicio o dominio ha empeorado, de modo que el *pipeline*
falla ante un retroceso.

```sh
./mail-server-checker example.com --compare base.json --fail-on-regression
```

`--fail-on-insecure` es una puerta de CI **sin línea base**: el proceso termina
con código ≠ 0 si algún servicio escaneado obtiene el veredicto **INSEGURO**,
con independencia de comparaciones. Úsalo para bloquear el *pipeline* en cuanto
un servicio quede inseguro, sin tener que mantener un `base.json`.

```sh
./mail-server-checker example.com --fail-on-insecure
```

## Política a la carta (`--config`, `--show-policy`)

La nota sale de `data/algorithms.json` (ver [política de algoritmos](politica-algoritmos.md)).
Con `--config` puedes puntuar con tu propia copia —para endurecer la escala, cambiar
pesos o topes, o adaptar la clasificación a tu normativa— sin tocar la incluida:

```sh
./mail-server-checker example.com --config mi-politica.json
```

`--show-policy` vuelca lo que la política reconoce (categorías, pesos, protocolos,
grupos, firmas, etiquetas, topes y vulnerabilidades) y termina; respeta `--config` y
`--lang`, así que sirve para revisar una política a medida antes de usarla.

## Confianza del certificado (`--ca-bundle`, `--no-trust`)

Por defecto la cadena del certificado se valida contra el **almacén de confianza del
sistema**. Con `--ca-bundle` la validas contra un *bundle* de CAs propio (PEM) —útil
para una PKI interna—; con `--no-trust` no se evalúa la confianza contra ningún
almacén y solo se enumera la criptografía (la cadena no puede completarse por AIA ni
recibir la nota de confianza).

```sh
./mail-server-checker mx.interna.example.com:25 --ca-bundle ca-interna.pem
```

## Concurrencia (`--concurrency`)

Cada objetivo es E/S independiente, así que se pueden escanear varios a la vez. El
orden del informe se conserva; los plugins de flota siguen corriendo una sola vez al
final.

```sh
./mail-server-checker -f dominios.txt --concurrency 8
```

## SNI para direcciones fijadas (`--sni`)

Una IP no lleva nombre, así que al auditar `192.0.2.10:25` el servidor no sabe qué
certificado servir. `--sni` envía el nombre esperado en la extensión SNI de TLS para
que presente el certificado correcto:

```sh
./mail-server-checker 192.0.2.10:25 --sni mx.example.com
```

## Plugins desde un directorio (`--plugin-dir`)

Además de los plugins incluidos, `--plugin-dir` (repetible) carga detecciones
propias desde un directorio. Por seguridad, ese directorio **no puede ser escribible
por el grupo ni por otros**. El diseño y los tres tipos de plugin se explican en
[plugins](plugins.md).

```sh
./mail-server-checker example.com --plugin-dir ./mis-plugins
```
