# `examples/` — un inventario de ejemplo

Un fichero de inventario para copiar y editar. Se lo pasas a la herramienta con
`-f` / `--file` (una vez exista el sondeo) para auditar una lista de servidores
de correo de una sola vez, en lugar de escribirlos en la línea de comandos.

| Fichero | Qué es |
|---|---|
| [`servers.txt`](servers.txt) | Lista de objetivos de ejemplo, un objetivo por línea. |

## Formato

- Un objetivo por línea. Normalmente un **dominio de correo** (`example.com`):
  la herramienta descubre sus servidores por los registros **MX** y les aplica
  la capa de políticas del dominio (SPF, DKIM, DMARC, MTA-STS, TLS-RPT).
- También vale un **host** concreto con puerto (`mx1.example.com:587`) para
  sondear un servicio suelto.
- Todo lo que sigue a `#` es un comentario; las líneas en blanco se ignoran.
- No pongas credenciales aquí: la herramienta audita lo que un servidor de
  correo ofrece desde fuera, no inicia sesión en buzones.
