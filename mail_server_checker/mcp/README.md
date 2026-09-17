# `mcp/` — la interfaz MCP

El servidor **MCP** (*Model Context Protocol*): la misma herramienta que la CLI y
la futura web, pero conducida por un modelo de lenguaje. Habla **JSON-RPC 2.0 por
stdio** con solo la biblioteca estándar —sin SDK ni framework—; cada herramienta
ejecuta el mismo `cli.main`, así que `scan` es exactamente tan capaz como la línea
de comandos (recibe su propio `argv`). Se arranca con
`python -m mail_server_checker.mcp` o el comando instalado `mail-server-checker-mcp`,
y se registra ese comando en un cliente MCP.

| Fichero | Qué es |
|---|---|
| [`__init__.py`](__init__.py) | Marca el subpaquete y reexporta `MCPServer` y `main`. |
| [`__main__.py`](__main__.py) | Permite `python -m mail_server_checker.mcp`. |
| [`server.py`](server.py) | El servidor MCP: el transporte JSON-RPC, las herramientas (`scan`, `help`, `list_profiles`, `list_plugins`) derivadas del propio parser de la CLI, y el arranque. Gemelo del web. |
