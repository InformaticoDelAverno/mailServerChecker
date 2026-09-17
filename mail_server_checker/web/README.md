# `web/` — la interfaz web

Un frontal HTTP sobre el mismo `scan()` y el mismo `render()` que la CLI y el MCP,
servido con `http.server` de la biblioteca estándar —cero dependencias también
aquí—. Una página autocontenida recoge los objetivos, lanza el escaneo por una API
y ofrece el informe en cada formato para descargar.

Se arranca con `python -m mail_server_checker.web [--host H] [--port 8461]` o, en
contenedor, con `docker compose up -d --build` (`make web-up`). **Abierta por
defecto** (sin token); se cierra con `MAIL_SERVER_CHECKER_WEB_TOKEN`, y con
`MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` rechaza objetivos internos. Publicada sin
token es una máquina SSRF: úsala en una red interna o detrás de un proxy inverso.

| Fichero | Qué es |
|---|---|
| [`__init__.py`](__init__.py) | Marca el subpaquete y reexporta `create_server` y `main`. |
| [`__main__.py`](__main__.py) | Permite `python -m mail_server_checker.web`. |
| [`server.py`](server.py) | El servidor: rutas (`/`, `/api/meta`, `POST /api/scan`, estado y descarga del informe), la cola de trabajos, el servidor acotado y el endurecimiento (token, filtro de objetivos privados, cabeceras de seguridad). |
| `page.html` | La página, autocontenida (HTML + CSS + JS en línea), servida por `server.py`. |
