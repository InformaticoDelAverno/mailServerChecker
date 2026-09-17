# `reporting/` — los formatos de informe

Convierte el resultado de un escaneo (`MailScanReport`) en sus formatos de salida.
Un registro (`__init__.py`) y una única entrada `render()`. Los formatos legibles
por persona toman el traductor para salir en el idioma elegido; los de máquina
conservan las claves en inglés, un contrato estable para otras herramientas.

> **En construcción.** De momento: `text` (legible), `html` (compartible), `json`,
> `csv`, `sarif` y `openmetrics` (máquina). Falta `console` con color, a
> imagen de los repos hermanos.

| Fichero | Qué es |
|---|---|
| [`__init__.py`](__init__.py) | El registro de formatos (`FORMATS`, extensiones) y la función `render(report, formato, traductor)`. |
| [`text.py`](text.py) | El informe legible: una línea compacta por servicio con su nota, más las políticas del dominio y los hallazgos. |
| [`html.py`](html.py) | Un **HTML autocontenido** (sin fuentes, scripts ni estilos externos: no filtra nada y funciona sin red), con tema claro/oscuro e impresión, al estilo del informe de ssh: resumen con tarjetas de estadísticas y conformidad por perfil, una tarjeta plegable por dominio (MX, políticas DNS, hallazgos) con sub-tarjeta por servicio, insignias de nota/veredicto/severidad, leyenda y pie. Cada hallazgo de configuración lleva su PoC (de [`exploit.py`](exploit.py)). |
| [`exploit.py`](exploit.py) | Para cada hallazgo (SPF/DKIM/DMARC/DANE/MTA-STS/STARTTLS/TLS…) los **comandos de verificación** (`dig`, `openssl s_client`, `nc`) con los que un auditor confirma si es explotable, más el consejo de **configuración segura**. Solo sondas de lectura contra los propios registros y servicios del objetivo; el HTML lo pinta junto al hallazgo. |
| [`json_report.py`](json_report.py) | El informe en **JSON**: todo el resultado, con cada dataclass como objeto, cada enum como su valor y cada `bytes` en hex; claves en inglés. |
| [`csv_report.py`](csv_report.py) | Una fila por servicio (target, host, puerto, nota, veredicto, fuerza, nº de hallazgos…), para hoja de cálculo o *pipeline*. |
| [`sarif.py`](sarif.py) | **SARIF 2.1.0**: cada hallazgo y vulnerabilidad como un resultado, para herramientas de seguridad y *code scanning*. |
| [`openmetrics.py`](openmetrics.py) | **OpenMetrics/Prometheus**: un *gauge* por servicio (alcanzable, nota, vulnerable) con etiquetas dominio/servicio, más los totales de la corrida —para un panel que se pone en rojo cuando una nota baja o aparece una vulnerabilidad—. Termina con el `# EOF` obligatorio. |
