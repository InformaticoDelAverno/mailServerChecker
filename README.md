# mailServerChecker

Audit the security of your **mail servers** — the transport cryptography
(TLS/STARTTLS on SMTP, IMAP and POP3), the certificate, and the email security
layer that lives in DNS and published policy: **SPF, DKIM, DMARC, DANE/TLSA,
MTA-STS and TLS-RPT** — grade each server, check it against the published
standards, and explain every one of those mechanisms so you do not need to know
them beforehand. Zero dependencies; the tool speaks English and Spanish
(`--lang en|es`).

**→ [Manual and guides in English](docs/en/README.md)**

---

Auditoría de la seguridad de tus **servidores de correo** — la criptografía de
transporte (TLS/STARTTLS en SMTP, IMAP y POP3), el certificado y la capa de
seguridad del email que vive en el DNS y en las políticas publicadas: **SPF,
DKIM, DMARC, DANE/TLSA, MTA-STS y TLS-RPT** — con nota por servidor, conformidad
con las normas publicadas y una explicación de cada uno de esos mecanismos para
que no haga falta conocerlos de antemano. Sin dependencias; la herramienta habla
inglés y español (`--lang en|es`).

**→ [Manual y guías en español](docs/es/README.md)**

---

> **Estado: en construcción.** Este repositorio es el tercer hermano de la
> familia `checkers` (junto a `sshCryptoChecker` y `webServerCryptoChecker`) y se
> está montando por fases «a imagen y semejanza» de los dos ya terminados. Hoy
> **audita servidores de correo de punta a punta**: descubre los MX de un dominio,
> negocia STARTTLS en SMTP/IMAP/POP3, enumera versiones/suites/grupos/firmas TLS,
> recupera y analiza el certificado, comprueba DANE, interpreta las políticas (SPF,
> DKIM, DMARC, MTA-STS, TLS-RPT), pone una **nota A+…F** y rinde el informe en
> texto/JSON/CSV/SARIF por las **tres interfaces** (CLI, MCP y web). La suite está
> al **100 % de cobertura**. Faltan de otras fases: los perfiles de conformidad, el
> laboratorio Docker con sus puertas e2e, la puerta de mutación, y el resto de
> guías. El plan de construcción vive junto al `TODO.md` de la familia.

## Mapa del repositorio

| Ruta | Qué contiene |
|---|---|
| [`docs/`](docs/README.md) | El manual de uso y las guías en los dos idiomas (español e inglés), emparejadas por nombre. **En construcción** (faltan las guías de política de conformidad y de extensión). |
| [`mail_server_checker/`](mail_server_checker/README.md) | Todo el código de la herramienta. |
| `tests/` | La suite, con el 100 % de cobertura como puerta. **Interno. En construcción.** |
| `lab/` | Un laboratorio Docker de servidores de correo con posturas conocidas, para pruebas de integración reproducibles. **Interno. En construcción.** |
| `tools/` | Utilidades de desarrollo fuera del producto: mutación, suelo de cobertura e2e, el motor de release y los ganchos de git. **Interno. En construcción.** |
| [`examples/`](examples/README.md) | Un inventario de ejemplo para copiar y editar. |
| `mail-server-checker` | Un lanzador para usar la herramienta **sin instalarla**. |
| `Dockerfile`, `docker-compose.yml`, `.dockerignore` | La imagen, el arranque y el contexto de construcción de la **interfaz web**. |
| `Makefile` | Atajos de empaquetado, pruebas y las dos webs (producto y laboratorio). |
| `pyproject.toml` | Metadatos del paquete y la configuración de ruff y mypy. |
| `.coveragerc` | La configuración de cobertura, con `fail_under = 100` y **sin exclusiones**. |
| `.gitlab-ci.yml` | La CI: pruebas, lint, empaquetado y las puertas del laboratorio. |
| `.gitignore`, `LICENSE`, `CHANGELOG.md` | Exclusiones de git, licencia (MIT) y registro de cambios. |

---

License / Licencia: [MIT](LICENSE) · [Changelog](CHANGELOG.md)
