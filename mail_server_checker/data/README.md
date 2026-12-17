# `data/` — datos empaquetados

Ficheros de datos que la herramienta carga en tiempo de ejecución. Se empaquetan
con el paquete (ver `package-data` en `pyproject.toml`), así que viajan en el
wheel y el sdist.

Ya están `algorithms.json` (el fichero de políticas), su traducción en `i18n/`, la
lista de CT en `ct_logs.json` y los **perfiles de conformidad** de la capa cripto en
`profiles/` (un directorio por norma, un fichero por edición). Los perfiles propios
del correo (NIST SP 800-177, RFCs) llegarán cuando su corpus esté en el almacén.

| Fichero / subdir | Qué es |
|---|---|
| `algorithms.json` | El **fichero de políticas**: cómo se clasifica cada versión de TLS, suite, grupo y firma (recomendado/aceptable/débil/inseguro), los pesos por clase, la escala de nota A+…F, los topes y los niveles de fuerza y el árbol de vulnerabilidades. Datos, no código. |
| [`i18n/`](i18n/README.md) | La traducción de la prosa del fichero de políticas (etiquetas, descripciones de nivel, vulnerabilidades) al español. |
| [`profiles/`](profiles/README.md) | Los **perfiles de conformidad** (Mozilla, BSI, PCI, NIST, FIPS, CNSA, ENS, ANSSI, ISO): un directorio por norma cripto, un fichero JSON por edición; los evalúa `compliance.py`. Solo la capa TLS; los propios del correo esperan su corpus. |
| `citations.json` | La **cita literal** de cada regla codificada en un perfil, con su norma, su edición y el sitio exacto del documento (§, tabla o recomendación). La escribe `tools/citations.py` a partir de `docs/estandares/CITATION_MAP.md`, que es material de desarrollo y no se envía; es lo que le permite a `--explain` reproducir la frase de la norma en una copia instalada. Un test la regenera y la compara, así que no puede quedarse atrás del mapa. |
| `ct_logs.json` | La lista de logs de **Certificate Transparency** conocidos (`log_id` → nombre + clave pública), para verificar los SCT incrustados en un certificado (RFC 6962); se refresca con `tools/refresh_ct_logs.py`. |
