# `data/i18n/` — traducción del fichero de políticas

La prosa traducible de `../algorithms.json` (etiquetas de categoría, etiquetas y
descripciones de los niveles de fuerza, y el nombre/descripción/remediación de
cada vulnerabilidad, más los metadatos), en español. Se solapa sobre el fichero
base por identificadores estables: los ids, códigos de enum y nombres de
algoritmo nunca se traducen, y lo que falte se queda en inglés.

| Fichero | Qué es |
|---|---|
| `algorithms.es.json` | El solapamiento en español de `../algorithms.json`. Lo carga `policy.py` cuando se pide `--lang es`. |
