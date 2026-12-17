# `data/profiles/cnsa-2.0/` — CNSA 2.0

**NSA**. La suite resistente a la computación cuántica sobre TLS 1.3: ML-KEM-1024, firmas y
certificados ML-DSA-87 y TLS_AES_256_GCM_SHA384, sin respaldo clásico ni híbrido y sin 0-RTT.

Codificada desde el perfil TLS de los autores de la NSA, que todavía es un borrador del IETF
(draft-becker-cnsa2-tls-profile-06): el identificador de la edición lo dice para que nadie lo
confunda con una norma cerrada. Cada regla, con su sección y su página, está en
`docs/estandares/CITATION_MAP.md` (en el repositorio; no viaja con el paquete).

## Ediciones

| Fichero | Selector | Edición | ¿En vigor? |
|---|---|---|---|
| `draft-06.json` | `cnsa-2.0@draft-06` | draft-becker-cnsa2-tls-profile-06 | sí |

Añadir una edición es añadir un fichero aquí; con más de una, exactamente
una debe llevar `"current": true`.

> **Fuente**: Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3
> (draft-becker-cnsa2-tls-profile-06): 'Any algorithm other than ML-KEM-1024 offered by the
> client MUST NOT be accepted by a CNSA TLS server establishing a CNSA-compliant connection.'
>
> https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06
