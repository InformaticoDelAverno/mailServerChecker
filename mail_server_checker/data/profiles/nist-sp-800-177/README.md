# `data/profiles/nist-sp-800-177/` — NIST SP 800-177 Rev. 1

**NIST**. US federal email-security guideline: deploy SPF, DKIM and DMARC for sender authentication, sign the zone with DNSSEC, offer STARTTLS, and publish DANE and/or enforced MTA-STS to signal TLS to senders.

A **mail-conformance** profile: unlike the crypto/TLS profiles, it is judged once per domain against the published mail-authentication layer (SPF/DKIM/DMARC/MTA-STS/TLS-RPT) and the transport of its exchangers (STARTTLS, DANE, DNSSEC), not against a single service's cipher suites.

## Ediciones

| Fichero | Selector | Edición | ¿En vigor? |
|---|---|---|---|
| `rev-1-2019.json` | `nist-sp-800-177@rev-1-2019` | Rev. 1, February 2019 | sí |

Añadir una edición es añadir un fichero aquí; con más de una, exactamente
una debe llevar `"current": true`.

> **Fuente**: NIST SP 800-177 Rev. 1, Trustworthy Email: Security Recommendation 4-1 (deploy SPF), 4-5 (deploy DKIM), 4-11 (publish DMARC), 4-2 (deploy DNSSEC), 5-2 (offer STARTTLS), 5-3 (implement DANE and/or MTA-STS). The TLS protocol/cipher requirements of Recommendation 5-1 are the separate `nist-sp-800-52r2` profile.
>
> https://doi.org/10.6028/NIST.SP.800-177r1
