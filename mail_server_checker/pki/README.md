# `mail_server_checker/pki/` — la pila de certificados y validación PKI

Todo lo que tiene que ver con el **certificado X.509** que presenta un servidor y
con si se puede **confiar** en él: se analiza a mano desde DER, se verifica la
cadena hasta una raíz, se comprueba la clave contra ROCA, se validan las SCTs de
Certificate Transparency y se consulta la revocación —por OCSP y por CRL,
autenticadas— por red. Como el resto de la herramienta, **sin arrastrar ninguna
dependencia**.

## Ficheros

| Fichero | Qué contiene |
|---|---|
| `__init__.py` | Marca el subpaquete: la pila de certificados y validación PKI. |
| `certificates.py` | Recupera el certificado y lo **analiza a mano desde DER**: sujeto, validez, clave, firma, SANs, OCSP/CRL/SCT; comprueba caducidad, nombre y autofirma, **verifica las firmas de la cadena** (RSA PKCS#1 v1.5 y RSASSA-PSS, ECDSA y Ed25519, propios) y la **confianza hasta una raíz** construyendo la cadena contra un *bundle* de CAs (el almacén del sistema por defecto, `--ca-bundle` para otro), exigiendo de cada emisor intermedio que sea una **CA**, que su **KeyUsage** incluya `keyCertSign`, que se respete el **`pathLenConstraint`**, que los **`NameConstraints`** de las CAs superiores admitan los nombres de **cada** certificado de la ruta y que **toda la ruta esté vigente** (RFC 5280 §6.1.3). Lee el **ExtendedKeyUsage** de la hoja, marca `CERT-NO-SAN`, `CERT-EKU-NO-SERVER-AUTH` y `CERT-VALIDITY-TOO-LONG`, comprueba la clave contra **ROCA** (`roca.py`), completa la cadena por **AIA caIssuers** cuando el servidor la manda incompleta (`CERT-CHAIN-INCOMPLETE`) y **verifica las SCTs** con `ct.py`. La consulta OCSP/CRL por red, y autenticada, la hacen `ocsp.py` y `crl.py`. |
| `ct.py` | **Transparencia de certificados (CT, RFC 6962)**: verifica las **SCTs empotradas** en la hoja. Reconstruye el *precertificado* que el log firmó, arma la estructura firmada y verifica la firma **ECDSA/RSA** del log contra un catálogo de logs conocidos (`data/ct_logs.json`). Un SCT cuenta como *verificado* **solo si un log conocido lo firma de verdad**; uno de un log ausente del catálogo se informa como "no verificado", **nunca como inválido**. |
| `roca.py` | Detecta claves RSA **vulnerables a ROCA** (CVE-2017-15361, la RSALib de Infineon) a partir del **módulo** solo: por cómo se generaron los primos, `N mod p` cae en el subgrupo generado por 65537 para cada primo pequeño del primorial de la RSALib, y una clave que pasa **todos** esos primos tiene la huella. Determinista, sin oráculo; validado con 0 falsos positivos en 20 000 módulos aleatorios. |
| `ocsp.py` | **Consulta OCSP** (tras `--active`, porque toca la red): construye a mano la petición (el `CertID` es SHA-1 del nombre y la clave del emisor más el número de serie, validado byte a byte contra `openssl`), la manda por HTTP al *responder* y saca el estado **good / revoked / unknown** —pero **solo se fía si la respuesta es auténtica**: su firma verifica bajo un firmante autorizado, es **sobre este certificado** (el `CertID` coincide) y está **vigente**. Cualquier otra cosa da error, nunca un *good*/*revoked* falsificable. |
| `crl.py` | El complemento de OCSP (tras `--active`): baja la **CRL** que anuncia el certificado y mira si el número de serie está en ella —**revoked / good**—, pero **solo tras comprobar que la CRL es auténtica**: firmada por el emisor, que la nombra como emisora, y **dentro de su ventana de validez** (`thisUpdate`/`nextUpdate`, RFC 5280 §5). Una CRL sin autenticar, de otro emisor o caducada da error. |
