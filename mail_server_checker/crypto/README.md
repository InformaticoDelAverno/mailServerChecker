# `mail_server_checker/crypto/` — primitivas y codificaciones

Implementadas aquí para no depender de nada, y **verificadas contra los vectores
de prueba publicados** (RFC y NIST) y contra firmas de certificados reales. No son
de tiempo constante y no deben proteger tráfico real: un escáner deriva claves,
lee lo que el servidor manda cifrado y **verifica firmas públicas** —no guarda
ningún secreto.

## Ficheros

| Fichero | Qué contiene |
|---|---|
| `__init__.py` | Marca el subpaquete y reexporta las primitivas para importarlas desde `mail_server_checker.crypto`. |
| `asn1.py` | Un lector DER estricto: convierte un TLV en un árbol de nodos y se niega a lo que un certificado no tiene por qué contener —longitudes indefinidas, etiquetas multibyte, una longitud que se sale del buffer—, porque los bytes los elige el servidor. |
| `x25519.py` | El intercambio de claves de Curve25519 (RFC 7748), con la escalera de Montgomery y un `cswap` sin ramas. |
| `chacha.py` | El AEAD ChaCha20-Poly1305 (RFC 8439), el más sencillo de acertar; ofrecerlo a secas ya bastaba para completar un handshake TLS 1.3. |
| `aes.py` | El cifrado de bloque AES (Rijndael, FIPS-197), **solo la dirección de cifrado** —AES-GCM nunca descifra bloques—, con claves de 128 y 256 bits. |
| `aesgcm.py` | El AEAD AES-GCM (NIST SP 800-38D) sobre `aes.py`, con la **misma interfaz que `chacha.py`** (`(texto, tag)` / `None` si el tag no cuadra) para que la capa de registro no distinga cuál usa. Añadirlo hace que la herramienta hable con los servidores que prefieren AES, que son la mayoría. |
| `hkdf.py` | HKDF (RFC 5869) y el `HKDF-Expand-Label` de TLS 1.3: el motor del *key schedule*, de un secreto compartido a las claves de tráfico. |
| `ec.py` | Curvas elípticas de Weierstrass sobre un cuerpo primo (las P-256 y P-384 del NIST): suma de puntos y multiplicación escalar, solo lo que verificar una firma ECDSA necesita. |
| `ecdsa.py` | Verificación de firmas ECDSA (FIPS 186-4) sobre esas curvas, eligiendo el hash por el OID de la firma y con el truncado a los bits de la izquierda cuando el hash es más ancho que el orden. |
| `rsa.py` | Verificación de firmas RSA con SHA-2, en los **dos esquemas** con los que se firma un certificado: **PKCS#1 v1.5** (una exponenciación modular y una comparación de cadena fija) y **RSASSA-PSS** (RFC 8017: EMSA-PSS-VERIFY, con MGF1 y sal). Solo verificación, nunca firma. |
| `ed25519.py` | Verificación de firmas **Ed25519** (RFC 8032): PureEdDSA sobre edwards25519 —descompresión de puntos (raíz cuadrada mod p), aritmética en coordenadas extendidas y la comprobación `[S]B == R + [k]A`—. Completa los cuatro algoritmos de firma de certificado (con `rsa.py` y `ecdsa.py`). Validado con los vectores del RFC 8032. |
