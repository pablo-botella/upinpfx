# Sample PKCS#12 files

Files written by other programs, for the tests to read. The password of all of them is `secret`, except
`openssl-empty.p12`, whose password is empty. The certificates and keys were made for these files and are
used nowhere else.

- `openssl-*.p12`: OpenSSL 3.6, `openssl pkcs12 -export`.
  - `modern`: the defaults, with aliases and the certificate of the CA.
  - `legacy`: `-legacy` (RC2 of 40 bits, triple DES, SHA-1).
  - `rc2-rc4`: RC2 of 128 bits and RC4 of 128 bits.
  - `rc4-2des`: RC4 of 40 bits and triple DES with two keys.
  - `nomac`: `-nomac`, with an Ed25519 key.
  - `sha512`: AES-128, AES-192 and a SHA-512 seal, with an Ed25519 key.
  - `pbmac1`: `-pbmac1_pbkdf2`.
  - `empty`: an empty password.
  - `certs`: `-nokeys`, two certificates.
  - `plain`: `-certpbe NONE -keypbe NONE`.
- `java.p12`: `keytool` of Java 8u513, with two private keys, a trusted certificate and a secret key.
- `java-legacy.p12`: the same `keytool` with `-J-Dkeystore.pkcs12.legacy`.
- `windows.p12`, `windows-rsa.p12`: .NET on Windows, `X509Certificate2Collection.Export`.
