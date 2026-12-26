---
mkskill:
  pos: 20
  in: readme
---

## Reading a PKCS#12 file

`LoadTLSFromPFX(path, password)` returns a `tls.Certificate` with the
private key, its certificate and the certificates of the file that
issued it, leaf first, as `crypto/tls` wants them. The file has to hold
one private key with its certificate; for one with several, see below.

`ListCertsInPFX(path, password)` lists the certificates instead, as the
`upin.CertList` that the listings of `upin` return.

Both read the files OpenSSL, Java and Windows write, old and new:
AES, triple DES, RC2 and RC4, with a SHA-1 or SHA-2 seal or without
one. A wrong password is `ErrPFXPassword`. Nothing is written.

## A PKCS#12 file as a store

```go
p, err := upinpfx.OpenPFX("store.p12", password) // or upinpfx.NewPFX()

for i, e := range p.Entries() {
    fmt.Println(i, e.Kind, e.Alias)
}

err = p.Add(upinpfx.Entry{Kind: upinpfx.EntryCert, Cert: caCert, Alias: "ca", Trusted: true})
err = p.Add(upinpfx.Entry{Kind: upinpfx.EntryKey, Key: key, Alias: "web"})
err = p.Add(upinpfx.Entry{Kind: upinpfx.EntryCert, Cert: cert, Alias: "web"})

i, err := p.FindCert("0123456789ABCDEF0123456789ABCDEF01234567")
err = p.Remove(i)

cert, err := p.TLSCertificate("web")
err = p.Save("store.p12", password, nil)
```

A `PFX` is the file in memory, as a flat list of entries: certificates,
private keys, revocation lists, and what the package keeps without
interpreting it (secrets, and kinds it does not know). A file may hold
any number of private keys. Each entry has an alias, which may be empty.
Nothing is written until `Save`, which replaces the file in one step
without asking.

`Pairs` tells which certificate belongs to each private key and which
certificates of the file issued it. `TLSCertificate` returns one of
those as a `tls.Certificate`, chosen by the alias of the key or of its
certificate, or by the thumbprint of the certificate.

A server that picks its certificate by host name takes them all and
keeps its own index:

```go
for _, pair := range p.Pairs() {
    cert, err := pair.TLSCertificate()
    if err != nil {
        continue // a key without its certificate
    }
    for _, name := range cert.Leaf.DNSNames {
        byName[name] = &cert
    }
}
```

What a file holds is read whole and written back whole, including what
is not interpreted. Two entries of the same kind with the same content
cannot be added.

`Trusted` is the mark Java wants on a certificate that is not the one
of a private key: without it, Java does not list the certificate.

### Passwords

One password protects the whole file. A file where something inside has
a password other than the file password, which Java allows for private
keys, is not opened: the error is `ErrPFXMixedPasswords`, a case of
`ErrPFXUnsupported`. Reading part of such a file and writing it back
would lose the rest.

### How a file is written

`Save` and `Encode` take a `SaveOptions`, or `nil` for the defaults:

- `ProfileModern`, the default: AES-256 with a SHA-256 seal, which
  OpenSSL 1.1.1, Java 12 and Windows Server 2019, or later, can read.
- `ProfileLegacy`: triple DES with a SHA-1 seal, for what cannot read
  the modern one.
- `Iterations`: the rounds of key derivation, 2048 by default.

## A CA from the Windows certificate store

```go
caCert, caKey, err := upinpfx.LoadCAFromStore(thumbprint)

paths, err := upin.GenerateCerts(upin.CertGenOptions{
    CertsDir:  "certs",
    Hostnames: []string{"box.example.com"},
    CACert:    caCert,
    CAKey:     caKey,
})
```

`LoadCAFromStore(thumbprint)` exports the certificate with
`upin.ExportCertFromStore`, reads the CA and its key into memory and
removes the temporary file before returning. The result is ready for
`CACert` and `CAKey` of `upin.CertGenOptions`: the CA signs without its
key ever being written next to the certificates.

Windows only; elsewhere it returns an error. The private key has to be
exportable and able to sign. The thumbprint may be written with spaces
or colons, in either case; one that is not 40 hexadecimal digits is
refused with `upin.ErrInvalidThumbprint`.
