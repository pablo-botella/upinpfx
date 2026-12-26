---
mkskill:
  pos: 200
  in: ai*
---

# upinpfx - agent notes

Go package `github.com/pablo-botella/upinpfx`: the PKCS#12 side of
`github.com/pablo-botella/upin` (Utilities for Private Infrastructure and
Names). It reads and writes PKCS#12 with its own code: like `upin`, it
uses the standard library only, and its `go.mod` requires nothing but
`upin`. Keep it that way.

Layout:

```
store.go        PFX, Entry, Pair, SaveOptions: the public side
pkcs12.go       the format: a file into entries and entries into a file
pbe.go          password-based encryption and the seal of a file
ber.go          ASN.1: a reader of BER and DER, a writer of DER
rc2.go          RC2, to read old files
cert_pfx.go     LoadTLSFromPFX
list.go         ListCertsInPFX
store_ca.go     LoadCAFromStore (Windows, CA + key in memory)
testdata/       files written by OpenSSL, Java and Windows
```

It depends on `upin` (for `ExportCertFromStore` and `CertList`); `upin`
does not depend on it.
