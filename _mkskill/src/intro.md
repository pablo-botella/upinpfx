---
mkskill:
  pos: 10
  in: readme
---

# upinpfx

The PKCS#12 side of [upin](https://github.com/pablo-botella/upin)
(**U**tilities for **P**rivate **I**nfrastructure and **N**ames): read a
`.pfx` / `.p12` file as a `tls.Certificate`, open one as a store of
certificates, private keys and revocation lists to change it and write
it back, and on Windows load a CA with its private key from the
certificate store into memory.

```go
cert, err := upinpfx.LoadTLSFromPFX("server.pfx", password)
// cert.PrivateKey, cert.Leaf and the chain, leaf first

srv := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
```

It reads and writes PKCS#12 with its own code, on the standard library
alone: the only module it requires is `upin`.
