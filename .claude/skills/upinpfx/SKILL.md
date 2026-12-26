---
name: upinpfx
description: "upinpfx, the PKCS#12 side of upin (Utilities for Private Infrastructure and Names): read and write whole .pfx / .p12 files as a store of certificates, private keys (any number), revocation lists and secrets, with aliases and the Java trust mark; list them, pair each key with its certificate and chain, and hand a pair to crypto/tls. Reads what OpenSSL, Java keytool and Windows write, old and new ciphers; writes a modern or a legacy profile. On Windows it also reads a CA with its private key from the certificate store into memory, ready to sign with upin. Standard library only, its one requirement is upin. Use when working with github.com/pablo-botella/upinpfx or when a Go program has to read, edit or serve from PKCS#12 files."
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

## API

```go
func LoadTLSFromPFX(path, password string) (tls.Certificate, error)
func ListCertsInPFX(path, password string) (*upin.CertList, error)
func LoadCAFromStore(thumbprint string) (*x509.Certificate, crypto.Signer, error)

func NewPFX() *PFX
func OpenPFX(path, password string) (*PFX, error)
func ParsePFX(data []byte, password string) (*PFX, error)
func (p *PFX) Entries() []Entry
func (p *PFX) Add(e Entry) error
func (p *PFX) Remove(i int) error
func (p *PFX) SetAlias(i int, alias string) error
func (p *PFX) FindCert(thumbprint string) (int, error)
func (p *PFX) Pairs() []Pair
func (p *PFX) List(source string) *upin.CertList
func (p *PFX) TLSCertificate(name string) (tls.Certificate, error)
func (pair Pair) TLSCertificate() (tls.Certificate, error)
func (p *PFX) Encode(password string, opt *SaveOptions) ([]byte, error)
func (p *PFX) Save(path, password string, opt *SaveOptions) error

type Entry struct {
    Kind    EntryKind // EntryCert, EntryKey, EntryCRL, EntrySecret, EntryOther
    Alias   string    // friendlyName
    KeyID   []byte    // localKeyId: ties a key to its certificate
    Cert    *x509.Certificate
    Key     crypto.PrivateKey
    CRL     *x509.RevocationList
    Raw     []byte // content of a secret or of an other, in DER
    Trusted bool   // Java trust mark, on certificates
}

type Pair struct {
    KeyIndex, CertIndex int // CertIndex is -1 without a certificate
    Key                 crypto.PrivateKey
    Cert                *x509.Certificate
    Chain               []*x509.Certificate // issuers in the file, nearest first
}

type SaveOptions struct {
    Profile    Profile // ProfileModern (zero value) or ProfileLegacy
    Iterations int     // zero is DefaultIterations (2048)
}
```

- The reader and the writer of PKCS#12 are in this package, on the
  standard library alone. RC2, which the standard library lacks, is here
  too, to read old files.
- `PFX` is a PKCS#12 file held in memory: a flat list of entries, in the
  order of the file. Any number of private keys. Groups nested in the
  file come out flat. Only `Save` writes. Not safe for concurrent use.
- `ParsePFX` reads everything or nothing. It reads PBES2 with AES or
  triple DES, the PKCS#12 schemes with triple DES, RC2 and RC4, a seal
  with SHA-1 or SHA-2, classic or PBMAC1, or no seal, an empty password
  in its two forms, and BER as well as DER.
- Errors of reading, for `errors.Is`: `ErrNotPFX`; `ErrPFXPassword`;
  `ErrPFXUnsupported`, with its cases `ErrPFXMixedPasswords` (the
  password opens the seal and something inside has another) and
  `ErrPFXPublicKey` (signed or encrypted with a public key). A file
  without a seal answers `ErrPFXPassword` in the mixed case too.
- A file with entries under another password is refused whole, never
  read in part: writing it back would lose what did not open. Java can
  give each key a password of its own; such a file is this case.
- What is not interpreted is kept and written back: attributes other
  than alias, key identifier and trust mark; kinds of bag, of
  certificate and of private key the standard library does not know
  (`EntryOther`); secrets (`EntrySecret`), which for the secret keys of
  Java are decrypted and encrypted again with the file password. An
  `EntrySecret` or `EntryOther` can only be a copy of one read.
- `Add` refuses an entry of the same kind and content as one there with
  `ErrEntryInPFX`, whatever its alias; for a private key the content is
  its public key. Reading keeps repeated entries as they are.
- `Pairs` works out which certificate is of each key: the one with the
  same `KeyID`, else the one with its public key. `Chain` follows issuer
  and subject, without checking signatures.
- `List` returns the certificates in order, `HasKey` on the ones with
  their key in the file. `ListCertsInPFX` is `OpenPFX` plus `List` with
  source `pfx:<path>`.
- `TLSCertificate(name)`: name is the alias of the key or of its
  certificate, or the SHA-1 thumbprint of the certificate; empty is the
  only key with a certificate. `ErrPFXNoKey` when there is none,
  `ErrPFXManyKeys` when there are several and no name.
  `LoadTLSFromPFX` is `OpenPFX` plus `TLSCertificate("")`.
- `Pair.TLSCertificate()` is the same for one pair of `Pairs`, with
  `Leaf` set: `ErrPFXNoKey` when the key has no certificate. Nothing
  here picks by host name: a server with several files builds its own
  index from `Leaf.DNSNames` and `Leaf.NotAfter`.
- `FindCert` takes a thumbprint with spaces or colons in either case:
  `ErrCertNotInPFX`, or `upin.ErrInvalidThumbprint` when it is not 40
  hexadecimal digits.
- `Encode` and `Save` write DER with one password for the whole file:
  the keys encrypted one by one in a plain group, the rest in an
  encrypted one. `ProfileModern` is PBES2 with AES-256, PBKDF2 with
  SHA-256 and a SHA-256 seal; `ProfileLegacy` is triple DES and a SHA-1
  seal. A key and its certificate without `KeyID` get one, the SHA-1 of
  the certificate. The Java trust mark is written only on certificates
  with `Trusted`: Java lists a certificate only if it has the mark or
  belongs to a key.
- `Save` replaces the file in one step and does not ask. Whether to
  warn before overwriting is for the caller.
- `LoadCAFromStore` is Windows-only and returns an error elsewhere. It
  calls `upin.ExportCertFromStore`, so it runs PowerShell, needs an
  exportable private key and goes through a temporary PFX that it
  removes before returning. A malformed thumbprint fails with
  `upin.ErrInvalidThumbprint` (`errors.Is`) before anything runs.
- The certificate and signer it returns go into `CACert` and `CAKey` of
  `upin.CertGenOptions`; with those set, `upin.GenerateCerts` signs
  with that CA, writes `ca.crt` only and the key never touches the disk.
- A key that cannot sign is an error.
- `testdata/` holds files written by OpenSSL, Java and Windows, with a
  README that says how each was made. The tests read them all.
