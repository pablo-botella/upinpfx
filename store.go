package upinpfx

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pablo-botella/upin"
)

// What reading a PKCS#12 file and the methods of PFX answer when they
// refuse. Test them with errors.Is.
var (
	// ErrNotPFX: the bytes are not a PKCS#12 file.
	ErrNotPFX = errors.New("not a PKCS#12 file")
	// ErrPFXPassword: the password is not the one of the file.
	ErrPFXPassword = errors.New("wrong password for the PKCS#12 file")
	// ErrPFXUnsupported: the file asks for something this package does not
	// do, which the error says. ErrPFXMixedPasswords and ErrPFXPublicKey
	// are cases of it.
	ErrPFXUnsupported = errors.New("PKCS#12 file not supported")
	// ErrPFXMixedPasswords: the password is the one of the file, and
	// something inside is protected with another. Such a file is not read
	// in part: writing it back would lose what did not open.
	ErrPFXMixedPasswords = fmt.Errorf("%w: it holds entries protected with a password other than the file password, "+
		"and upin reads files with one password only", ErrPFXUnsupported)
	// ErrPFXPublicKey: the file is signed or encrypted with a public key
	// in place of a password.
	ErrPFXPublicKey = fmt.Errorf("%w: it is protected with a public key, "+
		"and upin reads files protected with a password", ErrPFXUnsupported)
	// ErrEntryInPFX: an entry of that kind with that content is there
	// already.
	ErrEntryInPFX = errors.New("the entry is already in the PFX")
	// ErrCertNotInPFX: no certificate has that thumbprint.
	ErrCertNotInPFX = errors.New("the certificate is not in the PFX")
	// ErrPFXNoKey: no private key has a certificate, or the one asked for
	// is not there.
	ErrPFXNoKey = errors.New("the PFX holds no such private key with its certificate")
	// ErrPFXManyKeys: several private keys have a certificate and none was
	// asked for by name.
	ErrPFXManyKeys = errors.New("the PFX holds several private keys: name the one to use")
)

// EntryKind says what an entry of a PKCS#12 file is.
type EntryKind int

const (
	// EntryCert is an X.509 certificate.
	EntryCert EntryKind = iota
	// EntryKey is a private key.
	EntryKey
	// EntryCRL is an X.509 certificate revocation list.
	EntryCRL
	// EntrySecret is a secret, such as the secret keys Java keeps. It is
	// not interpreted.
	EntrySecret
	// EntryOther is anything else: a kind of bag, of certificate or of
	// private key this package does not know. It is not interpreted.
	EntryOther
)

func (k EntryKind) String() string {
	switch k {
	case EntryCert:
		return "certificate"
	case EntryKey:
		return "private key"
	case EntryCRL:
		return "revocation list"
	case EntrySecret:
		return "secret"
	}
	return "other"
}

// Entry is one thing a PKCS#12 file holds. Kind says which of Cert, Key,
// CRL and Raw has it.
//
// An entry read from a file carries, besides what shows, what this package
// does not interpret, so that it is written back as it came. Copy the
// entry to keep that: an EntrySecret or an EntryOther can only come from a
// file.
type Entry struct {
	Kind EntryKind
	// Alias is the name of the entry (friendlyName), or empty.
	Alias string
	// KeyID is what ties a private key to its certificate inside the file
	// (localKeyId): both carry the same one. Empty is fine: when the file
	// is written a key and its certificate get one.
	KeyID []byte
	Cert  *x509.Certificate
	Key   crypto.PrivateKey
	CRL   *x509.RevocationList
	// Raw is the content of an EntrySecret or an EntryOther, in DER.
	Raw []byte
	// Trusted marks a certificate as trusted for Java, which lists only
	// the certificates that have the mark or belong to a private key.
	Trusted bool

	bag      string            // the kind of bag of an EntryOther, of secret of an EntrySecret
	sealed   bool              // Raw is a key in PKCS#8, to be written encrypted
	wrapped  bool              // the encrypted key goes inside a string
	attrs    [][]byte          // the attributes that are not Alias, KeyID or Trusted, in DER
	pkcs8    []byte            // the private key as the file had it
	pkcs8Key crypto.PrivateKey // the key pkcs8 is the form of
}

// Pair is a private key of a PKCS#12 file with its certificate.
type Pair struct {
	// KeyIndex and CertIndex are the positions of the two entries.
	// CertIndex is -1 when the key has no certificate in the file.
	KeyIndex, CertIndex int
	Key                 crypto.PrivateKey
	Cert                *x509.Certificate
	// Chain is the certificates of the file that issued Cert, the nearest
	// first.
	Chain []*x509.Certificate
}

// Profile is how a PKCS#12 file is encrypted and sealed.
type Profile int

const (
	// ProfileModern is PBES2 with AES-256 and a SHA-256 seal, which
	// OpenSSL 1.1.1, Java 12 and Windows Server 2019, or later, can read.
	ProfileModern Profile = iota
	// ProfileLegacy is triple DES with a SHA-1 seal, for what cannot read
	// the modern one.
	ProfileLegacy
)

// DefaultIterations is how many rounds of key derivation a file is written
// with when SaveOptions gives none.
const DefaultIterations = 2048

// SaveOptions is how a PKCS#12 file is written. The zero value, and nil,
// are ProfileModern with DefaultIterations.
type SaveOptions struct {
	Profile Profile
	// Iterations is the rounds of key derivation: more is slower to open
	// and to guess. Zero is DefaultIterations.
	Iterations int
}

// PFX is the content of a PKCS#12 (.pfx / .p12) file held in memory, to be
// changed and written back: a flat list of entries. Nothing reaches the
// disk until Save.
//
// A PFX is not safe for concurrent use.
type PFX struct {
	entries []Entry
}

// NewPFX returns an empty PFX.
func NewPFX() *PFX { return &PFX{} }

// OpenPFX reads a PKCS#12 file. See ParsePFX.
func OpenPFX(path, password string) (*PFX, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := ParsePFX(data, password)
	if err != nil {
		return nil, fmt.Errorf("reading pfx %s: %w", path, err)
	}
	return p, nil
}

// ParsePFX reads the bytes of a PKCS#12 file, whole: every entry, with its
// alias and attributes, in the order of the file. Groups of entries inside
// other groups come out flat.
//
// It reads PBES2 with AES or triple DES, the PKCS#12 schemes with triple
// DES, RC2 and RC4, and a seal with SHA-1 or SHA-2, classic or PBMAC1, or
// no seal at all.
//
// The errors are ErrNotPFX, ErrPFXPassword and ErrPFXUnsupported, with its
// cases ErrPFXMixedPasswords and ErrPFXPublicKey (errors.Is). A file
// without a seal cannot tell a wrong password from a mixed one, and
// answers ErrPFXPassword.
func ParsePFX(data []byte, password string) (*PFX, error) {
	entries, err := decodePFX(data, password)
	if err != nil {
		return nil, err
	}
	return &PFX{entries: entries}, nil
}

// Entries returns the entries, in order. The slice is a copy.
func (p *PFX) Entries() []Entry {
	return append([]Entry(nil), p.entries...)
}

// Add adds an entry, after the ones there. One of the same kind with the
// same content as one that is there is refused with ErrEntryInPFX,
// whatever its alias. For a private key the content is its public key.
func (p *PFX) Add(e Entry) error {
	switch e.Kind {
	case EntryCert:
		if e.Cert == nil {
			return errors.New("the entry has no certificate")
		}
	case EntryKey:
		if e.Key == nil {
			return errors.New("the entry has no private key")
		}
		if !sameKey(e.Key, e.pkcs8Key) {
			if _, err := x509.MarshalPKCS8PrivateKey(e.Key); err != nil {
				return fmt.Errorf("the private key cannot be written: %w", err)
			}
		}
	case EntryCRL:
		if e.CRL == nil {
			return errors.New("the entry has no revocation list")
		}
	case EntrySecret, EntryOther:
		if e.bag == "" || len(e.Raw) == 0 {
			return fmt.Errorf("an entry of kind %s can only be a copy of one read from a file", e.Kind)
		}
	default:
		return fmt.Errorf("entry kind %d is not known", int(e.Kind))
	}
	for _, have := range p.entries {
		if have.same(e) {
			return ErrEntryInPFX
		}
	}
	p.entries = append(p.entries, e)
	return nil
}

// same tells whether two entries are of the same kind with the same
// content.
func (e Entry) same(o Entry) bool {
	if e.Kind != o.Kind {
		return false
	}
	switch e.Kind {
	case EntryCert:
		return e.Cert.Equal(o.Cert)
	case EntryKey:
		if sameKey(e.Key, o.Key) {
			return true
		}
		mine, ok := e.Key.(interface{ Public() crypto.PublicKey })
		theirs, ok2 := o.Key.(interface{ Public() crypto.PublicKey })
		if !ok || !ok2 {
			return false
		}
		public, ok := mine.Public().(interface{ Equal(crypto.PublicKey) bool })
		return ok && public.Equal(theirs.Public())
	case EntryCRL:
		return bytes.Equal(e.CRL.Raw, o.CRL.Raw)
	}
	return e.bag == o.bag && bytes.Equal(e.Raw, o.Raw)
}

// Remove removes the entry at a position of Entries. The ones after it
// move one position down.
func (p *PFX) Remove(i int) error {
	if i < 0 || i >= len(p.entries) {
		return fmt.Errorf("no entry at position %d: the PFX holds %d", i, len(p.entries))
	}
	p.entries = append(p.entries[:i:i], p.entries[i+1:]...)
	return nil
}

// SetAlias names the entry at a position of Entries. An empty alias
// removes the name.
func (p *PFX) SetAlias(i int, alias string) error {
	if i < 0 || i >= len(p.entries) {
		return fmt.Errorf("no entry at position %d: the PFX holds %d", i, len(p.entries))
	}
	p.entries[i].Alias = alias
	return nil
}

// FindCert returns the position in Entries of the certificate with that
// SHA-1 thumbprint, which may carry spaces or colons and be in either
// case. One that is not there is ErrCertNotInPFX, and a thumbprint that is
// not 40 hexadecimal digits upin.ErrInvalidThumbprint.
func (p *PFX) FindCert(thumbprint string) (int, error) {
	want := strings.NewReplacer(" ", "", ":", "").Replace(thumbprint)
	if len(want) != 40 || strings.Trim(strings.ToLower(want), "0123456789abcdef") != "" {
		return -1, upin.ErrInvalidThumbprint
	}
	for i, e := range p.entries {
		if e.Kind == EntryCert && strings.EqualFold(upin.CertEntry{Cert: e.Cert}.Thumbprint(), want) {
			return i, nil
		}
	}
	return -1, ErrCertNotInPFX
}

// Pairs returns the private keys with the certificate of each and the
// certificates that issued it, in the order of the keys. The certificate
// of a key is the one that carries its KeyID and, when the key has none or
// no certificate carries it, the one with its public key. Nothing of this
// is kept in the file beyond the KeyID: it is worked out each time.
func (p *PFX) Pairs() []Pair {
	var pairs []Pair
	for k, e := range p.entries {
		if e.Kind != EntryKey {
			continue
		}
		pair := Pair{KeyIndex: k, CertIndex: certOf(p.entries, k), Key: e.Key}
		if pair.CertIndex >= 0 {
			pair.Cert = p.entries[pair.CertIndex].Cert
			pair.Chain = p.chain(pair.Cert)
		}
		pairs = append(pairs, pair)
	}
	return pairs
}

// chain returns the certificates of the file that issued one, the nearest
// first: each is the one whose subject is the issuer of the one before,
// and among several the one whose key identifier is the one asked for.
func (p *PFX) chain(cert *x509.Certificate) []*x509.Certificate {
	var chain []*x509.Certificate
	seen := []*x509.Certificate{cert}
	for !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		var issuer *x509.Certificate
	candidates:
		for _, e := range p.entries {
			if e.Kind != EntryCert || !bytes.Equal(e.Cert.RawSubject, cert.RawIssuer) {
				continue
			}
			for _, s := range seen {
				if s.Equal(e.Cert) {
					continue candidates
				}
			}
			if issuer == nil {
				issuer = e.Cert
			}
			if len(cert.AuthorityKeyId) > 0 && bytes.Equal(e.Cert.SubjectKeyId, cert.AuthorityKeyId) {
				issuer = e.Cert
				break
			}
		}
		if issuer == nil {
			break
		}
		chain = append(chain, issuer)
		seen = append(seen, issuer)
		cert = issuer
	}
	return chain
}

// List returns the certificates, in order. HasKey is set on the ones whose
// private key is in the file. source is what the entries say about where
// they come from, such as "pfx:<path>".
func (p *PFX) List(source string) *upin.CertList {
	withKey := map[int]bool{}
	for _, pair := range p.Pairs() {
		withKey[pair.CertIndex] = true
	}
	list := &upin.CertList{}
	for i, e := range p.entries {
		if e.Kind != EntryCert {
			continue
		}
		list.Entries = append(list.Entries, upin.CertEntry{
			Cert: e.Cert, Source: source, Index: len(list.Entries), HasKey: withKey[i],
		})
	}
	return list
}

// TLSCertificate returns a private key with its certificate and the
// certificates of the file that issued it, in the leaf-first order
// crypto/tls wants. name says which key when the file has several: the
// alias of the key or of its certificate, or the SHA-1 thumbprint of the
// certificate. An empty name is the only key with a certificate.
//
// Without such a key the error is ErrPFXNoKey, and with several and no
// name ErrPFXManyKeys.
func (p *PFX) TLSCertificate(name string) (tls.Certificate, error) {
	var found []Pair
	thumbprint := strings.NewReplacer(" ", "", ":", "").Replace(name)
	for _, pair := range p.Pairs() {
		if pair.Cert == nil {
			continue
		}
		if name == "" || p.entries[pair.KeyIndex].Alias == name || p.entries[pair.CertIndex].Alias == name ||
			strings.EqualFold(upin.CertEntry{Cert: pair.Cert}.Thumbprint(), thumbprint) {
			found = append(found, pair)
		}
	}
	if len(found) == 0 {
		return tls.Certificate{}, ErrPFXNoKey
	}
	if len(found) > 1 {
		return tls.Certificate{}, ErrPFXManyKeys
	}
	return found[0].TLSCertificate()
}

// TLSCertificate returns the pair as crypto/tls wants it: the certificate
// first, then the certificates of the file that issued it, with the
// private key and with Leaf set. A server that picks its certificate by
// host name reads the names and the dates in Leaf.
//
// A key without its certificate in the file gives ErrPFXNoKey.
func (pair Pair) TLSCertificate() (tls.Certificate, error) {
	if pair.Cert == nil {
		return tls.Certificate{}, ErrPFXNoKey
	}
	cert := tls.Certificate{
		Certificate: [][]byte{pair.Cert.Raw},
		PrivateKey:  pair.Key,
		Leaf:        pair.Cert,
	}
	for _, c := range pair.Chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	return cert, nil
}

// Encode returns the bytes of the PKCS#12 file, protected by the password.
// A nil opt is the modern profile.
//
// One password protects the whole file. The private keys are encrypted one
// by one and everything else together. A key and its certificate that do
// not carry a KeyID are written with one, the SHA-1 of the certificate.
func (p *PFX) Encode(password string, opt *SaveOptions) ([]byte, error) {
	o := SaveOptions{}
	if opt != nil {
		o = *opt
	}
	if o.Profile != ProfileModern && o.Profile != ProfileLegacy {
		return nil, fmt.Errorf("profile %d is not known", int(o.Profile))
	}
	if o.Iterations == 0 {
		o.Iterations = DefaultIterations
	}
	if o.Iterations < 1 || o.Iterations > maxIterations {
		return nil, fmt.Errorf("%d rounds of key derivation: 1 to %d are allowed", o.Iterations, maxIterations)
	}
	data, err := encodePFX(p.entries, password, &o)
	if err != nil {
		return nil, fmt.Errorf("encoding pfx: %w", err)
	}
	return data, nil
}

// Save writes the PFX to a file, as Encode gives it, readable by its owner
// only. A file that is there is replaced without asking, in one step: a
// failure leaves the one that was there.
func (p *PFX) Save(path, password string, opt *SaveOptions) error {
	data, err := p.Encode(password, opt)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
