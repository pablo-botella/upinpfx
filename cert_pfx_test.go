package upinpfx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

// makeCA builds an in-memory CA, self-signed.
func makeCA(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// makeLeaf builds a certificate for a name, signed by a CA.
func makeLeaf(t *testing.T, name string, caKey *ecdsa.PrivateKey, ca *x509.Certificate) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{name},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// makeChain builds an in-memory CA and a leaf certificate signed by it.
func makeChain(t *testing.T) (leafKey *ecdsa.PrivateKey, leaf, ca *x509.Certificate) {
	t.Helper()
	caKey, ca := makeCA(t)
	leafKey, leaf = makeLeaf(t, "test.local", caKey, ca)
	return leafKey, leaf, ca
}

// saved writes entries to a file of the test and returns its path.
func saved(t *testing.T, password string, opt *SaveOptions, entries ...Entry) string {
	t.Helper()
	p := NewPFX()
	for _, e := range entries {
		if err := p.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "test.pfx")
	if err := p.Save(path, password, opt); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadTLSFromPFX(t *testing.T) {
	leafKey, leaf, ca := makeChain(t)
	_, stranger, _ := makeChain(t)

	for name, opt := range map[string]*SaveOptions{"modern": nil, "legacy": {Profile: ProfileLegacy}} {
		t.Run(name, func(t *testing.T) {
			// The order in the file does not matter, nor the certificates
			// that are not of the chain.
			path := saved(t, "secret", opt,
				Entry{Kind: EntryCert, Cert: stranger}, Entry{Kind: EntryCert, Cert: ca},
				Entry{Kind: EntryKey, Key: leafKey}, Entry{Kind: EntryCert, Cert: leaf})
			cert, err := LoadTLSFromPFX(path, "secret")
			if err != nil {
				t.Fatalf("LoadTLSFromPFX: %v", err)
			}
			if len(cert.Certificate) != 2 || !cert.Leaf.Equal(leaf) || !sameKey(cert.PrivateKey, leafKey) {
				t.Fatalf("got %d certificates, leaf %v", len(cert.Certificate), cert.Leaf.Subject)
			}
			if _, err := LoadTLSFromPFX(path, "wrong"); !errors.Is(err, ErrPFXPassword) {
				t.Fatalf("wrong password: got %v, want ErrPFXPassword", err)
			}
		})
	}

	otherKey, other, _ := makeChain(t)
	path := saved(t, "", nil, Entry{Kind: EntryKey, Key: leafKey}, Entry{Kind: EntryCert, Cert: leaf},
		Entry{Kind: EntryKey, Key: otherKey}, Entry{Kind: EntryCert, Cert: other})
	if _, err := LoadTLSFromPFX(path, ""); !errors.Is(err, ErrPFXManyKeys) {
		t.Errorf("two keys: got %v, want ErrPFXManyKeys", err)
	}
	path = saved(t, "", nil, Entry{Kind: EntryKey, Key: leafKey}, Entry{Kind: EntryCert, Cert: ca})
	if _, err := LoadTLSFromPFX(path, ""); !errors.Is(err, ErrPFXNoKey) {
		t.Errorf("a key without its certificate: got %v, want ErrPFXNoKey", err)
	}
	if _, err := LoadTLSFromPFX(filepath.Join(t.TempDir(), "missing.pfx"), ""); err == nil {
		t.Error("missing file: no error")
	}
}
