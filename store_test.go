package upinpfx

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pablo-botella/upin"
)

// sameEntries checks that two lists of entries hold the same things with
// the same names, in any order.
func sameEntries(t *testing.T, what string, got, want []Entry) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d entries, want %d", what, len(got), len(want))
		return
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if !g.same(w) || g.Alias != w.Alias || g.Trusted != w.Trusted || len(g.attrs) != len(w.attrs) {
				continue
			}
			found = true
			for i := range g.attrs {
				found = found && bytes.Equal(g.attrs[i], w.attrs[i])
			}
			if len(w.KeyID) > 0 && !bytes.Equal(g.KeyID, w.KeyID) {
				found = false
			}
		}
		if !found {
			t.Errorf("%s: the %s %q is not there as it was", what, w.Kind, w.Alias)
		}
	}
}

func TestPFXStore(t *testing.T) {
	caKey, ca := makeCA(t)
	key, leaf := makeLeaf(t, "one.test", caKey, ca)
	otherKey, other := makeLeaf(t, "two.test", caKey, ca)
	_, absent := makeLeaf(t, "absent.test", caKey, ca)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour),
	}, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "store.pfx")
	reopen := func(p *PFX, password string, opt *SaveOptions) *PFX {
		t.Helper()
		if err := p.Save(path, password, opt); err != nil {
			t.Fatal(err)
		}
		q, err := OpenPFX(path, password)
		if err != nil {
			t.Fatal(err)
		}
		sameEntries(t, "read back", q.Entries(), p.Entries())
		return q
	}

	// An empty one, written and read back.
	p := reopen(NewPFX(), "secret", nil)
	if len(p.Entries()) != 0 || len(p.Pairs()) != 0 {
		t.Error("an empty PFX holds something")
	}

	// What can be added and what cannot.
	for _, e := range []Entry{
		{Kind: EntryCert, Cert: ca, Alias: "authority", Trusted: true},
		{Kind: EntryKey, Key: key, Alias: "one"},
		{Kind: EntryCert, Cert: leaf, Alias: "one"},
		{Kind: EntryCert, Cert: other},
		{Kind: EntryKey, Key: otherKey},
		{Kind: EntryCRL, CRL: crl, Alias: "revoked"},
	} {
		if err := p.Add(e); err != nil {
			t.Fatalf("adding the %s %q: %v", e.Kind, e.Alias, err)
		}
		e.Alias = "another name"
		if err := p.Add(e); !errors.Is(err, ErrEntryInPFX) {
			t.Errorf("adding the %s twice: got %v, want ErrEntryInPFX", e.Kind, err)
		}
	}
	for _, e := range []Entry{
		{Kind: EntryCert}, {Kind: EntryKey}, {Kind: EntryCRL},
		{Kind: EntrySecret, Raw: []byte{1}}, {Kind: EntryOther, Raw: []byte{1}}, {Kind: 99},
		{Kind: EntryKey, Key: "not a key"},
	} {
		if err := p.Add(e); err == nil || errors.Is(err, ErrEntryInPFX) {
			t.Errorf("adding a bad %s: got %v", e.Kind, err)
		}
	}
	if err := p.SetAlias(3, "two"); err != nil {
		t.Fatal(err)
	}
	if err := p.SetAlias(6, "none"); err == nil {
		t.Error("naming an entry that is not there: no error")
	}

	// Both profiles keep everything, and a key and its certificate come
	// back tied by an identifier.
	for _, opt := range []*SaveOptions{nil, {Profile: ProfileLegacy}, {Iterations: 1}} {
		p = reopen(p, "secret", opt)
	}
	pairs := p.Pairs()
	if len(pairs) != 2 {
		t.Fatalf("%d pairs, want 2", len(pairs))
	}
	entries := p.Entries()
	for i, want := range []*x509.Certificate{leaf, other} {
		pair := pairs[i]
		if pair.Cert == nil || !pair.Cert.Equal(want) || !keyOf(pair.Key, want) ||
			len(pair.Chain) != 1 || !pair.Chain[0].Equal(ca) {
			t.Errorf("pair %d is %+v", i, pair)
			continue
		}
		k, c := entries[pair.KeyIndex], entries[pair.CertIndex]
		if k.Kind != EntryKey || c.Kind != EntryCert || len(k.KeyID) == 0 || !bytes.Equal(k.KeyID, c.KeyID) {
			t.Errorf("pair %d: the key and its certificate are not tied", i)
		}
	}

	// The certificates, as a list.
	list := p.List("pfx:test")
	if len(list.Entries) != 3 {
		t.Fatalf("%d certificates listed, want 3", len(list.Entries))
	}
	for i, e := range list.Entries {
		if e.Index != i || e.Source != "pfx:test" || e.HasKey == e.Cert.Equal(ca) {
			t.Errorf("listed %d is %+v", i, e)
		}
	}

	// A key by its name.
	thumb := func(c *x509.Certificate) string { return upin.CertEntry{Cert: c}.Thumbprint() }
	if _, err := p.TLSCertificate(""); !errors.Is(err, ErrPFXManyKeys) {
		t.Errorf("no name with two keys: got %v, want ErrPFXManyKeys", err)
	}
	for name, want := range map[string]*x509.Certificate{"one": leaf, "two": other, thumb(other): other} {
		cert, err := p.TLSCertificate(name)
		if err != nil || !cert.Leaf.Equal(want) || len(cert.Certificate) != 2 || !keyOf(cert.PrivateKey, want) {
			t.Errorf("key %q: %v, %d certificates", name, err, len(cert.Certificate))
		}
	}
	for _, name := range []string{"authority", "three", thumb(ca)} {
		if _, err := p.TLSCertificate(name); !errors.Is(err, ErrPFXNoKey) {
			t.Errorf("key %q: got %v, want ErrPFXNoKey", name, err)
		}
	}

	// Every pair as crypto/tls wants it.
	for _, pair := range p.Pairs() {
		cert, err := pair.TLSCertificate()
		if pair.Cert == nil {
			if !errors.Is(err, ErrPFXNoKey) {
				t.Errorf("pair without certificate: got %v, want ErrPFXNoKey", err)
			}
			continue
		}
		if err != nil || cert.Leaf != pair.Cert || len(cert.Certificate) != 1+len(pair.Chain) ||
			!keyOf(cert.PrivateKey, pair.Cert) {
			t.Errorf("pair of %s: %v, %d certificates", pair.Cert.Subject.CommonName, err, len(cert.Certificate))
		}
	}
	if _, err := (Pair{CertIndex: -1}).TLSCertificate(); !errors.Is(err, ErrPFXNoKey) {
		t.Errorf("empty pair: got %v, want ErrPFXNoKey", err)
	}

	// Finding and removing.
	spaced := ""
	for i, r := range thumb(other) {
		if i > 0 && i%2 == 0 {
			spaced += ":"
		}
		spaced += string(r | 0x20) // lower case
	}
	i, err := p.FindCert(spaced)
	if err != nil || !p.Entries()[i].Cert.Equal(other) {
		t.Fatalf("finding with colons and lower case: %d, %v", i, err)
	}
	if _, err := p.FindCert(thumb(absent)); !errors.Is(err, ErrCertNotInPFX) {
		t.Errorf("absent certificate: got %v, want ErrCertNotInPFX", err)
	}
	for _, bad := range []string{"12 34", "", thumb(other) + "00", "zz" + thumb(other)[2:]} {
		if _, err := p.FindCert(bad); !errors.Is(err, upin.ErrInvalidThumbprint) {
			t.Errorf("thumbprint %q: got %v, want ErrInvalidThumbprint", bad, err)
		}
	}
	if err := p.Remove(i); err != nil {
		t.Fatal(err)
	}
	if err := p.Remove(len(p.Entries())); err == nil {
		t.Error("removing an entry that is not there: no error")
	}
	if err := p.Remove(-1); err == nil {
		t.Error("removing at a negative position: no error")
	}
	// The key that lost its certificate stays, alone.
	p = reopen(p, "other", nil)
	if pairs := p.Pairs(); len(pairs) != 2 || pairs[1].Cert != nil || pairs[1].CertIndex != -1 {
		t.Errorf("after removing a certificate the pairs are %+v", pairs)
	}
	if _, err := p.TLSCertificate(""); err != nil {
		t.Errorf("one key with a certificate left: %v", err)
	}

	// The password is the one of the last Save.
	if _, err := OpenPFX(path, "secret"); !errors.Is(err, ErrPFXPassword) {
		t.Errorf("old password: got %v, want ErrPFXPassword", err)
	}

	// Nothing is left behind by Save, and a failure keeps the file.
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 1 {
		t.Errorf("%d files in the folder, want 1 (%v)", len(files), err)
	}
	if err := p.Save(filepath.Join(filepath.Dir(path), "missing", "store.pfx"), "", nil); err == nil {
		t.Error("saving into a folder that does not exist: no error")
	}
	for _, opt := range []*SaveOptions{{Profile: 7}, {Iterations: -1}, {Iterations: maxIterations + 1}} {
		if _, err := p.Encode("", opt); err == nil {
			t.Errorf("options %+v: no error", *opt)
		}
	}
	if _, err := OpenPFX(filepath.Join(filepath.Dir(path), "missing.pfx"), ""); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: got %v", err)
	}
}

// TestPFXFiles reads the files of testdata, which other programs wrote,
// and writes each one back.
func TestPFXFiles(t *testing.T) {
	for _, f := range []struct {
		name                       string
		certs, keys, secrets, tied int
		alias                      string // of a certificate
	}{
		{"openssl-modern", 2, 1, 0, 1, "leaf"},
		{"openssl-legacy", 2, 1, 0, 1, "leaf"},
		{"openssl-rc2-rc4", 1, 1, 0, 1, ""},
		{"openssl-rc4-2des", 1, 1, 0, 1, ""},
		{"openssl-nomac", 1, 1, 0, 1, ""},
		{"openssl-sha512", 1, 1, 0, 1, ""},
		{"openssl-pbmac1", 1, 1, 0, 1, ""},
		{"openssl-empty", 1, 1, 0, 1, ""},
		{"openssl-certs", 2, 0, 0, 0, ""},
		{"openssl-plain", 1, 1, 0, 1, ""},
		{"java", 3, 2, 1, 2, "trusted-ca"},
		{"java-legacy", 2, 1, 0, 1, "trusted-ca"},
		{"windows", 2, 1, 0, 1, "leaf"},
		{"windows-rsa", 1, 1, 0, 1, ""},
	} {
		t.Run(f.name, func(t *testing.T) {
			password := "secret"
			if f.name == "openssl-empty" {
				password = ""
			}
			data, err := os.ReadFile(filepath.Join("testdata", f.name+".p12"))
			if err != nil {
				t.Fatal(err)
			}
			p, err := ParsePFX(data, password)
			if err != nil {
				t.Fatal(err)
			}
			count := map[EntryKind]int{}
			aliases := map[string]bool{}
			for _, e := range p.Entries() {
				count[e.Kind]++
				if e.Kind == EntryCert {
					aliases[e.Alias] = true
				}
				if e.Kind == EntryCert && (e.Alias == "trusted-ca") != e.Trusted {
					t.Errorf("the certificate %q has trusted %v", e.Alias, e.Trusted)
				}
			}
			tied := 0
			for _, pair := range p.Pairs() {
				if pair.Cert != nil && keyOf(pair.Key, pair.Cert) {
					tied++
				}
			}
			if count[EntryCert] != f.certs || count[EntryKey] != f.keys || count[EntrySecret] != f.secrets ||
				count[EntryCRL]+count[EntryOther] != 0 || tied != f.tied || !aliases[f.alias] {
				t.Errorf("holds %v with %d keys tied to a certificate and the aliases %v", count, tied, aliases)
			}
			if _, err := ParsePFX(data, "wrong"); !errors.Is(err, ErrPFXPassword) {
				t.Errorf("wrong password: got %v, want ErrPFXPassword", err)
			}
			for _, opt := range []*SaveOptions{nil, {Profile: ProfileLegacy}} {
				again, err := p.Encode("changed", opt)
				if err != nil {
					t.Fatal(err)
				}
				q, err := ParsePFX(again, "changed")
				if err != nil {
					t.Fatal(err)
				}
				sameEntries(t, "written back", q.Entries(), p.Entries())
			}
		})
	}
}

// loose writes an element the loosest way BER allows: lengths left open
// and strings cut in pieces.
func loose(n node) []byte {
	id := byte(n.class<<6 | n.tag)
	pieces := func(data []byte) []byte {
		out := []byte{id | 0x20, 0x80}
		for len(data) > 0 {
			cut := min(len(data), 100)
			out = append(out, derOctets(data[:cut])...)
			data = data[cut:]
		}
		return append(out, 0, 0)
	}
	switch {
	case n.compound:
		out := []byte{id | 0x20, 0x80}
		for _, k := range n.kids {
			out = append(out, loose(k)...)
		}
		return append(out, 0, 0)
	case n.is(classUniversal, tagOctetString), n.is(classContext, 0):
		return pieces(n.data)
	}
	return n.der()
}

// content returns the part of a file the seal covers, and the file as
// elements.
func content(t *testing.T, data []byte) ([]byte, []node) {
	t.Helper()
	root, err := parseBER(data)
	if err != nil {
		t.Fatal(err)
	}
	kids, err := root.seq(2)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := kids[1].kids[1].inside()
	if err != nil {
		t.Fatal(err)
	}
	return inner.data, kids
}

// file writes a PKCS#12 file around a content, sealed with a password.
func file(t *testing.T, content []byte, password string) []byte {
	t.Helper()
	mac, err := secrets(password)[0].macData(&SaveOptions{Iterations: 1}, content)
	if err != nil {
		t.Fatal(err)
	}
	return derSeq(derInt(3), derSeq(derOID(oidData), derWrap(derOctets(content))), mac)
}

// TestPFXOddFiles reads files no program at hand writes.
func TestPFXOddFiles(t *testing.T) {
	key, leaf, ca := makeChain(t)
	p := NewPFX()
	for _, e := range []Entry{{Kind: EntryCert, Cert: leaf, Alias: "leaf"}, {Kind: EntryKey, Key: key}, {Kind: EntryCert, Cert: ca}} {
		if err := p.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	data, err := p.Encode("inner", &SaveOptions{Iterations: 1})
	if err != nil {
		t.Fatal(err)
	}
	inside, kids := content(t, data)

	// The seal is of one password and what is inside of another.
	mixed := file(t, inside, "outer")
	if _, err := ParsePFX(mixed, "outer"); !errors.Is(err, ErrPFXMixedPasswords) || !errors.Is(err, ErrPFXUnsupported) {
		t.Errorf("mixed passwords: got %v, want ErrPFXMixedPasswords", err)
	}
	if _, err := ParsePFX(mixed, "inner"); !errors.Is(err, ErrPFXPassword) {
		t.Errorf("mixed passwords, the inner one: got %v, want ErrPFXPassword", err)
	}
	// Without a seal a wrong password shows when decrypting.
	bare := derSeq(kids[0].der(), kids[1].der())
	if q, err := ParsePFX(bare, "inner"); err != nil || len(q.Entries()) != 3 {
		t.Errorf("no seal: %v", err)
	}
	if _, err := ParsePFX(bare, "outer"); !errors.Is(err, ErrPFXPassword) {
		t.Errorf("no seal, wrong password: got %v, want ErrPFXPassword", err)
	}

	// BER, as loose as it gets, inside and outside.
	tree, err := parseBER(inside)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := parseBER(file(t, loose(tree), "inner"))
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParsePFX(loose(outer), "inner")
	if err != nil {
		t.Fatalf("BER: %v", err)
	}
	sameEntries(t, "BER", q.Entries(), p.Entries())

	// Protected with a public key, outside and inside.
	signed := derSeq(derInt(3), derSeq(derOID(oidSignedData), derWrap(derSeq())))
	enveloped := file(t, derSeq(derSeq(derOID(oidEnvelopedData), derWrap(derSeq()))), "")
	for what, data := range map[string][]byte{"signed": signed, "enveloped": enveloped} {
		if _, err := ParsePFX(data, ""); !errors.Is(err, ErrPFXPublicKey) || !errors.Is(err, ErrPFXUnsupported) {
			t.Errorf("%s: got %v, want ErrPFXPublicKey", what, err)
		}
	}

	// What it cannot do and what is not a file at all.
	strange := file(t, derSeq(derSeq(derOID("1.2.3.4"), derWrap(derSeq()))), "")
	if _, err := ParsePFX(strange, ""); !errors.Is(err, ErrPFXUnsupported) {
		t.Errorf("unknown content: got %v, want ErrPFXUnsupported", err)
	}
	for what, data := range map[string][]byte{
		"nothing": nil, "junk": []byte("junk"), "cut": data[:len(data)/2],
		"version": derSeq(derInt(2), kids[1].der()), "a certificate": leaf.Raw,
		"content": file(t, []byte("junk"), ""),
	} {
		if _, err := ParsePFX(data, ""); !errors.Is(err, ErrNotPFX) {
			t.Errorf("%s: got %v, want ErrNotPFX", what, err)
		}
	}

	// A group inside a group, a bag and an attribute nobody knows, and a
	// private key of an unknown kind: all read, and written back as they
	// came.
	s := secrets("secret")[0]
	attr := derSeq(derOID("1.2.3.4.5"), derSet(derOctets([]byte("kept"))))
	cert := derBag(oidCertBag, derSeq(derOID(oidX509Cert), derWrap(derOctets(ca.Raw))), [][]byte{attr})
	alg, sealed, err := s.seal(&SaveOptions{Iterations: 1}, derSeq(derInt(0), derSeq(derOID("1.2.3.4.7")), derOctets([]byte("key"))))
	if err != nil {
		t.Fatal(err)
	}
	odd := file(t, derSeq(derSeq(derOID(oidData), derWrap(derOctets(derSeq(
		derBag(oidSafeContentsBag, derSeq(derBag(oidSafeContentsBag, derSeq(cert), nil)), nil),
		derBag("1.2.3.4.6", derSeq(derInt(7)), [][]byte{derSeq(derOID(oidFriendlyName), derSet(derBMP("odd")))}),
		derBag(oidShroudedKeyBag, derSeq(alg, derOctets(sealed)), nil),
	))))), "secret")
	q, err = ParsePFX(odd, "secret")
	if err != nil {
		t.Fatalf("odd bags: %v", err)
	}
	got := q.Entries()
	if len(got) != 3 || got[0].Kind != EntryCert || !got[0].Cert.Equal(ca) || len(got[0].attrs) != 1 ||
		got[1].Kind != EntryOther || got[1].Alias != "odd" || !bytes.Equal(got[1].Raw, derSeq(derInt(7))) ||
		got[2].Kind != EntryOther || !got[2].sealed {
		t.Fatalf("odd bags read as %+v", got)
	}
	again, err := q.Encode("secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParsePFX(again, "secret")
	if err != nil {
		t.Fatal(err)
	}
	sameEntries(t, "odd bags", r.Entries(), got)
	// An entry of an unknown kind can be copied to another file.
	copied := NewPFX()
	if err := copied.Add(got[1]); err != nil {
		t.Errorf("copying an unknown entry: %v", err)
	}
	// Too many groups inside groups.
	deep := cert
	for i := 0; i <= maxNesting; i++ {
		deep = derBag(oidSafeContentsBag, derSeq(deep), nil)
	}
	if _, err := ParsePFX(file(t, derSeq(derSeq(derOID(oidData), derWrap(derOctets(derSeq(deep))))), ""), ""); !errors.Is(err, ErrNotPFX) {
		t.Errorf("groups too deep: got %v, want ErrNotPFX", err)
	}
}
