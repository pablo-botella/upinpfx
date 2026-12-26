package upinpfx

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestListCertsInPFX(t *testing.T) {
	key, leaf, ca := makeChain(t)
	full := saved(t, "secret", nil,
		Entry{Kind: EntryCert, Cert: leaf}, Entry{Kind: EntryCert, Cert: ca}, Entry{Kind: EntryKey, Key: key})
	trust := saved(t, "secret", nil,
		Entry{Kind: EntryCert, Cert: ca, Trusted: true}, Entry{Kind: EntryCert, Cert: leaf, Trusted: true})

	for path, want := range map[string][]*x509.Certificate{full: {leaf, ca}, trust: {ca, leaf}} {
		list, err := ListCertsInPFX(path, "secret")
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if len(list.Entries) != len(want) {
			t.Errorf("%s: %d certificates, want %d", path, len(list.Entries), len(want))
			continue
		}
		for i, e := range list.Entries {
			hasKey := path == full && i == 0
			if !e.Cert.Equal(want[i]) || e.Index != i || e.HasKey != hasKey || e.Source != "pfx:"+path {
				t.Errorf("%s: entry %d is %+v", path, i, e)
			}
		}
		if _, err := ListCertsInPFX(path, "wrong"); !errors.Is(err, ErrPFXPassword) {
			t.Errorf("%s: got %v, want ErrPFXPassword", path, err)
		}
	}
	junk := filepath.Join(t.TempDir(), "junk.pfx")
	if err := os.WriteFile(junk, []byte("junk"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListCertsInPFX(junk, ""); !errors.Is(err, ErrNotPFX) {
		t.Errorf("junk: got %v, want ErrNotPFX", err)
	}
	if _, err := ListCertsInPFX(filepath.Join(t.TempDir(), "missing.pfx"), ""); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: got %v", err)
	}
}
