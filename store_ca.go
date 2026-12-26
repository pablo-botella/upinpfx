package upinpfx

import (
	"crypto"
	"crypto/x509"
	"fmt"

	"github.com/pablo-botella/upin"
)

// LoadCAFromStore reads a CA and its private key from the Windows
// certificate store, located by thumbprint, so it can sign through
// upin.CertGenOptions.CACert and CAKey. The key has to be exportable. It
// goes through a temporary PFX file that is removed before returning;
// nothing else touches the disk.
//
// This function is Windows-only; it returns an error on other platforms.
func LoadCAFromStore(thumbprint string) (*x509.Certificate, crypto.Signer, error) {
	exported, err := upin.ExportCertFromStore(thumbprint, "upin-ca")
	if err != nil {
		return nil, nil, fmt.Errorf("exporting CA from certificate store (is its private key exportable?): %w", err)
	}
	defer exported.Cleanup()

	tlsCert, err := LoadTLSFromPFX(exported.PfxPath, exported.Password)
	if err != nil {
		return nil, nil, fmt.Errorf("reading exported CA: %w", err)
	}
	signer, ok := tlsCert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("CA private key cannot sign (%T)", tlsCert.PrivateKey)
	}
	return tlsCert.Leaf, signer, nil
}
