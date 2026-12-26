package upinpfx

import (
	"github.com/pablo-botella/upin"
)

// ListCertsInPFX lists the certificates of a PKCS#12 (.pfx / .p12) file,
// in the order of the file. HasKey is set on the ones whose private key is
// in the file. The errors are the ones of ParsePFX: a wrong password is
// ErrPFXPassword (errors.Is).
func ListCertsInPFX(path, password string) (*upin.CertList, error) {
	p, err := OpenPFX(path, password)
	if err != nil {
		return nil, err
	}
	return p.List("pfx:" + path), nil
}
