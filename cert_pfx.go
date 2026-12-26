package upinpfx

import (
	"crypto/tls"
)

// LoadTLSFromPFX reads a PKCS#12 (.pfx / .p12) file and returns a
// tls.Certificate with its private key, the certificate of the key and the
// certificates of the file that issued it, in leaf-first order as required
// by crypto/tls.
//
// The file has to hold one private key with its certificate. One that
// holds several is ErrPFXManyKeys: open it with OpenPFX and name the key
// to PFX.TLSCertificate. The other errors are the ones of ParsePFX and
// ErrPFXNoKey.
func LoadTLSFromPFX(path, password string) (tls.Certificate, error) {
	p, err := OpenPFX(path, password)
	if err != nil {
		return tls.Certificate{}, err
	}
	return p.TLSCertificate("")
}
