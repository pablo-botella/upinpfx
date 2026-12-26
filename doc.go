// Package upinpfx is the PKCS#12 side of upin
// (github.com/pablo-botella/upin): it loads a .pfx / .p12 file as a
// tls.Certificate, opens one as a store of certificates, private keys and
// revocation lists to change it and write it back and, on Windows, reads a
// CA with its private key out of the certificate store into memory.
//
// It reads and writes PKCS#12 with its own code, on the standard library
// alone: the only module it requires is upin.
package upinpfx

// The docs are composed from _mkskill/: edit the sources there, then:
//go:generate go run github.com/pablo-botella/mkskill/cmd/mkskill@latest -q build
//go:generate go run github.com/pablo-botella/mkskill/cmd/mkskill@latest -q -vbuild
