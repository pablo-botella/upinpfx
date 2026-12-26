package upinpfx

import (
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"errors"
	"strings"
)

// The PKCS#12 format (RFC 7292): how a file is read into entries and how
// entries are written into a file.

const (
	oidData          = "1.2.840.113549.1.7.1"
	oidSignedData    = "1.2.840.113549.1.7.2"
	oidEnvelopedData = "1.2.840.113549.1.7.3"
	oidEncryptedData = "1.2.840.113549.1.7.6"

	oidKeyBag          = "1.2.840.113549.1.12.10.1.1"
	oidShroudedKeyBag  = "1.2.840.113549.1.12.10.1.2"
	oidCertBag         = "1.2.840.113549.1.12.10.1.3"
	oidCRLBag          = "1.2.840.113549.1.12.10.1.4"
	oidSecretBag       = "1.2.840.113549.1.12.10.1.5"
	oidSafeContentsBag = "1.2.840.113549.1.12.10.1.6"

	oidX509Cert = "1.2.840.113549.1.9.22.1"
	oidX509CRL  = "1.2.840.113549.1.9.23.1"

	oidFriendlyName = "1.2.840.113549.1.9.20"
	oidLocalKeyID   = "1.2.840.113549.1.9.21"
	// oidJavaTrusted marks a certificate as trusted for Java, with
	// oidAnyUsage as its value.
	oidJavaTrusted = "2.16.840.1.113894.746875.1.1"
	oidAnyUsage    = "2.5.29.37.0"
)

// maxNesting is how deep groups of entries may be inside other groups.
const maxNesting = 8

// decodePFX reads a file into its entries, in the order they have in it.
func decodePFX(data []byte, password string) ([]Entry, error) {
	root, err := parseBER(data)
	if err != nil {
		return nil, ErrNotPFX
	}
	kids, err := root.seq(2)
	if err != nil {
		return nil, ErrNotPFX
	}
	if version, err := kids[0].integer(); err != nil || version != 3 {
		return nil, ErrNotPFX
	}
	info, err := kids[1].seq(2)
	if err != nil {
		return nil, ErrNotPFX
	}
	switch kind, _ := info[0].oid(); kind {
	case oidData:
	case oidSignedData:
		return nil, ErrPFXPublicKey
	default:
		return nil, ErrNotPFX
	}
	inner, err := info[1].inside()
	if err != nil {
		return nil, ErrNotPFX
	}
	content, err := inner.octets()
	if err != nil {
		return nil, ErrNotPFX
	}

	// The seal tells a wrong password from the start, and which form of
	// the password the file uses.
	forms := secrets(password)
	sealed := len(kids) > 2
	if sealed {
		var right []secret
		for _, s := range forms {
			ok, err := s.sealed(kids[2], content)
			if err != nil {
				return nil, readError(err)
			}
			if ok {
				right = append(right, s)
				break
			}
		}
		if right == nil {
			return nil, ErrPFXPassword
		}
		forms = right
	}

	var first error
	for _, s := range forms {
		entries, err := s.safes(content)
		if err == nil {
			return entries, nil
		}
		if first == nil {
			first = err
		}
	}
	if errors.Is(first, errDecrypt) {
		// The seal was right, so the password is the one of the file and
		// something inside has another.
		if sealed {
			return nil, ErrPFXMixedPasswords
		}
		return nil, ErrPFXPassword
	}
	return nil, readError(first)
}

// readError turns what the reader stumbled on into an error of the
// package.
func readError(err error) error {
	if errors.Is(err, errMalformed) {
		return ErrNotPFX
	}
	return err
}

// safes reads the content of a file: a list of groups of entries, each
// plain or encrypted.
func (s secret) safes(content []byte) ([]Entry, error) {
	root, err := parseBER(content)
	if err != nil {
		return nil, err
	}
	infos, err := root.seq(0)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	for _, info := range infos {
		kids, err := info.seq(2)
		if err != nil {
			return nil, err
		}
		kind, err := kids[0].oid()
		if err != nil {
			return nil, err
		}
		inner, err := kids[1].inside()
		if err != nil {
			return nil, err
		}
		var bags node
		switch kind {
		case oidData:
			plain, err := inner.octets()
			if err != nil {
				return nil, err
			}
			if bags, err = parseBER(plain); err != nil {
				return nil, err
			}
		case oidEncryptedData:
			parts, err := inner.seq(2)
			if err != nil {
				return nil, err
			}
			enc, err := parts[1].seq(2)
			if err != nil {
				return nil, err
			}
			if len(enc) < 3 {
				continue // nothing encrypted inside
			}
			if !enc[2].is(classContext, 0) {
				return nil, errMalformed
			}
			sealed, err := enc[2].joined()
			if err != nil {
				return nil, err
			}
			plain, err := s.open(enc[1], sealed)
			if err != nil {
				return nil, err
			}
			if bags, err = parseBER(plain); err != nil {
				return nil, errDecrypt
			}
			if _, err := bags.seq(0); err != nil {
				return nil, errDecrypt
			}
		case oidEnvelopedData:
			return nil, ErrPFXPublicKey
		default:
			return nil, unsupported("content %s", kind)
		}
		if entries, err = s.bags(bags, entries, 0); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// bags reads a group of entries, and the groups inside it, into a flat
// list.
func (s secret) bags(group node, entries []Entry, depth int) ([]Entry, error) {
	kids, err := group.seq(0)
	if err != nil {
		return nil, err
	}
	for _, bag := range kids {
		parts, err := bag.seq(2)
		if err != nil {
			return nil, err
		}
		kind, err := parts[0].oid()
		if err != nil {
			return nil, err
		}
		value, err := parts[1].inside()
		if err != nil {
			return nil, err
		}
		if kind == oidSafeContentsBag {
			if depth >= maxNesting {
				return nil, errMalformed
			}
			if entries, err = s.bags(value, entries, depth+1); err != nil {
				return nil, err
			}
			continue
		}
		e, err := s.entry(kind, value)
		if err != nil {
			return nil, err
		}
		if len(parts) > 2 {
			e.readAttributes(parts[2])
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// entry reads the value of one bag.
func (s secret) entry(kind string, value node) (Entry, error) {
	other := Entry{Kind: EntryOther, bag: kind, Raw: value.der()}
	switch kind {
	case oidKeyBag:
		return keyEntry(value.der()), nil
	case oidShroudedKeyBag:
		pkcs8, err := s.unshroud(value)
		if err != nil {
			return Entry{}, err
		}
		return keyEntry(pkcs8), nil
	case oidCertBag, oidCRLBag:
		// Both are a type and, under a tag, the bytes. What is not X.509,
		// or the standard library does not take, is kept as it came.
		parts, err := value.seq(2)
		if err != nil {
			return Entry{}, err
		}
		form, err := parts[0].oid()
		if err != nil {
			return Entry{}, err
		}
		inner, err := parts[1].inside()
		if err != nil {
			return Entry{}, err
		}
		raw, err := inner.octets()
		if err != nil {
			return other, nil
		}
		if kind == oidCertBag && form == oidX509Cert {
			if cert, err := x509.ParseCertificate(raw); err == nil {
				return Entry{Kind: EntryCert, Cert: cert}, nil
			}
		}
		if kind == oidCRLBag && form == oidX509CRL {
			if crl, err := x509.ParseRevocationList(raw); err == nil {
				return Entry{Kind: EntryCRL, CRL: crl}, nil
			}
		}
		return other, nil
	case oidSecretBag:
		parts, err := value.seq(2)
		if err != nil {
			return Entry{}, err
		}
		form, err := parts[0].oid()
		if err != nil {
			return Entry{}, err
		}
		inner, err := parts[1].inside()
		if err != nil {
			return Entry{}, err
		}
		e := Entry{Kind: EntrySecret, bag: form, Raw: inner.der()}
		if form != oidShroudedKeyBag {
			return e, nil
		}
		// Java keeps a secret key as an encrypted key, with the password of
		// the file, inside a string.
		target, wrapped := inner, false
		if b, err := inner.octets(); err == nil {
			if n, err := parseBER(b); err == nil {
				target, wrapped = n, true
			}
		}
		if !shrouded(target) {
			return e, nil
		}
		plain, err := s.unshroud(target)
		if err != nil {
			return Entry{}, err
		}
		e.Raw, e.sealed, e.wrapped = plain, true, wrapped
		return e, nil
	}
	return other, nil
}

// shrouded tells whether an element has the shape of an encrypted key: how
// it is encrypted and the encrypted bytes.
func shrouded(n node) bool {
	parts, err := n.seq(2)
	if err != nil {
		return false
	}
	alg, err := parts[0].seq(1)
	if err != nil {
		return false
	}
	if _, err := alg[0].oid(); err != nil {
		return false
	}
	_, err = parts[1].octets()
	return err == nil
}

// unshroud decrypts an encrypted key (an EncryptedPrivateKeyInfo) into its
// PKCS#8 form.
func (s secret) unshroud(value node) ([]byte, error) {
	parts, err := value.seq(2)
	if err != nil {
		return nil, err
	}
	sealed, err := parts[1].octets()
	if err != nil {
		return nil, err
	}
	plain, err := s.open(parts[0], sealed)
	if err != nil {
		return nil, err
	}
	if n, err := parseBER(plain); err != nil {
		return nil, errDecrypt
	} else if _, err := n.seq(2); err != nil {
		return nil, errDecrypt
	}
	return plain, nil
}

// keyEntry returns the entry of a private key in its PKCS#8 form. A key of
// a kind the standard library does not know is kept as it came.
func keyEntry(pkcs8 []byte) Entry {
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return Entry{Kind: EntryOther, bag: oidShroudedKeyBag, Raw: pkcs8, sealed: true}
	}
	return Entry{Kind: EntryKey, Key: key, pkcs8: pkcs8, pkcs8Key: key}
}

// readAttributes takes from the attributes of a bag the ones this package
// knows, and keeps the rest as they came.
func (e *Entry) readAttributes(attrs node) {
	list, err := attrs.set()
	if err != nil {
		return
	}
	for _, attr := range list {
		if !e.readAttribute(attr) {
			e.attrs = append(e.attrs, attr.der())
		}
	}
}

func (e *Entry) readAttribute(attr node) bool {
	parts, err := attr.seq(2)
	if err != nil {
		return false
	}
	id, err := parts[0].oid()
	if err != nil {
		return false
	}
	values, err := parts[1].set()
	if err != nil || len(values) != 1 {
		return false
	}
	switch id {
	case oidFriendlyName:
		alias, err := values[0].text()
		// Windows writes the name with its closing zero.
		alias = strings.TrimRight(alias, "\x00")
		if err != nil || alias == "" || e.Alias != "" {
			return false
		}
		e.Alias = alias
	case oidLocalKeyID:
		keyID, err := values[0].octets()
		if err != nil || len(keyID) == 0 || e.KeyID != nil {
			return false
		}
		e.KeyID = append([]byte(nil), keyID...)
	case oidJavaTrusted:
		if e.Kind != EntryCert {
			return false
		}
		e.Trusted = true
	default:
		return false
	}
	return true
}

// encodePFX writes entries into a file: the keys, each one encrypted, in a
// plain group, and the rest in an encrypted one.
func encodePFX(entries []Entry, password string, o *SaveOptions) ([]byte, error) {
	s := secrets(password)[0]
	ids := keyIDs(entries)
	var plain, hidden [][]byte
	shroud := func(pkcs8 []byte) ([]byte, error) {
		alg, sealed, err := s.seal(o, pkcs8)
		return derSeq(alg, derOctets(sealed)), err
	}
	for i, e := range entries {
		attrs := e.attributes(ids[i])
		switch e.Kind {
		case EntryCert:
			hidden = append(hidden, derBag(oidCertBag,
				derSeq(derOID(oidX509Cert), derWrap(derOctets(e.Cert.Raw))), attrs))
		case EntryCRL:
			hidden = append(hidden, derBag(oidCRLBag,
				derSeq(derOID(oidX509CRL), derWrap(derOctets(e.CRL.Raw))), attrs))
		case EntryKey:
			pkcs8 := e.pkcs8
			if pkcs8 == nil || !sameKey(e.Key, e.pkcs8Key) {
				var err error
				if pkcs8, err = x509.MarshalPKCS8PrivateKey(e.Key); err != nil {
					return nil, err
				}
			}
			value, err := shroud(pkcs8)
			if err != nil {
				return nil, err
			}
			plain = append(plain, derBag(oidShroudedKeyBag, value, attrs))
		case EntrySecret:
			value := e.Raw
			if e.sealed {
				var err error
				if value, err = shroud(e.Raw); err != nil {
					return nil, err
				}
				if e.wrapped {
					value = derOctets(value)
				}
			}
			hidden = append(hidden, derBag(oidSecretBag, derSeq(derOID(e.bag), derWrap(value)), attrs))
		default:
			if !e.sealed {
				hidden = append(hidden, derBag(e.bag, e.Raw, attrs))
				break
			}
			value, err := shroud(e.Raw)
			if err != nil {
				return nil, err
			}
			plain = append(plain, derBag(oidShroudedKeyBag, value, attrs))
		}
	}

	var infos [][]byte
	if len(hidden) > 0 {
		alg, sealed, err := s.seal(o, derSeq(hidden...))
		if err != nil {
			return nil, err
		}
		infos = append(infos, derSeq(derOID(oidEncryptedData), derWrap(derSeq(derInt(0),
			derSeq(derOID(oidData), alg, encode(classContext, 0, false, sealed))))))
	}
	if len(plain) > 0 {
		infos = append(infos, derSeq(derOID(oidData), derWrap(derOctets(derSeq(plain...)))))
	}
	content := derSeq(infos...)
	mac, err := s.macData(o, content)
	if err != nil {
		return nil, err
	}
	return derSeq(derInt(3), derSeq(derOID(oidData), derWrap(derOctets(content))), mac), nil
}

// derBag writes one bag: its kind, its value and its attributes.
func derBag(kind string, value []byte, attrs [][]byte) []byte {
	if len(attrs) == 0 {
		return derSeq(derOID(kind), derWrap(value))
	}
	return derSeq(derOID(kind), derWrap(value), derSet(attrs...))
}

// attributes writes the attributes of an entry, with keyID as the one that
// ties a key to its certificate.
func (e Entry) attributes(keyID []byte) [][]byte {
	var attrs [][]byte
	if e.Alias != "" {
		attrs = append(attrs, derSeq(derOID(oidFriendlyName), derSet(derBMP(e.Alias))))
	}
	if len(keyID) > 0 {
		attrs = append(attrs, derSeq(derOID(oidLocalKeyID), derSet(derOctets(keyID))))
	}
	if e.Trusted && e.Kind == EntryCert {
		attrs = append(attrs, derSeq(derOID(oidJavaTrusted), derSet(derOID(oidAnyUsage))))
	}
	return append(attrs, e.attrs...)
}

// keyIDs returns the identifier each entry is written with: its own, and
// for a key and its certificate that have none, or only one of the two, a
// common one, which is what other programs tie them by.
func keyIDs(entries []Entry) [][]byte {
	ids := make([][]byte, len(entries))
	for i, e := range entries {
		ids[i] = e.KeyID
	}
	for k, e := range entries {
		c := certOf(entries, k)
		if e.Kind != EntryKey || c < 0 {
			continue
		}
		switch {
		case len(ids[k]) == 0 && len(ids[c]) == 0:
			sum := sha1.Sum(entries[c].Cert.Raw)
			ids[k], ids[c] = sum[:], sum[:]
		case len(ids[c]) == 0:
			ids[c] = ids[k]
		case len(ids[k]) == 0:
			ids[k] = ids[c]
		}
	}
	return ids
}

// certOf returns the position of the certificate of the key at position
// k, or -1: the one with its identifier, else the one with its public key.
func certOf(entries []Entry, k int) int {
	key := entries[k]
	if len(key.KeyID) > 0 {
		for i, e := range entries {
			if e.Kind == EntryCert && string(e.KeyID) == string(key.KeyID) {
				return i
			}
		}
	}
	for i, e := range entries {
		if e.Kind == EntryCert && keyOf(key.Key, e.Cert) {
			return i
		}
	}
	return -1
}

// keyOf tells whether a private key is the one of a certificate.
func keyOf(key crypto.PrivateKey, cert *x509.Certificate) bool {
	signer, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return false
	}
	public, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && public.Equal(cert.PublicKey)
}

// sameKey tells whether two private keys are the same one.
func sameKey(a, b crypto.PrivateKey) bool {
	key, ok := a.(interface{ Equal(crypto.PrivateKey) bool })
	return ok && b != nil && key.Equal(b)
}
