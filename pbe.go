package upinpfx

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
)

// The password-based encryption and the seal of a PKCS#12 file: the
// schemes of PKCS#12 itself (RFC 7292, appendixes B and C) and the ones of
// PKCS#5 (RFC 8018), which are the modern ones.

const (
	oidPBERC4128  = "1.2.840.113549.1.12.1.1"
	oidPBERC440   = "1.2.840.113549.1.12.1.2"
	oidPBE3DES    = "1.2.840.113549.1.12.1.3"
	oidPBE2DES    = "1.2.840.113549.1.12.1.4"
	oidPBERC2128  = "1.2.840.113549.1.12.1.5"
	oidPBERC240   = "1.2.840.113549.1.12.1.6"
	oidPBKDF2     = "1.2.840.113549.1.5.12"
	oidPBES2      = "1.2.840.113549.1.5.13"
	oidPBMAC1     = "1.2.840.113549.1.5.14"
	oidHMACSHA1   = "1.2.840.113549.2.7"
	oidHMACSHA224 = "1.2.840.113549.2.8"
	oidHMACSHA256 = "1.2.840.113549.2.9"
	oidHMACSHA384 = "1.2.840.113549.2.10"
	oidHMACSHA512 = "1.2.840.113549.2.11"
	oidDESEDE3CBC = "1.2.840.113549.3.7"
	oidAES128CBC  = "2.16.840.1.101.3.4.1.2"
	oidAES192CBC  = "2.16.840.1.101.3.4.1.22"
	oidAES256CBC  = "2.16.840.1.101.3.4.1.42"
	oidSHA1       = "1.3.14.3.2.26"
	oidSHA256     = "2.16.840.1.101.3.4.2.1"
	oidSHA384     = "2.16.840.1.101.3.4.2.2"
	oidSHA512     = "2.16.840.1.101.3.4.2.3"
	oidSHA224     = "2.16.840.1.101.3.4.2.4"
)

// maxIterations is the most rounds of key derivation a file may ask for.
const maxIterations = 100_000_000

// errDecrypt is what decrypting answers when the result is not what the
// password should give: the password is not the one.
var errDecrypt = errors.New("decryption failed")

// digest is a hash with the two sizes the key derivation of PKCS#12 needs.
type digest struct {
	new  func() hash.Hash
	size int // of its result
	v    int // of its block
}

var (
	digestSHA1   = digest{sha1.New, 20, 64}
	digestSHA224 = digest{sha256.New224, 28, 64}
	digestSHA256 = digest{sha256.New, 32, 64}
	digestSHA384 = digest{sha512.New384, 48, 128}
	digestSHA512 = digest{sha512.New, 64, 128}
)

// digestOf returns the hash an identifier names, of a hash or of an HMAC.
func digestOf(oid string) (digest, error) {
	switch oid {
	case oidSHA1, oidHMACSHA1:
		return digestSHA1, nil
	case oidSHA224, oidHMACSHA224:
		return digestSHA224, nil
	case oidSHA256, oidHMACSHA256:
		return digestSHA256, nil
	case oidSHA384, oidHMACSHA384:
		return digestSHA384, nil
	case oidSHA512, oidHMACSHA512:
		return digestSHA512, nil
	}
	return digest{}, unsupported("hash %s", oid)
}

// secret is a password in the two forms a PKCS#12 file uses.
type secret struct {
	text string // for PKCS#5
	wide []byte // for PKCS#12: UTF-16 with a closing zero
}

// secrets returns the forms a password can take in a file. The empty one
// has two: with the closing zero and with nothing at all.
func secrets(password string) []secret {
	all := []secret{{password, append(bmp(password), 0, 0)}}
	if password == "" {
		all = append(all, secret{})
	}
	return all
}

// kdf12 derives bytes from a password as PKCS#12 does (RFC 7292, B.2). id
// says what they are for: 1 a key, 2 an initial value, 3 the key of the
// seal.
func kdf12(d digest, salt, password []byte, iterations int, id byte, size int) []byte {
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		out := make([]byte, d.v*((len(b)+d.v-1)/d.v))
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	diversifier := bytes.Repeat([]byte{id}, d.v)
	input := append(fill(salt), fill(password)...)
	var out []byte
	for len(out) < size {
		h := d.new()
		h.Write(diversifier)
		h.Write(input)
		a := h.Sum(nil)
		for i := 1; i < iterations; i++ {
			h.Reset()
			h.Write(a)
			a = h.Sum(a[:0])
		}
		out = append(out, a...)
		// The input for the next round: each block plus this result plus one.
		b := make([]byte, d.v)
		for i := range b {
			b[i] = a[i%len(a)]
		}
		for block := 0; block < len(input); block += d.v {
			carry := 1
			for i := d.v - 1; i >= 0; i-- {
				sum := int(input[block+i]) + int(b[i]) + carry
				input[block+i] = byte(sum)
				carry = sum >> 8
			}
		}
	}
	return out[:size]
}

// pbes1 reads the parameters of a scheme of PKCS#12: salt and rounds.
func pbes1(params node) (salt []byte, iterations int, err error) {
	kids, err := params.seq(2)
	if err != nil {
		return nil, 0, err
	}
	if salt, err = kids[0].octets(); err != nil {
		return nil, 0, err
	}
	iterations, err = rounds(kids[1])
	return salt, iterations, err
}

func rounds(n node) (int, error) {
	iterations, err := n.integer()
	if err != nil {
		return 0, err
	}
	if iterations < 1 || iterations > maxIterations {
		return 0, unsupported("%d rounds of key derivation", iterations)
	}
	return iterations, nil
}

// pbkdf2Key derives a key as an AlgorithmIdentifier of PBKDF2 says. size is
// the length to use when the parameters give none.
func (s secret) pbkdf2Key(alg node, size int) ([]byte, error) {
	kids, err := alg.seq(2)
	if err != nil {
		return nil, err
	}
	if oid, err := kids[0].oid(); err != nil {
		return nil, err
	} else if oid != oidPBKDF2 {
		return nil, unsupported("key derivation %s", oid)
	}
	params, err := kids[1].seq(2)
	if err != nil {
		return nil, err
	}
	salt, err := params[0].octets()
	if err != nil {
		return nil, err
	}
	iterations, err := rounds(params[1])
	if err != nil {
		return nil, err
	}
	d := digestSHA1
	for _, p := range params[2:] {
		if p.is(classUniversal, tagInteger) {
			length, err := p.integer()
			if err != nil {
				return nil, err
			}
			if size == 0 {
				size = length
			} else if length != size {
				return nil, unsupported("a key of %d bytes where the cipher takes %d", length, size)
			}
			continue
		}
		prf, err := p.seq(1)
		if err != nil {
			return nil, err
		}
		oid, err := prf[0].oid()
		if err != nil {
			return nil, err
		}
		if d, err = digestOf(oid); err != nil {
			return nil, err
		}
	}
	if size < 1 || size > 1024 {
		return nil, errMalformed
	}
	return pbkdf2.Key(d.new, s.text, salt, iterations, size)
}

// open decrypts what an AlgorithmIdentifier says how to. A result that is
// not what the password should give is errDecrypt.
func (s secret) open(alg node, data []byte) ([]byte, error) {
	kids, err := alg.seq(2)
	if err != nil {
		return nil, err
	}
	oid, err := kids[0].oid()
	if err != nil {
		return nil, err
	}
	var block cipher.Block
	var iv []byte
	switch oid {
	case oidPBES2:
		params, err := kids[1].seq(2)
		if err != nil {
			return nil, err
		}
		scheme, err := params[1].seq(2)
		if err != nil {
			return nil, err
		}
		cipherOID, err := scheme[0].oid()
		if err != nil {
			return nil, err
		}
		if iv, err = scheme[1].octets(); err != nil {
			return nil, err
		}
		size, newBlock := 0, aes.NewCipher
		switch cipherOID {
		case oidAES128CBC:
			size = 16
		case oidAES192CBC:
			size = 24
		case oidAES256CBC:
			size = 32
		case oidDESEDE3CBC:
			size, newBlock = 24, des.NewTripleDESCipher
		default:
			return nil, unsupported("cipher %s", cipherOID)
		}
		key, err := s.pbkdf2Key(params[0], size)
		if err != nil {
			return nil, err
		}
		if block, err = newBlock(key); err != nil {
			return nil, err
		}
	case oidPBE3DES, oidPBE2DES, oidPBERC2128, oidPBERC240, oidPBERC4128, oidPBERC440:
		salt, iterations, err := pbes1(kids[1])
		if err != nil {
			return nil, err
		}
		key := func(size int) []byte { return kdf12(digestSHA1, salt, s.wide, iterations, 1, size) }
		switch oid {
		case oidPBE3DES:
			block, err = des.NewTripleDESCipher(key(24))
		case oidPBE2DES:
			k := key(16)
			block, err = des.NewTripleDESCipher(append(k, k[:8]...))
		case oidPBERC2128:
			block, err = newRC2(key(16), 128)
		case oidPBERC240:
			block, err = newRC2(key(5), 40)
		default:
			size := 16
			if oid == oidPBERC440 {
				size = 5
			}
			stream, err := rc4.NewCipher(key(size))
			if err != nil {
				return nil, err
			}
			out := make([]byte, len(data))
			stream.XORKeyStream(out, data)
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		iv = kdf12(digestSHA1, salt, s.wide, iterations, 2, 8)
	default:
		return nil, unsupported("encryption %s", oid)
	}

	size := block.BlockSize()
	if len(iv) != size {
		return nil, errMalformed
	}
	if len(data) == 0 || len(data)%size != 0 {
		return nil, errDecrypt
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > size {
		return nil, errDecrypt
	}
	for _, c := range out[len(out)-pad:] {
		if int(c) != pad {
			return nil, errDecrypt
		}
	}
	return out[:len(out)-pad], nil
}

// seal encrypts, with a salt of its own, and returns the
// AlgorithmIdentifier that says how and the result.
func (s secret) seal(o *SaveOptions, plain []byte) (alg, data []byte, err error) {
	var block cipher.Block
	var iv []byte
	if o.Profile == ProfileLegacy {
		salt := make([]byte, 8)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		if block, err = des.NewTripleDESCipher(kdf12(digestSHA1, salt, s.wide, o.Iterations, 1, 24)); err != nil {
			return nil, nil, err
		}
		iv = kdf12(digestSHA1, salt, s.wide, o.Iterations, 2, 8)
		alg = derSeq(derOID(oidPBE3DES), derSeq(derOctets(salt), derInt(o.Iterations)))
	} else {
		salt := make([]byte, 16)
		iv = make([]byte, aes.BlockSize)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		if _, err := rand.Read(iv); err != nil {
			return nil, nil, err
		}
		key, err := pbkdf2.Key(sha256.New, s.text, salt, o.Iterations, 32)
		if err != nil {
			return nil, nil, err
		}
		if block, err = aes.NewCipher(key); err != nil {
			return nil, nil, err
		}
		alg = derSeq(derOID(oidPBES2), derSeq(
			derSeq(derOID(oidPBKDF2), derSeq(
				derOctets(salt), derInt(o.Iterations), derSeq(derOID(oidHMACSHA256), derNull()))),
			derSeq(derOID(oidAES256CBC), derOctets(iv))))
	}
	size := block.BlockSize()
	pad := size - len(plain)%size
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	data = make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, padded)
	return alg, data, nil
}

// sealed tells whether the seal of a file (its MacData) is the one this
// password gives over the content.
func (s secret) sealed(macData node, content []byte) (bool, error) {
	kids, err := macData.seq(2)
	if err != nil {
		return false, err
	}
	info, err := kids[0].seq(2)
	if err != nil {
		return false, err
	}
	alg, err := info[0].seq(1)
	if err != nil {
		return false, err
	}
	oid, err := alg[0].oid()
	if err != nil {
		return false, err
	}
	want, err := info[1].octets()
	if err != nil {
		return false, err
	}
	var d digest
	var key []byte
	if oid == oidPBMAC1 {
		// RFC 9579: the key comes from PBKDF2 and the salt and the rounds
		// of the MacData are not used.
		if len(alg) < 2 {
			return false, errMalformed
		}
		params, err := alg[1].seq(2)
		if err != nil {
			return false, err
		}
		scheme, err := params[1].seq(1)
		if err != nil {
			return false, err
		}
		schemeOID, err := scheme[0].oid()
		if err != nil {
			return false, err
		}
		if d, err = digestOf(schemeOID); err != nil {
			return false, err
		}
		if key, err = s.pbkdf2Key(params[0], 0); err != nil {
			return false, err
		}
	} else {
		if d, err = digestOf(oid); err != nil {
			return false, err
		}
		salt, err := kids[1].octets()
		if err != nil {
			return false, err
		}
		iterations := 1
		if len(kids) > 2 {
			if iterations, err = rounds(kids[2]); err != nil {
				return false, err
			}
		}
		key = kdf12(d, salt, s.wide, iterations, 3, d.size)
	}
	mac := hmac.New(d.new, key)
	mac.Write(content)
	return hmac.Equal(mac.Sum(nil), want), nil
}

// macData writes the seal of a file over its content.
func (s secret) macData(o *SaveOptions, content []byte) ([]byte, error) {
	d, oid, salt := digestSHA256, oidSHA256, make([]byte, 16)
	if o.Profile == ProfileLegacy {
		d, oid, salt = digestSHA1, oidSHA1, make([]byte, 8)
	}
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	mac := hmac.New(d.new, kdf12(d, salt, s.wide, o.Iterations, 3, d.size))
	mac.Write(content)
	return derSeq(
		derSeq(derSeq(derOID(oid), derNull()), derOctets(mac.Sum(nil))),
		derOctets(salt), derInt(o.Iterations)), nil
}

// unsupported returns an error for something a file asks for that this
// package does not do. It is ErrPFXUnsupported for errors.Is.
func unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrPFXUnsupported, fmt.Sprintf(format, args...))
}
