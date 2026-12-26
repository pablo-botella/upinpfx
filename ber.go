package upinpfx

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The ASN.1 a PKCS#12 file is made of. Files come in DER and in BER, with
// lengths left open and strings cut in pieces, so the reader takes both.
// What is written is always DER.

// errMalformed is what the reader answers to bytes that are not the ASN.1
// it expects.
var errMalformed = errors.New("malformed ASN.1")

// The universal tags used here.
const (
	tagInteger     = 2
	tagOctetString = 4
	tagNull        = 5
	tagOID         = 6
	tagUTF8String  = 12
	tagSequence    = 16
	tagSet         = 17
	tagBMPString   = 30
)

// The classes of a tag.
const (
	classUniversal = 0
	classContext   = 2
)

// maxDepth is how deep the elements of a file may nest.
const maxDepth = 40

// node is one ASN.1 element: a value, or the elements it is made of.
type node struct {
	class    int
	tag      int
	compound bool
	data     []byte // the value, when it is not compound
	kids     []node // the elements inside, when it is
}

// parseBER reads one element. Bytes after it are not looked at.
func parseBER(b []byte) (node, error) {
	n, _, err := readNode(b, 0)
	return n, err
}

func readNode(b []byte, depth int) (n node, rest []byte, err error) {
	if depth > maxDepth || len(b) < 2 {
		return n, nil, errMalformed
	}
	id := b[0]
	b = b[1:]
	n.class, n.compound, n.tag = int(id>>6), id&0x20 != 0, int(id&0x1f)
	if n.tag == 0x1f {
		n.tag = 0
		for {
			if len(b) == 0 || n.tag > 1<<20 {
				return n, nil, errMalformed
			}
			c := b[0]
			b = b[1:]
			n.tag = n.tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
	}
	if len(b) == 0 {
		return n, nil, errMalformed
	}
	l := b[0]
	b = b[1:]
	if l == 0x80 {
		// The length is left open: the elements go on until an empty one.
		if !n.compound {
			return n, nil, errMalformed
		}
		for {
			if len(b) < 2 {
				return n, nil, errMalformed
			}
			if b[0] == 0 && b[1] == 0 {
				b = b[2:]
				break
			}
			var kid node
			if kid, b, err = readNode(b, depth+1); err != nil {
				return n, nil, err
			}
			n.kids = append(n.kids, kid)
		}
		rest = b
	} else {
		length := int(l)
		if l > 0x80 {
			k := int(l & 0x7f)
			if k > 4 || len(b) < k {
				return n, nil, errMalformed
			}
			length = 0
			for _, c := range b[:k] {
				length = length<<8 | int(c)
			}
			b = b[k:]
		}
		if length < 0 || length > len(b) {
			return n, nil, errMalformed
		}
		body := b[:length]
		rest = b[length:]
		if n.compound {
			for len(body) > 0 {
				var kid node
				if kid, body, err = readNode(body, depth+1); err != nil {
					return n, nil, err
				}
				n.kids = append(n.kids, kid)
			}
		} else {
			n.data = body
		}
	}
	// A string cut in pieces becomes one piece.
	if n.class == classUniversal && n.tag == tagOctetString && n.compound {
		data, err := n.joined()
		if err != nil {
			return n, nil, err
		}
		n.data, n.kids, n.compound = data, nil, false
	}
	return n, rest, nil
}

// joined returns the bytes of a string, whether it comes whole or as the
// pieces inside a compound element.
func (n node) joined() ([]byte, error) {
	if !n.compound {
		return n.data, nil
	}
	var all []byte
	for _, k := range n.kids {
		if k.class != classUniversal || k.tag != tagOctetString || k.compound {
			return nil, errMalformed
		}
		all = append(all, k.data...)
	}
	return all, nil
}

func (n node) is(class, tag int) bool { return n.class == class && n.tag == tag }

// seq returns the elements of a SEQUENCE, which has to have at least min.
func (n node) seq(min int) ([]node, error) {
	if !n.is(classUniversal, tagSequence) || !n.compound || len(n.kids) < min {
		return nil, errMalformed
	}
	return n.kids, nil
}

// set returns the elements of a SET.
func (n node) set() ([]node, error) {
	if !n.is(classUniversal, tagSet) || !n.compound {
		return nil, errMalformed
	}
	return n.kids, nil
}

// inside returns the element an explicit tag [0] wraps.
func (n node) inside() (node, error) {
	if !n.is(classContext, 0) || !n.compound || len(n.kids) != 1 {
		return node{}, errMalformed
	}
	return n.kids[0], nil
}

// octets returns the bytes of an OCTET STRING.
func (n node) octets() ([]byte, error) {
	if !n.is(classUniversal, tagOctetString) || n.compound {
		return nil, errMalformed
	}
	return n.data, nil
}

// integer returns a small INTEGER that is not negative.
func (n node) integer() (int, error) {
	if !n.is(classUniversal, tagInteger) || n.compound || len(n.data) == 0 || len(n.data) > 4 || n.data[0]&0x80 != 0 {
		return 0, errMalformed
	}
	v := 0
	for _, c := range n.data {
		v = v<<8 | int(c)
	}
	return v, nil
}

// oid returns an OBJECT IDENTIFIER in its dotted form.
func (n node) oid() (string, error) {
	if !n.is(classUniversal, tagOID) || n.compound || len(n.data) == 0 || n.data[len(n.data)-1]&0x80 != 0 {
		return "", errMalformed
	}
	var arcs []uint64
	var v uint64
	for _, c := range n.data {
		if v > 1<<56 {
			return "", errMalformed
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			arcs = append(arcs, v)
			v = 0
		}
	}
	first := arcs[0] / 40
	if first > 2 {
		first = 2
	}
	parts := []string{strconv.FormatUint(first, 10), strconv.FormatUint(arcs[0]-40*first, 10)}
	for _, a := range arcs[1:] {
		parts = append(parts, strconv.FormatUint(a, 10))
	}
	return strings.Join(parts, "."), nil
}

// text returns a string: a BMPString, which is what PKCS#12 uses, or one
// of the plain ones.
func (n node) text() (string, error) {
	if n.class != classUniversal || n.compound {
		return "", errMalformed
	}
	if n.tag != tagBMPString {
		return string(n.data), nil
	}
	if len(n.data)%2 != 0 {
		return "", errMalformed
	}
	units := make([]uint16, len(n.data)/2)
	for i := range units {
		units[i] = uint16(n.data[2*i])<<8 | uint16(n.data[2*i+1])
	}
	return string(utf16.Decode(units)), nil
}

// der writes an element back, in DER.
func (n node) der() []byte {
	body := n.data
	if n.compound {
		body = nil
		for _, k := range n.kids {
			body = append(body, k.der()...)
		}
	}
	return encode(n.class, n.tag, n.compound, body)
}

// encode writes one element.
func encode(class, tag int, compound bool, body []byte) []byte {
	id := byte(class << 6)
	if compound {
		id |= 0x20
	}
	var out []byte
	if tag < 0x1f {
		out = append(out, id|byte(tag))
	} else {
		out = append(out, id|0x1f)
		var arcs []byte
		for t := tag; ; t >>= 7 {
			arcs = append([]byte{byte(t & 0x7f)}, arcs...)
			if t < 0x80 {
				break
			}
		}
		for i := range arcs[:len(arcs)-1] {
			arcs[i] |= 0x80
		}
		out = append(out, arcs...)
	}
	switch l := len(body); {
	case l < 0x80:
		out = append(out, byte(l))
	case l < 1<<8:
		out = append(out, 0x81, byte(l))
	case l < 1<<16:
		out = append(out, 0x82, byte(l>>8), byte(l))
	case l < 1<<24:
		out = append(out, 0x83, byte(l>>16), byte(l>>8), byte(l))
	default:
		out = append(out, 0x84, byte(l>>24), byte(l>>16), byte(l>>8), byte(l))
	}
	return append(out, body...)
}

// What follows writes DER.

func derSeq(parts ...[]byte) []byte {
	return encode(classUniversal, tagSequence, true, bytes.Join(parts, nil))
}

// derSet writes a SET OF, whose elements DER wants in order.
func derSet(parts ...[]byte) []byte {
	sorted := append([][]byte(nil), parts...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	return encode(classUniversal, tagSet, true, bytes.Join(sorted, nil))
}

// derWrap puts an element under the explicit tag [0].
func derWrap(inner []byte) []byte { return encode(classContext, 0, true, inner) }

func derOctets(b []byte) []byte { return encode(classUniversal, tagOctetString, false, b) }

func derNull() []byte { return encode(classUniversal, tagNull, false, nil) }

func derInt(v int) []byte {
	body := []byte{byte(v)}
	for v >>= 8; v > 0; v >>= 8 {
		body = append([]byte{byte(v)}, body...)
	}
	if body[0]&0x80 != 0 {
		body = append([]byte{0}, body...)
	}
	return encode(classUniversal, tagInteger, false, body)
}

// derOID writes an OBJECT IDENTIFIER given in its dotted form, which has
// to be one of the constants of this package.
func derOID(dotted string) []byte {
	var arcs []uint64
	for _, p := range strings.Split(dotted, ".") {
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			panic(fmt.Sprintf("upinpfx: object identifier %q", dotted))
		}
		arcs = append(arcs, v)
	}
	if len(arcs) < 2 {
		panic(fmt.Sprintf("upinpfx: object identifier %q", dotted))
	}
	arcs = append([]uint64{arcs[0]*40 + arcs[1]}, arcs[2:]...)
	var body []byte
	for _, a := range arcs {
		var enc []byte
		for v := a; ; v >>= 7 {
			enc = append([]byte{byte(v & 0x7f)}, enc...)
			if v < 0x80 {
				break
			}
		}
		for i := range enc[:len(enc)-1] {
			enc[i] |= 0x80
		}
		body = append(body, enc...)
	}
	return encode(classUniversal, tagOID, false, body)
}

// bmp returns a string in UTF-16, high byte first, as a BMPString has it.
func bmp(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}

func derBMP(s string) []byte { return encode(classUniversal, tagBMPString, false, bmp(s)) }
