package ldap

import (
	"errors"
	"fmt"
	"io"
	"math"
)

// Tags of the BER elements LDAP messages are made of (RFC 4511). All have a
// tag number below 31, so an identifier is always one octet.
const (
	tagBoolean     = 0x01
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagEnumerated  = 0x0a
	tagSequence    = 0x30
	tagSet         = 0x31

	tagBindRequest     = 0x60
	tagBindResponse    = 0x61
	tagUnbindRequest   = 0x42
	tagSearchRequest   = 0x63
	tagSearchEntry     = 0x64
	tagSearchDone      = 0x65
	tagSearchReference = 0x73
	tagExtendedRequest = 0x77
	tagExtendedResp    = 0x78

	tagSimpleAuth  = 0x80 // [0] of a BindRequest's authentication
	tagRequestName = 0x80 // [0] of an ExtendedRequest
)

// maxMessage bounds one LDAP message a server may send, in bytes. An entry
// of a person in a thousand groups takes about a tenth of it.
const maxMessage = 1 << 20

// errBER is wrapped by every error about bytes that are not the LDAP this
// client understands. What was received is never quoted.
var errBER = errors.New("malformed LDAP message")

func malformed(what string) error { return fmt.Errorf("%w: %s", errBER, what) }

// appendTLV appends an element with that tag and the parts as its content.
func appendTLV(b []byte, tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b = append(b, tag)
	switch {
	case n < 0x80:
		b = append(b, byte(n))
	case n <= math.MaxUint16:
		b = append(b, 0x82, byte(n>>8), byte(n)) //nolint:gosec // Bounded by the case.
	default:
		b = append(b, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n)) //nolint:gosec // Requests are far below 4 GiB.
	}
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func tlv(tag byte, parts ...[]byte) []byte { return appendTLV(nil, tag, parts...) }

func tlvString(tag byte, s string) []byte { return tlv(tag, []byte(s)) }

// tlvInt encodes a non-negative integer.
func tlvInt(tag byte, n int32) []byte {
	b := []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)} //nolint:gosec // The four bytes of n.
	for len(b) > 1 && b[0] == 0 && b[1] < 0x80 {
		b = b[1:]
	}
	return tlv(tag, b)
}

func tlvBool(tag byte, v bool) []byte {
	if v {
		return tlv(tag, []byte{0xff})
	}
	return tlv(tag, []byte{0})
}

// readMessage reads one element with the tag of an LDAPMessage and returns
// its content. Nothing is allocated before the length is checked.
func readMessage(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != tagSequence {
		return nil, malformed("not a sequence")
	}
	n := int(h[1])
	if n >= 0x80 {
		var l [4]byte
		k := n - 0x80
		if k == 0 || k > len(l) {
			// 0x80 is the indefinite form, which RFC 4511 5.1 forbids.
			return nil, malformed("length form")
		}
		if _, err := io.ReadFull(r, l[:k]); err != nil {
			return nil, unexpected(err)
		}
		var ok bool
		if n, ok = decodeLength(l[:k]); !ok {
			return nil, malformed("message too long")
		}
	}
	if n > maxMessage {
		return nil, malformed("message too long")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, unexpected(err)
	}
	return b, nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// decodeLength decodes 1 to 4 length octets. Leading zeros are allowed:
// Active Directory always sends four octets.
func decodeLength(l []byte) (int, bool) {
	var n uint32
	for _, c := range l {
		n = n<<8 | uint32(c)
	}
	return int(n), n <= maxMessage
}

// elements is a cursor over the elements in the content of a constructed
// element. It only ever looks at the bytes it was given, and nothing here
// calls itself: nesting is as deep as the caller's code, whatever is sent.
type elements []byte

// next returns the next element's tag and content.
func (e *elements) next() (tag byte, content []byte, err error) {
	b := *e
	if len(b) < 2 {
		return 0, nil, malformed("truncated element")
	}
	tag = b[0]
	if tag&0x1f == 0x1f {
		return 0, nil, malformed("long tag")
	}
	n, b := int(b[1]), b[2:]
	if n >= 0x80 {
		k := n - 0x80
		if k == 0 || k > 4 || k > len(b) {
			return 0, nil, malformed("length form")
		}
		var ok bool
		if n, ok = decodeLength(b[:k]); !ok {
			return 0, nil, malformed("element too long")
		}
		b = b[k:]
	}
	if n > len(b) {
		return 0, nil, malformed("element longer than its parent")
	}
	*e = b[n:]
	return tag, b[:n:n], nil
}

// expect is next for an element that must have that tag.
func (e *elements) expect(tag byte) (elements, error) {
	got, content, err := e.next()
	if err != nil {
		return nil, err
	}
	if got != tag {
		return nil, malformed("unexpected element")
	}
	return content, nil
}

// integer is expect for an INTEGER or ENUMERATED that is not negative and
// fits an int32, as every one LDAP defines does.
func (e *elements) integer(tag byte) (int32, error) {
	b, err := e.expect(tag)
	if err != nil {
		return 0, err
	}
	if len(b) == 0 || b[0] >= 0x80 {
		return 0, malformed("integer")
	}
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) > 4 || len(b) == 4 && b[0] >= 0x80 {
		return 0, malformed("integer")
	}
	var n int32
	for _, c := range b {
		n = n<<8 | int32(c)
	}
	return n, nil
}

// message is a decoded LDAPMessage: its ID and the tag and content of its
// operation. Controls are not looked at: none is ever asked for.
type message struct {
	id int32
	op byte
	elements
}

func parseMessage(b []byte) (message, error) {
	e := elements(b)
	id, err := e.integer(tagInteger)
	if err != nil {
		return message{}, err
	}
	op, content, err := e.next()
	if err != nil {
		return message{}, err
	}
	return message{id: id, op: op, elements: content}, nil
}

// result is an LDAPResult without what is never needed: the referral and
// the matched DN.
type result struct {
	code int32
	// diagnostic is the server's text. It may name people and DNs, so it is
	// looked at (adReason) and never shown or logged.
	diagnostic string
}

func parseResult(e elements) (result, error) {
	code, err := e.integer(tagEnumerated)
	if err != nil {
		return result{}, err
	}
	if _, err := e.expect(tagOctetString); err != nil {
		return result{}, err
	}
	diag, err := e.expect(tagOctetString)
	if err != nil {
		return result{}, err
	}
	return result{code: code, diagnostic: string(diag)}, nil
}

// entry is a search result: a DN and its attributes in the order sent.
type entry struct {
	dn    string
	attrs []attribute
}

type attribute struct {
	// name is the attribute description, options included.
	name   string
	values [][]byte
}

func parseEntry(e elements) (entry, error) {
	dn, err := e.expect(tagOctetString)
	if err != nil {
		return entry{}, err
	}
	list, err := e.expect(tagSequence)
	if err != nil {
		return entry{}, err
	}
	out := entry{dn: string(dn)}
	for len(list) > 0 {
		a, err := list.expect(tagSequence)
		if err != nil {
			return entry{}, err
		}
		name, err := a.expect(tagOctetString)
		if err != nil {
			return entry{}, err
		}
		set, err := a.expect(tagSet)
		if err != nil {
			return entry{}, err
		}
		x := attribute{name: string(name)}
		for len(set) > 0 {
			v, err := set.expect(tagOctetString)
			if err != nil {
				return entry{}, err
			}
			x.values = append(x.values, v)
		}
		out.attrs = append(out.attrs, x)
	}
	return out, nil
}
