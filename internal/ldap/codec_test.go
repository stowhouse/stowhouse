package ldap

import (
	"bytes"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFilterEncoding(t *testing.T) {
	eq := func(a, v string) []byte { return tlv(tagEqual, tlvString(4, a), tlvString(4, v)) }
	vars := map[string]string{PlaceholderUsername: "a*(b)\\\x00", PlaceholderDN: "cn=x,dc=y"}
	for in, want := range map[string][]byte{
		"uid={username}":                         eq("uid", "a*(b)\\\x00"),
		"(mail={username}@x.test)":               eq("mail", "a*(b)\\\x00@x.test"),
		`(cn=\28a\29\2a\7bdn})`:                  eq("cn", "(a)*{dn}"),
		"(&(a=1)(|(b=2)(!(c=*))))":               tlv(tagAnd, eq("a", "1"), tlv(tagOr, eq("b", "2"), tlv(tagNot, tlvString(tagPresent, "c")))),
		"(a>=1)":                                 tlv(tagGreater, tlvString(4, "a"), tlvString(4, "1")),
		"(a<=1)":                                 tlv(tagLess, tlvString(4, "a"), tlvString(4, "1")),
		"(a~=1)":                                 tlv(tagApprox, tlvString(4, "a"), tlvString(4, "1")),
		"(cn=a*b*c)":                             tlv(tagSubstrings, tlvString(4, "cn"), tlv(tagSequence, tlvString(0x80, "a"), tlvString(0x81, "b"), tlvString(0x82, "c"))),
		"(cn=*b*)":                               tlv(tagSubstrings, tlvString(4, "cn"), tlv(tagSequence, tlvString(0x81, "b"))),
		"(member:1.2.840.113556.1.4.1941:={dn})": tlv(tagExtensible, tlvString(0x81, "1.2.840.113556.1.4.1941"), tlvString(0x82, "member"), tlvString(0x83, "cn=x,dc=y")),
		"(ou:dn:=x)":                             tlv(tagExtensible, tlvString(0x82, "ou"), tlvString(0x83, "x"), tlv(0x84, []byte{0xff})),
		"(:1.2.3:=x)":                            tlv(tagExtensible, tlvString(0x81, "1.2.3"), tlvString(0x83, "x")),
		"(a=)":                                   eq("a", ""),
	} {
		f, err := ParseFilter(in, PlaceholderUsername, PlaceholderDN)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := f.encode(vars); !bytes.Equal(got, want) {
			t.Errorf("%s = %x, want %x", in, got, want)
		}
	}
	for _, in := range []string{"", "(", "()", "(a)", "(a=1", "(a=1))", "(a=1)(b=2)", "(&)", "(!)", "(=1)", "(a b=1)", "(a={user})", "(a={username)", "(a={username}*)",
		`(a=\zz)`, `(a=\2)`, "(a=x**y)", "(:=x)", "(a:b:c:=x)", "(a=\x00)", "(a=b(c)", strings.Repeat("(!", 20) + "(a=1)" + strings.Repeat(")", 20), "(a=" + strings.Repeat("x", maxFilter) + ")"} {
		if _, err := ParseFilter(in, PlaceholderUsername); err == nil {
			t.Errorf("ParseFilter(%.40q) has no error", in)
		}
	}
	f, err := ParseFilter("(uid={username})", PlaceholderUsername)
	if err != nil || !f.Uses(PlaceholderUsername) || f.Uses(PlaceholderDN) {
		t.Errorf("Uses is wrong: %v", err)
	}
}

func TestNormalizeDN(t *testing.T) {
	for in, want := range map[string]string{
		"CN=Admins, OU=Groups ,DC=Example,DC=com": "cn=admins,ou=groups,dc=example,dc=com",
		`CN=Example\, Alice,DC=x`:                 `cn=example\, alice,dc=x`,
		`CN=Example\2C Alice,DC=x`:                `cn=example\, alice,dc=x`,
		`cn=a\ ,dc=x`:                             `cn=a\ ,dc=x`,
		`cn=a\ b,dc=x`:                            `cn=a b,dc=x`,
		`cn=\#1 #2,dc=x`:                          `cn=\#1 #2,dc=x`,
		`cn=#04024869,dc=x`:                       `cn=#04024869,dc=x`,
		`uid=B+cn=a,dc=x`:                         `cn=a+uid=b,dc=x`,
		`cn=\C3\89,dc=x`:                          `cn=É,dc=x`,
		"cn=\u212Aelvin,dc=x":                     "cn=\u212Aelvin,dc=x", // The Kelvin sign is no k.
		`cn=a\0Ab,dc=x`:                           `cn=a\0ab,dc=x`,
		`cn=a=b,dc=x`:                             `cn=a=b,dc=x`,
		`2.5.4.3=A,dc=x`:                          `2.5.4.3=a,dc=x`,
	} {
		got, err := NormalizeDN(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDN(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", " ", "admins", "cn=a,", "cn=,dc=x", "=a", "cn=a,,dc=x", `cn=a\`, `cn=a\q`, `cn="a"`, "cn=a;dc=x", "cn=#zz", "cn=#", "cn=\xff", `cn=\ff`, "c n=a",
		"cn=" + strings.Repeat("a", maxDN)} {
		if got, err := NormalizeDN(in); err == nil {
			t.Errorf("NormalizeDN(%.40q) = %q, want an error", in, got)
		}
	}
}

// TestReadMessageBounds: a length is believed only within bounds, and nothing
// is allocated for one that is not.
func TestReadMessageBounds(t *testing.T) {
	for name, in := range map[string]string{
		"indefinite":   "\x30\x80\x00\x00",
		"five octets":  "\x30\x85\x00\x00\x00\x00\x01a",
		"huge":         "\x30\x84\xff\xff\xff\xff",
		"over":         "\x30\x83\x10\x00\x01",
		"not LDAP":     "SSH-2.0-OpenSSH",
		"short":        "\x30\x05\x02\x01",
		"short length": "\x30\x84\x00",
	} {
		if b, err := readMessage(strings.NewReader(in)); err == nil {
			t.Errorf("%s: %x", name, b)
		}
	}
	if b, err := readMessage(strings.NewReader("\x30\x84\x00\x00\x00\x02\x05\x00")); err != nil || len(b) != 2 {
		t.Errorf("four length octets: %x, %v", b, err)
	}
	// Bytes, not the number of allocations: the race detector makes sync.Pool,
	// and so fmt, allocate anew at random.
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := readMessage(strings.NewReader("\x30\x84\x00\x10\x00\x01"))
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; err == nil || n > maxMessage/2 {
		t.Errorf("%d bytes allocated for a refused length, %v", n, err)
	}
}

func TestIntegers(t *testing.T) {
	for _, n := range []int32{0, 1, 127, 128, 255, 256, 1000, 1 << 20, 1<<31 - 1} {
		e := elements(tlvInt(tagInteger, n))
		if got, err := e.integer(tagInteger); err != nil || got != n || len(e) != 0 {
			t.Errorf("%d = %d, %v", n, got, err)
		}
	}
	for _, s := range []string{"", "\x02\x00", "\x02\x01\xff", "\x02\x05\x01\x00\x00\x00\x00", "\x02\x04\x80\x00\x00\x00", "\x04\x01\x00"} {
		e := elements(s)
		if n, err := e.integer(tagInteger); err == nil {
			t.Errorf("%x = %d", s, n)
		}
	}
}

// FuzzReadMessage checks that no bytes from a server make the decoder panic,
// fail with anything but its own errors, or return more than it was sent.
func FuzzReadMessage(f *testing.F) {
	entry := tlv(tagSearchEntry, tlvString(4, "uid=a,dc=x"), tlv(tagSequence, tlv(tagSequence, tlvString(4, "memberOf;range=0-1"), tlv(tagSet, tlvString(4, "cn=g,dc=x")))))
	done := tlv(tagSearchDone, tlvInt(tagEnumerated, 49), tlvString(4, ""), tlvString(4, "error, data 533, v1"))
	for _, op := range [][]byte{entry, done, {tagUnbindRequest, 0}} {
		f.Add(tlv(tagSequence, tlvInt(tagInteger, 1), op))
	}
	f.Add([]byte("\x30\x80\x30\x80"))
	f.Add([]byte("\x30\x84\x00\x00\x00\x05\x02\x01\x01\x65\x84"))
	f.Fuzz(func(t *testing.T, in []byte) {
		b, err := readMessage(bytes.NewReader(in))
		if err != nil {
			return
		}
		if len(b) > len(in) {
			t.Fatal("more than was sent")
		}
		m, err := parseMessage(b)
		if err != nil {
			if !errors.Is(err, errBER) {
				t.Fatalf("error does not wrap errBER: %v", err)
			}
			return
		}
		if m.id < 0 {
			t.Fatal("negative message ID")
		}
		if r, err := parseResult(m.elements); err == nil {
			if len(r.diagnostic) > len(in) || r.code < 0 {
				t.Fatalf("result %+v", r)
			}
			_, _ = refusalOf(r)
		} else if !errors.Is(err, errBER) {
			t.Fatal(err)
		}
		e, err := parseEntry(m.elements)
		if err != nil {
			if !errors.Is(err, errBER) {
				t.Fatal(err)
			}
			return
		}
		size := len(e.dn)
		for _, a := range e.attrs {
			size += len(a.name)
			for _, v := range a.values {
				size += len(v)
			}
		}
		if size > len(in) {
			t.Fatal("an entry larger than what was sent")
		}
		for _, id := range []string{"objectGUID", "entryUUID"} {
			d := Directory{o: Options{IDAttribute: id, GroupAttribute: "memberOf"}}
			if p, err := d.person(e); err == nil && (p.ID == "" || !printable(p.ID)) {
				t.Fatalf("person %+v", p)
			}
		}
	})
}

// FuzzFilter checks that a value never changes what a filter means: with it
// encoded, the filter has the same elements as with any other value, and the
// value whole.
func FuzzFilter(f *testing.F) {
	f.Add("(&(objectClass=user)(sAMAccountName={username}))", "alice)(uid=*")
	f.Add("(|(uid={username})(mail={username}@example.com))", "*")
	f.Add("(member:1.2.840.113556.1.4.1941:={dn})", `\2a`)
	f.Add("(cn=a*b)", "")
	f.Fuzz(func(t *testing.T, s, value string) {
		p, err := ParseFilter(s, PlaceholderUsername, PlaceholderDN)
		if err != nil || len(value) > maxPassword {
			return
		}
		count := func(value string) (found int, shape []byte) {
			b := p.encode(map[string]string{PlaceholderUsername: value, PlaceholderDN: value})
			var walk func(e elements)
			walk = func(e elements) {
				for len(e) > 0 {
					tag, content, err := e.next()
					if err != nil {
						t.Fatalf("%q does not decode: %v", s, err)
					}
					shape = append(shape, tag)
					if tag&0x20 != 0 {
						walk(content)
					} else if value != "" && bytes.Contains(content, []byte(value)) {
						found++
					}
				}
			}
			walk(b)
			return found, shape
		}
		found, shape := count(value)
		if _, plain := count("x"); !slices.Equal(shape, plain) {
			t.Fatalf("%q changes the filter %q", value, s)
		}
		if value != "" && len(p.placeholders) > 0 && found == 0 {
			t.Fatalf("%q is not whole in %q", value, s)
		}
	})
}

// FuzzNormalizeDN checks that a normalized DN is one: it stays as it is, and
// is valid text.
func FuzzNormalizeDN(f *testing.F) {
	for _, s := range []string{"CN=Admins, OU=Groups,DC=x", `CN=a\, b+uid=\20c\ ,DC=\C3\89`, "cn=#0402", `cn=\#a\00`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeDN(s)
		if err != nil {
			return
		}
		again, err := NormalizeDN(n)
		if err != nil && len(n) <= maxDN {
			t.Fatalf("NormalizeDN(%q) = %q, which is refused: %v", s, n, err)
		}
		if err == nil && again != n || !utf8.ValidString(n) {
			t.Fatalf("NormalizeDN(%q) = %q, then %q", s, n, again)
		}
	})
}
