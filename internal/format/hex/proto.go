package hex

import (
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// The registry's protobuf messages (hexpm/specifications, registry/*.proto),
// read and written field by field: a message this package passes on keeps
// the fields it does not know.

// fields calls each with every field of the message b. val is the bytes of
// a length-delimited field, and num the value of a varint one.
func fields(b []byte, each func(field protowire.Number, typ protowire.Type, val []byte, num uint64) error) error {
	for len(b) > 0 {
		field, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return malformed("protobuf: %v", protowire.ParseError(n))
		}
		b = b[n:]
		var (
			val []byte
			num uint64
		)
		switch typ {
		case protowire.BytesType:
			val, n = protowire.ConsumeBytes(b)
		case protowire.VarintType:
			num, n = protowire.ConsumeVarint(b)
		default:
			n = protowire.ConsumeFieldValue(field, typ, b)
		}
		if n < 0 {
			return malformed("protobuf: %v", protowire.ParseError(n))
		}
		b = b[n:]
		if err := each(field, typ, val, num); err != nil {
			return err
		}
	}
	return nil
}

func appendBytes(b []byte, field protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, field, protowire.BytesType), v)
}

func appendString(b []byte, field protowire.Number, v string) []byte {
	return protowire.AppendString(protowire.AppendTag(b, field, protowire.BytesType), v)
}

func appendVarint(b []byte, field protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, field, protowire.VarintType), v)
}

// signed is the Signed message: payload = 1, signature = 2. The signatures
// by root keys (3) are not read, and not written: they are not of what
// this server serves.
type signed struct{ payload, signature []byte }

func decodeSigned(b []byte) (signed, error) {
	var s signed
	seen := false
	err := fields(b, func(f protowire.Number, t protowire.Type, v []byte, _ uint64) error {
		switch {
		case f == 1 && t == protowire.BytesType:
			s.payload, seen = v, true
		case f == 2 && t == protowire.BytesType:
			s.signature = v
		}
		return nil
	})
	if err == nil && !seen {
		err = malformed("a signed message without a payload")
	}
	return s, err
}

func encodeSigned(payload, signature []byte) []byte {
	return appendBytes(appendBytes(make([]byte, 0, len(payload)+len(signature)+16), 1, payload), 2, signature)
}

// entry is a package of Names or Versions: its name (1) and the message
// as it is.
type entry struct {
	name string
	raw  []byte
}

// index is a Names or Versions message: packages = 1, repository = 2.
type index struct {
	repository string
	entries    []entry
}

// maxEntries bounds the packages of an index: hex.pm has 20000.
const maxEntries = 2_000_000

func decodeIndex(b []byte) (*index, error) {
	x := &index{}
	err := fields(b, func(f protowire.Number, t protowire.Type, v []byte, _ uint64) error {
		switch {
		case f == 1 && t == protowire.BytesType:
			if len(x.entries) == maxEntries {
				return malformed("more than %d packages", maxEntries)
			}
			e := entry{raw: v}
			if err := fields(v, func(f protowire.Number, t protowire.Type, v []byte, _ uint64) error {
				if f == 1 && t == protowire.BytesType {
					e.name = string(v)
				}
				return nil
			}); err != nil {
				return err
			}
			// An entry with a name this server cannot serve is left out.
			if validName(e.name) {
				x.entries = append(x.entries, e)
			}
		case f == 2 && t == protowire.BytesType:
			x.repository = string(v)
		}
		return nil
	})
	return x, err
}

func encodeIndex(repository string, entries []entry) []byte {
	n := len(repository) + 8
	for _, e := range entries {
		n += len(e.raw) + 6
	}
	b := make([]byte, 0, n)
	for _, e := range entries {
		b = appendBytes(b, 1, e.raw)
	}
	return appendString(b, 2, repository)
}

// namesEntry writes a package of Names.
func namesEntry(name string) entry { return entry{name: name, raw: appendString(nil, 1, name)} }

// versionsEntry writes a package of Versions: name = 1, versions = 2,
// retired = 3, the packed indexes into versions of the retired ones.
func versionsEntry(name string, versions []string, retired []int) entry {
	b := appendString(nil, 1, name)
	for _, v := range versions {
		b = appendString(b, 2, v)
	}
	if len(retired) > 0 {
		var packed []byte
		for _, i := range retired {
			packed = protowire.AppendVarint(packed, uint64(i)) //nolint:gosec // An index into versions.
		}
		b = appendBytes(b, 3, packed)
	}
	return entry{name: name, raw: b}
}

// versionsOf reads the versions of a package of Versions.
func versionsOf(raw []byte) []string {
	var out []string
	_ = fields(raw, func(f protowire.Number, t protowire.Type, v []byte, _ uint64) error {
		if f == 2 && t == protowire.BytesType {
			out = append(out, string(v))
		}
		return nil
	})
	return out
}

// Retirement reasons, the values of RetirementReason.
var retirementReasons = []string{"other", "invalid", "security", "deprecated", "renamed"}

// retirement is a RetirementStatus: reason = 1, message = 2.
type retirement struct {
	reason  uint64
	message string
}

func (r retirement) reasonName() string {
	if r.reason < uint64(len(retirementReasons)) {
		return retirementReasons[r.reason]
	}
	return "other"
}

// dependency is a Dependency: package = 1, requirement = 2, optional = 3,
// app = 4, repository = 5.
type dependency struct {
	Package     string `json:"package"`
	Requirement string `json:"requirement"`
	Optional    bool   `json:"optional,omitempty"`
	App         string `json:"app,omitempty"`
	Repository  string `json:"repository,omitempty"`
}

// release is a Release: version = 1, inner_checksum = 2, dependencies = 3,
// retired = 4, outer_checksum = 5, published_at = 7.
type release struct {
	version      string
	inner, outer []byte
	retired      *retirement
	published    time.Time
	// raw is the message as it was read, nil for one this server writes.
	raw []byte
}

func decodeRelease(raw []byte) (release, error) {
	r := release{raw: raw}
	err := fields(raw, func(f protowire.Number, t protowire.Type, v []byte, _ uint64) error {
		if t != protowire.BytesType {
			return nil
		}
		switch f {
		case 1:
			r.version = string(v)
		case 2:
			r.inner = v
		case 4:
			ret := &retirement{}
			if err := fields(v, func(f protowire.Number, t protowire.Type, v []byte, n uint64) error {
				switch {
				case f == 1 && t == protowire.VarintType:
					ret.reason = n
				case f == 2 && t == protowire.BytesType:
					ret.message = string(v)
				}
				return nil
			}); err != nil {
				return err
			}
			r.retired = ret
		case 5:
			r.outer = v
		case 7:
			var sec, nanos uint64
			if err := fields(v, func(f protowire.Number, t protowire.Type, _ []byte, n uint64) error {
				switch {
				case f == 1 && t == protowire.VarintType:
					sec = n
				case f == 2 && t == protowire.VarintType:
					nanos = n
				}
				return nil
			}); err != nil {
				return err
			}
			// A time outside what a year has four digits for is none.
			if s := int64(sec); s > 0 && s < 253402300800 && nanos < 1e9 { //nolint:gosec // Bounded here.
				r.published = time.Unix(s, int64(nanos)).UTC() //nolint:gosec // Bounded above.
			}
		}
		return nil
	})
	return r, err
}

// encodeRelease writes a release of a hosted repository.
func encodeRelease(vers string, inner, outer []byte, deps []dependency, retired *retirement, published time.Time) []byte {
	b := appendBytes(appendString(nil, 1, vers), 2, inner)
	for _, d := range deps {
		m := appendString(appendString(nil, 1, d.Package), 2, d.Requirement)
		if d.Optional {
			m = appendVarint(m, 3, 1)
		}
		if d.App != "" {
			m = appendString(m, 4, d.App)
		}
		if d.Repository != "" {
			m = appendString(m, 5, d.Repository)
		}
		b = appendBytes(b, 3, m)
	}
	if retired != nil {
		m := appendVarint(nil, 1, retired.reason)
		if retired.message != "" {
			m = appendString(m, 2, retired.message)
		}
		b = appendBytes(b, 4, m)
	}
	b = appendBytes(b, 5, outer)
	if !published.IsZero() && published.Unix() > 0 {
		m := appendVarint(appendVarint(nil, 1, uint64(published.Unix())), 2, uint64(published.Nanosecond())) //nolint:gosec // Positive, checked here.
		b = appendBytes(b, 7, m)
	}
	return b
}

// packageDoc is a Package: releases = 1, name = 2, repository = 3,
// advisories = 4.
type packageDoc struct {
	name, repository string
	releases         []release
	// advisories are the SecurityAdvisory messages as they are; a release
	// refers to them by position.
	advisories [][]byte
}

// maxReleases bounds the releases of one package.
const maxReleases = 100_000

func decodePackage(b []byte) (*packageDoc, error) {
	p := &packageDoc{}
	err := fields(b, func(f protowire.Number, t protowire.Type, v []byte, _ uint64) error {
		if t != protowire.BytesType {
			return nil
		}
		switch f {
		case 1:
			if len(p.releases) == maxReleases {
				return malformed("more than %d releases", maxReleases)
			}
			r, err := decodeRelease(v)
			if err != nil {
				return err
			}
			p.releases = append(p.releases, r)
		case 2:
			p.name = string(v)
		case 3:
			p.repository = string(v)
		case 4:
			p.advisories = append(p.advisories, v)
		}
		return nil
	})
	return p, err
}

// encodePackage writes a Package of releases as they were read, or as
// encodeRelease wrote them.
func encodePackage(name, repository string, releases [][]byte, advisories [][]byte) []byte {
	var b []byte
	for _, r := range releases {
		b = appendBytes(b, 1, r)
	}
	b = appendString(appendString(b, 2, name), 3, repository)
	for _, a := range advisories {
		b = appendBytes(b, 4, a)
	}
	return b
}
