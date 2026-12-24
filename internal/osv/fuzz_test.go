package osv

import (
	"bytes"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// FuzzParseEntry checks that ParseEntry never panics on arbitrary JSON and
// that every record it returns satisfies the store's invariants.
func FuzzParseEntry(f *testing.F) {
	for _, data := range recorded(f, "npm") {
		f.Add(data, EcosystemNPM)
	}
	for _, data := range recorded(f, "PyPI") {
		f.Add(data, EcosystemPyPI)
	}
	f.Add([]byte(`{"id":"MAL-1","summary":"\u0000\ud800","affected":[{"package":{"ecosystem":"npm","name":"a\u0000"}}]}`), EcosystemNPM)
	f.Fuzz(func(t *testing.T, data []byte, eco string) {
		recs, err := ParseEntry(data, eco)
		if err != nil {
			return
		}
		for _, r := range recs {
			checkRecord(t, eco, r)
		}
	})
}

// FuzzReadArchive checks that ReadArchive never panics on arbitrary bytes.
func FuzzReadArchive(f *testing.F) {
	f.Add(buildZip(f, recorded(f, "npm")), EcosystemNPM)
	f.Add(buildZip(f, map[string][]byte{"MAL-1.json": []byte(`{"id":"MAL-1"}`)}), EcosystemNPM)
	f.Add([]byte("PK\x05\x06"+string(make([]byte, 18))), EcosystemPyPI)
	f.Fuzz(func(t *testing.T, data []byte, eco string) {
		recs, _, err := ReadArchive(bytes.NewReader(data), int64(len(data)), eco, 64<<10)
		if err != nil {
			return
		}
		for _, r := range recs {
			checkRecord(t, eco, r)
		}
	})
}

// FuzzAffected checks that range evaluation never panics and that a
// version listed explicitly is always affected.
func FuzzAffected(f *testing.F) {
	f.Add(EcosystemNPM, "1.2.3", "0", "1.4.0", "1.3.0", false)
	f.Add(EcosystemPyPI, "1.0rc1", "1.0a1", "1.0", "1.0.post1", true)
	f.Add(EcosystemNPM, "x", "garbage", "", "", false)
	f.Fuzz(func(t *testing.T, eco, listed, introduced, fixed, v string, semver bool) {
		typ := RangeEcosystem
		if semver {
			typ = RangeSemVer
		}
		ranges := []meta.Range{{Type: typ, Events: []meta.Event{{Introduced: introduced}, {Fixed: fixed}, {LastAffected: listed}}}}
		_, _ = Affected(eco, nil, ranges, v)
		if ok, _ := Affected(eco, []string{v}, ranges, v); !ok {
			t.Fatalf("listed version %q not affected", v)
		}
	})
}

func checkRecord(t *testing.T, eco string, r meta.MaliciousRecord) {
	t.Helper()
	if r.Ecosystem != eco || r.Name == "" || len(r.ID) < len(MaliciousPrefix) || r.ID[:len(MaliciousPrefix)] != MaliciousPrefix {
		t.Fatalf("bad record %+v", r)
	}
	if !storable(r.Name) || !storable(r.ID) || !storable(r.Summary) {
		t.Fatalf("unstorable record %+v", r)
	}
	if NormalizeName(eco, r.Name) != r.Name {
		t.Fatalf("name %q not normalised", r.Name)
	}
}
