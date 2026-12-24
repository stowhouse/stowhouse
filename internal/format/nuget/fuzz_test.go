package nuget

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzPackage: no bytes make the reader of a .nupkg panic, and what it
// accepts can be stored and served.
func FuzzPackage(f *testing.F) {
	f.Add(pkg{ID: "Fake.Lib", Version: "1.0.0-beta+b", License: "MIT", Dependencies: []string{"A 1.0"}}.Nupkg(f))
	f.Add([]byte("PK\x05\x06" + strings.Repeat("\x00", 18)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := readPushed(bytes.NewReader(b), int64(len(b))); err == nil {
			checkManifest(t, m)
		}
	})
}

func FuzzNuspec(f *testing.F) {
	f.Add(pkg{ID: "Fake.Lib", Version: "1.0", License: "MIT", Dependencies: []string{"A 1.0"}}.Nuspec())
	f.Add([]byte("\xff\xfe<\x00p\x00"))
	f.Add([]byte(`<?xml version="1.0" encoding="iso-8859-1"?><package><metadata><id>a</id><version>1</version><authors>` + "\xe9" + `</authors></metadata></package>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := parseNuspec(b); err == nil {
			checkManifest(t, m)
		}
	})
}

func checkManifest(t *testing.T, m *manifest) {
	t.Helper()
	if !validID(m.id) || NormalizeID(m.id) != m.id || NormalizeVersion(m.parsed.String()) != m.parsed.String() {
		t.Fatalf("identity %q %q is not canonical", m.id, m.parsed.String())
	}
	if !HostedFilePath(m.id, m.parsed.String(), HostedPackagePath(m.id, m.parsed.String())) {
		t.Fatalf("%q %q has no path", m.id, m.parsed.String())
	}
	b, err := storedMetadata(m)
	if err != nil || !utf8.Valid(b) || bytes.Contains(b, []byte(`\u0000`)) {
		t.Fatalf("metadata %q: %v", b, err)
	}
	var s storedPackage
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if rel, err := newRelease(m.id, s.entry); err != nil || rel.key != m.parsed.String() {
		t.Fatalf("the stored metadata is of another version: %v", err)
	}
}

// FuzzRegistration: whatever an upstream answers, what is served from it
// reads back as the same versions, with no URL but stowhouse's own for
// what a client fetches.
func FuzzRegistration(f *testing.F) {
	f.Add([]byte(`{"items":[{"@id":"p","lower":"1.0.0","upper":"2.0.0","items":[{"packageContent":"https://x/a","catalogEntry":{"@id":"https://x/c","id":"fake.lib","version":"1.0","published":"1900-01-01T00:00:00+00:00","tags":"a b","dependencyGroups":[{"dependencies":[{"id":"a","range":"[1.0, )"}]}]}}]}]}`))
	f.Add([]byte(`{"items":[{"items":[{"catalogEntry":{"id":"FAKE.LIB","version":"1.0.0-A","listed":false,"licenseUrl":"https://licenses.nuget.org/MIT","deprecation":7,"vulnerabilities":{}}}]}]}`))
	const id = "fake.lib"
	f.Fuzz(func(t *testing.T, b []byte) {
		pages, err := parseIndex(bytes.NewReader(b))
		if err != nil {
			return
		}
		var rels []*release
		for _, p := range pages {
			if !p.inlined() {
				continue
			}
			part, err := parseItems(id, p.Items, &skipped{})
			if err != nil {
				return
			}
			rels = append(rels, part...)
		}
		rels = merge(rels)
		out, err := urls{"https://stow.example/r/"}.renderIndex(id, rels)
		if err != nil {
			t.Fatal(err)
		}
		again, err := parseIndex(bytes.NewReader(out))
		if err != nil {
			t.Fatal(err)
		}
		var keys int
		for _, p := range again {
			var skip skipped
			part, err := parseItems(id, p.Items, &skip)
			if err != nil || skip.n != 0 {
				t.Fatalf("the served index does not read back: %v %s", err, skip.first)
			}
			for _, r := range part {
				if r.key != rels[keys].key || r.listed != rels[keys].listed || !strings.HasPrefix(r.content, "https://stow.example/r/") || !strings.HasPrefix(r.catalogURL, "https://stow.example/r/") {
					t.Fatalf("version %d reads back as %+v", keys, r)
				}
				keys++
			}
		}
		if keys != len(rels) {
			t.Fatalf("%d versions served, %d read", keys, len(rels))
		}
		_, _, _ = Format{}.Describe(registrationKey+id, func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	})
}
