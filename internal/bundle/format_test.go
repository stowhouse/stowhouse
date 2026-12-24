package bundle

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
)

// TestEveryTableCarriedOrListed is ADR 0039's schema test: every table the
// migrations create is carried by a record kind (as its table or
// a nested one) or listed in NeverCarried with a reason, and every name in
// either list is a table.
func TestEveryTableCarriedOrListed(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "meta", "migrations", "postgres", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("migrations: %v", err)
	}
	create := regexp.MustCompile(`(?i)CREATE TABLE (?:IF NOT EXISTS )?(\w+)`)
	tables := map[string]bool{"schema_migrations": true} // created by the migrator itself
	for _, f := range files {
		for _, m := range create.FindAllStringSubmatch(string(mustRead(t, f)), -1) {
			tables[m[1]] = true
		}
	}
	carried := map[string]string{}
	for _, k := range record.Kinds {
		for _, tbl := range append([]string{k.Table}, k.Nested...) {
			carried[tbl] = k.Name
		}
	}
	for tbl := range tables {
		_, c := carried[tbl]
		reason, n := NeverCarried[tbl]
		switch {
		case c && n:
			t.Errorf("table %s is both carried and listed as never carried", tbl)
		case !c && !n:
			t.Errorf("table %s is neither carried by a record kind nor listed in NeverCarried: add a kind or a reason", tbl)
		case n && strings.TrimSpace(reason) == "":
			t.Errorf("table %s is never carried without a reason", tbl)
		}
	}
	for tbl := range carried {
		if !tables[tbl] {
			t.Errorf("record kind %s carries table %s, which no migration creates", carried[tbl], tbl)
		}
	}
	for tbl := range NeverCarried {
		if !tables[tbl] {
			t.Errorf("NeverCarried lists %s, which no migration creates", tbl)
		}
	}
}

func TestPartAndBlobPaths(t *testing.T) {
	if got := PartPath("hosted_file", 12); got != "records/hosted_file/000012.ndjson" {
		t.Errorf("part path %s", got)
	}
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"records/hosted_file/000012.ndjson", true},
		{"records/hosted_file/12.ndjson", false},
		{"records/hosted_file/0000a2.ndjson", false},
		{"records/hosted_file/-00001.ndjson", false},
		{"records/hosted_file/000001.ndjson/x", false},
		{"blobs/hosted_file/000001.ndjson", false},
	} {
		if _, _, ok := parsePartPath(tc.name); ok != tc.ok {
			t.Errorf("%s: ok %t", tc.name, ok)
		}
	}
}

func TestParseManifest(t *testing.T) {
	good := Manifest{Format: FormatName, FormatVersion: FormatVersion, BundleID: "id", CreatedAt: t0, Records: []Part{
		{Kind: record.KindHostedFile, V: 1, Path: PartPath(record.KindHostedFile, 1), Count: 1, Size: 2, SHA256: "x"}}}
	b, err := encodeManifest(good)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := ParseManifest(b); err != nil || m.BundleID != "id" {
		t.Fatalf("good manifest: %+v %v", m, err)
	}
	for name, f := range map[string]func(m *Manifest){
		"format":         func(m *Manifest) { m.Format = "tarball" },
		"version":        func(m *Manifest) { m.FormatVersion = 2 },
		"id":             func(m *Manifest) { m.BundleID = "" },
		"blob count":     func(m *Manifest) { m.Blobs.Count = -1 },
		"unknown kind":   func(m *Manifest) { m.Records[0].Kind = "robot_token" },
		"kind version":   func(m *Manifest) { m.Records[0].V = 2 },
		"part path":      func(m *Manifest) { m.Records[0].Path = "records/other/000001.ndjson" },
		"negative count": func(m *Manifest) { m.Records[0].Count = -1 },
	} {
		m := good
		m.Records = slices.Clone(good.Records)
		f(&m)
		b, err := encodeManifest(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseManifest(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{
		"unknown field": []byte(`{"format":"stowhouse-bundle","extra":1}`),
		"trailing":      append(slices.Clone(b), []byte("{}")...),
		"too big":       make([]byte, MaxManifest+1),
	} {
		if _, err := ParseManifest(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeys(t *testing.T) {
	pub, priv := newKey(t)
	pb := MarshalPrivateKey(t, priv)
	got, err := ParsePrivateKey(pb)
	if err != nil || !got.Equal(priv) {
		t.Fatalf("private key round trip: %v", err)
	}
	gp, err := ParsePublicKey(MarshalPublicKey(pub))
	if err != nil || !gp.Equal(pub) || KeyID(gp) != KeyID(pub) || len(KeyID(pub)) != 64 {
		t.Fatalf("public key round trip: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, _ := x509.MarshalPKCS8PrivateKey(ec)
	ecPub, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	pemOf := func(typ string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}) }
	for name, b := range map[string][]byte{
		"not pem":     []byte("key"),
		"wrong type":  pemOf("EC PRIVATE KEY", ecPriv),
		"bad pkcs8":   pemOf("PRIVATE KEY", []byte("junk")),
		"ecdsa":       pemOf("PRIVATE KEY", ecPriv),
		"two blocks":  append(slices.Clone(pb), pb...),
		"public type": MarshalPublicKey(pub),
	} {
		if _, err := ParsePrivateKey(b); err == nil {
			t.Errorf("private %s: accepted", name)
		} else if strings.Contains(err.Error(), string(pb)) {
			t.Errorf("private %s: error holds key material", name)
		}
	}
	for name, b := range map[string][]byte{
		"not pem":    []byte("key"),
		"wrong type": pb,
		"bad pkix":   pemOf("PUBLIC KEY", []byte("junk")),
		"ecdsa":      pemOf("PUBLIC KEY", ecPub),
	} {
		if _, err := ParsePublicKey(b); err == nil {
			t.Errorf("public %s: accepted", name)
		}
	}
}

func TestParseSignatures(t *testing.T) {
	_, priv := newKey(t)
	good, err := sign([]byte("manifest"), []ed25519.PrivateKey{priv})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := ParseSignatures(good); err != nil || len(s.Signatures) != 1 {
		t.Fatalf("good: %+v %v", s, err)
	}
	empty, _ := sign([]byte("m"), nil)
	if s, err := ParseSignatures(empty); err != nil || len(s.Signatures) != 0 {
		t.Fatalf("empty: %+v %v", s, err)
	}
	id := strings.Repeat("a", 64)
	sig := `"` + strings.Repeat("A", 86) + `=="`
	for name, b := range map[string]string{
		"unknown field": `{"signatures":[],"x":1}`,
		"missing list":  `{}`,
		"trailing":      `{"signatures":[]} {}`,
		"alg":           `{"signatures":[{"alg":"rsa","key_id":"` + id + `","sig":` + sig + `}]}`,
		"key id":        `{"signatures":[{"alg":"ed25519","key_id":"AA","sig":` + sig + `}]}`,
		"upper key id":  `{"signatures":[{"alg":"ed25519","key_id":"` + strings.ToUpper(id) + `","sig":` + sig + `}]}`,
		"short sig":     `{"signatures":[{"alg":"ed25519","key_id":"` + id + `","sig":"AAAA"}]}`,
		"too big":       strings.Repeat(" ", MaxSignatures+1),
	} {
		if _, err := ParseSignatures([]byte(b)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzVerify feeds arbitrary bytes to the whole reader: the container
// walk (entry names, order, duplicates, types, PAX headers, sizes), the
// manifest, the signature file and every record decoder. Verify must never
// panic, and never accept what a trusted key did not sign.
func FuzzVerify(f *testing.F) {
	good, s := sampleBundle(f)
	f.Add(good)
	// An unsigned bundle passes the second Verify: its recorded blob
	// offsets are checked.
	uopts := s.opts()
	uopts.IncludeCache, uopts.Signers, uopts.Unsigned = true, nil, true
	unsigned, _ := s.export(uopts)
	f.Add(unsigned)
	f.Add([]byte{})
	f.Add(magic)
	pub, _, _ := ed25519.GenerateKey(nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := Verify(context.Background(), bytes.NewReader(b), VerifyOptions{TrustedKeys: []ed25519.PublicKey{pub}}); err == nil {
			t.Fatal("accepted a bundle no trusted key signed")
		}
		// With no trusted key, only a bundle with no signature at all can
		// pass, and what passes must be self-consistent.
		// Import reads each blob at the offset Verify recorded: what is
		// recorded must be the blob's bytes.
		type at struct{ off, size int64 }
		offsets := map[blob.Digest]at{}
		vr, err := Verify(context.Background(), bytes.NewReader(b), VerifyOptions{AllowUnsigned: true,
			onBlob: func(d blob.Digest, off, size int64) error {
				offsets[d] = at{off, size}
				return nil
			}})
		if err != nil {
			return
		}
		for d, a := range offsets {
			if a.off < 0 || a.size < 0 || a.off+a.size > int64(len(b)) || blob.Sum(b[a.off:a.off+a.size]) != d {
				t.Fatalf("blob %s recorded at %d+%d, which does not hold it", d, a.off, a.size)
			}
		}
		sigs, perr := ParseSignatures(vr.SignatureBytes)
		if !vr.Unsigned || vr.KeyID != "" || perr != nil || len(sigs.Signatures) != 0 {
			t.Fatalf("accepted unsigned with signatures: %+v", vr)
		}
		var n, c int64
		for _, p := range vr.Manifest.Records {
			n += p.Count
		}
		for _, k := range vr.Counts {
			c += k
		}
		if m, err := ParseManifest(vr.ManifestBytes); err != nil || n != c || m.BundleID != vr.Manifest.BundleID {
			t.Fatalf("accepted an inconsistent bundle: %d records in the manifest, %d counted, %v", n, c, err)
		}
	})
}

// FuzzParseManifest feeds arbitrary bytes to the manifest parser.
func FuzzParseManifest(f *testing.F) {
	b, _ := encodeManifest(Manifest{Format: FormatName, FormatVersion: 1, BundleID: "x", CreatedAt: t0,
		Records: []Part{{Kind: record.KindOCITag, V: 1, Path: PartPath(record.KindOCITag, 1)}}})
	f.Add(b)
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = ParseManifest(b) })
}

// FuzzParseSignatures feeds arbitrary bytes to the signature file parser
// and checks nothing it accepts verifies an unrelated manifest.
func FuzzParseSignatures(f *testing.F) {
	_, priv, _ := ed25519.GenerateKey(nil)
	b, _ := sign([]byte("manifest"), []ed25519.PrivateKey{priv})
	f.Add(b)
	pub, _, _ := ed25519.GenerateKey(nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseSignatures(b)
		if err != nil {
			return
		}
		if _, err := checkSignatures([]byte("manifest"), s, []ed25519.PublicKey{pub}); err == nil {
			t.Fatal("a parsed signature verified under an unrelated key")
		}
	})
}
