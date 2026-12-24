package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
)

// sampleBundle returns a signed bundle of every kind and its source.
func sampleBundle(t testing.TB) ([]byte, *source) {
	t.Helper()
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.IncludeConfig, opts.IncludeCache, opts.IncludeOSV = true, true, true
	b, _ := s.export(opts)
	return b, s
}

// index returns the position of the first entry whose name matches re.
func index(t *testing.T, es []entry, re string) int {
	t.Helper()
	r := regexp.MustCompile(re)
	for i, e := range es {
		if r.MatchString(e.hdr.Name) {
			return i
		}
	}
	t.Fatalf("no entry matches %s", re)
	return -1
}

// TestVerifyRefusesTamper is ADR 0039's tamper list: a byte changed in a
// blob, a part, the manifest or the signature, and a missing, extra,
// duplicate or reordered entry, each refused. Verify writes nothing, so
// each is refused before any write.
func TestVerifyRefusesTamper(t *testing.T) {
	good, s := sampleBundle(t)
	if _, err := s.verify(good); err != nil {
		t.Fatalf("untampered bundle: %v", err)
	}
	flip := func(re string) func([]entry) []entry {
		return func(es []entry) []entry {
			i := index(t, es, re)
			es[i].data = slices.Clone(es[i].data)
			es[i].data[len(es[i].data)/2] ^= 0x01
			return es
		}
	}
	drop := func(re string) func([]entry) []entry {
		return func(es []entry) []entry { i := index(t, es, re); return slices.Delete(es, i, i+1) }
	}
	dup := func(re string) func([]entry) []entry {
		return func(es []entry) []entry { i := index(t, es, re); return slices.Insert(es, i, es[i]) }
	}
	swap := func(a, b string) func([]entry) []entry {
		return func(es []entry) []entry {
			i, j := index(t, es, a), index(t, es, b)
			es[i], es[j] = es[j], es[i]
			return es
		}
	}
	extra := func(at, name string) func([]entry) []entry {
		return func(es []entry) []entry {
			i := index(t, es, at)
			e := es[i]
			e.hdr.Name, e.data = name, []byte("extra")
			return slices.Insert(es, i, e)
		}
	}
	cases := map[string]func([]entry) []entry{
		"blob byte":            flip(`^blobs/`),
		"part byte":            flip(`^records/hosted_version/`),
		"manifest byte":        flip(`^bundle\.json$`),
		"signature byte":       flip(`^bundle\.sig$`),
		"missing blob":         drop(`^blobs/`),
		"missing part":         drop(`^records/hosted_dist_tag/`),
		"missing manifest":     drop(`^bundle\.json$`),
		"missing signature":    drop(`^bundle\.sig$`),
		"missing magic":        drop(`^stowhouse-bundle$`),
		"extra entry":          extra(`^bundle\.json$`, "notes.txt"),
		"extra after sig":      func(es []entry) []entry { e := es[0]; e.hdr.Name = "late"; return append(es, e) },
		"extra blob":           extra(`^bundle\.json$`, BlobPath(blob.Sum([]byte("extra")))),
		"extra part":           extra(`^records/oci_tag/`, PartPath(record.KindOCITag, 2)),
		"duplicate blob":       dup(`^blobs/`),
		"duplicate part":       dup(`^records/oci_tag/`),
		"duplicate manifest":   dup(`^bundle\.json$`),
		"reordered kinds":      swap(`^records/runtime_rule/`, `^records/attestation/`),
		"blob before records":  swap(`^records/osv_feed/`, `^blobs/`),
		"manifest before blob": swap(`^bundle\.json$`, `^blobs/`),
		"sig before manifest":  swap(`^bundle\.json$`, `^bundle\.sig$`),
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			es := tamper(readEntries(t, good))
			b := writeEntries(t, es)
			if bytes.Equal(b, good) {
				t.Fatal("tampering changed nothing")
			}
			if _, err := s.verify(b); !errors.Is(err, ErrInvalid) {
				t.Errorf("tampered bundle: %v", err)
			}
		})
	}
}

// TestVerifyReorderedBlobs swaps the first and last blob explicitly.
func TestVerifyReorderedBlobs(t *testing.T) {
	good, s := sampleBundle(t)
	es := readEntries(t, good)
	first, last := -1, -1
	for i, e := range es {
		if strings.HasPrefix(e.hdr.Name, blobsDir) {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	es[first], es[last] = es[last], es[first]
	if _, err := s.verify(writeEntries(t, es)); err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Errorf("reordered blobs: %v", err)
	}
}

// TestVerifySignatures checks section 3's key rules: any signature
// verifying under any trusted key accepts; a list allows rotation; an
// unsigned bundle needs AllowUnsigned; failing signatures are refused even
// with it.
func TestVerifySignatures(t *testing.T) {
	s := newSource(t)
	s.seed()
	oldPub, oldKey := newKey(t)
	opts := s.opts()
	opts.Signers = []ed25519.PrivateKey{oldKey, s.key}
	b, rep := s.export(opts)
	if !slices.Equal(rep.KeyIDs, []string{KeyID(oldPub), KeyID(s.pub)}) {
		t.Errorf("key ids %v", rep.KeyIDs)
	}
	// The first signature, in the bundle's order, that verifies names
	// the key.
	for name, tc := range map[string]struct {
		keys []ed25519.PublicKey
		want ed25519.PublicKey
	}{"old": {[]ed25519.PublicKey{oldPub}, oldPub}, "new": {[]ed25519.PublicKey{s.pub}, s.pub}, "both": {[]ed25519.PublicKey{s.pub, oldPub}, oldPub}} {
		vr, err := Verify(t.Context(), bytes.NewReader(b), VerifyOptions{TrustedKeys: tc.keys})
		if err != nil || vr.KeyID != KeyID(tc.want) {
			t.Errorf("trusting %s: key %v, %v", name, vr.KeyID, err)
		}
	}
	otherPub, _ := newKey(t)
	for name, o := range map[string]VerifyOptions{
		"untrusted":                 {TrustedKeys: []ed25519.PublicKey{otherPub}},
		"no keys":                   {},
		"untrusted, allow unsigned": {TrustedKeys: []ed25519.PublicKey{otherPub}, AllowUnsigned: true},
	} {
		if _, err := Verify(t.Context(), bytes.NewReader(b), o); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnsigned) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestVerifyReport checks the report's manifest and signature bytes.
func TestVerifyReport(t *testing.T) {
	b, s := sampleBundle(t)
	vr, err := s.verify(b)
	if err != nil {
		t.Fatal(err)
	}
	es := readEntries(t, b)
	if !bytes.Equal(vr.ManifestBytes, es[len(es)-2].data) || !bytes.Equal(vr.SignatureBytes, es[len(es)-1].data) {
		t.Error("report bytes are not the entries'")
	}
}

// reseal recomputes the manifest of es from its parts and blobs and signs
// it, so a test can reach checks the manifest comparison would otherwise
// pre-empt.
func reseal(t *testing.T, es []entry, key ed25519.PrivateKey) []entry {
	t.Helper()
	var m Manifest
	mi := index(t, es, `^bundle\.json$`)
	if err := jsonUnmarshal(es[mi].data, &m); err != nil {
		t.Fatal(err)
	}
	m.Records = []Part{}
	list := newBlobList()
	for _, e := range es {
		switch {
		case strings.HasPrefix(e.hdr.Name, recordsDir):
			kind, _, _ := parsePartPath(e.hdr.Name)
			k, _, _ := record.LookupKind(kind)
			sum := sha256.Sum256(e.data)
			m.Records = append(m.Records, Part{Kind: kind, V: k.V, Path: e.hdr.Name, Count: int64(bytes.Count(e.data, []byte("\n"))),
				Size: int64(len(e.data)), SHA256: hex.EncodeToString(sum[:])})
		case strings.HasPrefix(e.hdr.Name, blobsDir):
			d, _ := blob.ParseHex(strings.TrimPrefix(e.hdr.Name, blobsDir))
			list.add(d, int64(len(e.data)))
		}
	}
	m.Blobs = list.blobs()
	mb, err := encodeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sign(mb, []ed25519.PrivateKey{key})
	if err != nil {
		t.Fatal(err)
	}
	es[mi].data = mb
	es[index(t, es, `^bundle\.sig$`)].data = sig
	return es
}

// TestVerifyRefusals reaches each of Verify's other refusals with a bundle
// that is otherwise consistent.
func TestVerifyRefusals(t *testing.T) {
	good, s := sampleBundle(t)
	setPart := func(re string, f func([]byte) []byte) func([]entry) []entry {
		return func(es []entry) []entry {
			i := index(t, es, re)
			es[i].data = f(slices.Clone(es[i].data))
			return reseal(t, es, s.key)
		}
	}
	lines := func(b []byte) [][]byte { return bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) }
	join := func(ls [][]byte) []byte { return append(bytes.Join(ls, []byte("\n")), '\n') }
	cases := map[string]struct {
		tamper func([]entry) []entry
		want   string
	}{
		"not a tar":       {func([]entry) []entry { return nil }, "ends before its manifest"},
		"wrong magic":     {func(es []entry) []entry { es[0].data = []byte("stowhouse-bundle 2\n"); return es }, "not a bundle of format version"},
		"long magic":      {func(es []entry) []entry { es[0].data = []byte("stowhouse-bundle 1\nxx"); return es }, "not a stowhouse bundle"},
		"first not magic": {func(es []entry) []entry { return es[1:] }, "not a stowhouse bundle"},
		"symlink": {func(es []entry) []entry {
			es[1].hdr.Typeflag, es[1].hdr.Linkname, es[1].data = tar.TypeSymlink, "/etc/passwd", nil
			return es
		}, "not a regular file"},
		"mode":         {func(es []entry) []entry { es[1].hdr.Mode = 0o755; return es }, "mode 0644"},
		"owner":        {func(es []entry) []entry { es[1].hdr.Uname = "root"; return es }, "mode 0644"},
		"mtime":        {func(es []entry) []entry { es[1].hdr.ModTime = es[1].hdr.ModTime.Add(time.Second); return es }, "modification time"},
		"part name":    {func(es []entry) []entry { es[1].hdr.Name = "records/runtime_rule/1.ndjson"; return es }, "records/<kind>/<NNNNNN>"},
		"part dir":     {func(es []entry) []entry { es[1].hdr.Name = "records/x.ndjson"; return es }, "records/<kind>/<NNNNNN>"},
		"part suffix":  {func(es []entry) []entry { es[1].hdr.Name = "records/runtime_rule/000001.json"; return es }, "records/<kind>/<NNNNNN>"},
		"part zero":    {func(es []entry) []entry { es[1].hdr.Name = "records/runtime_rule/000000.ndjson"; return es }, "records/<kind>/<NNNNNN>"},
		"unknown kind": {func(es []entry) []entry { es[1].hdr.Name = "records/robot_token/000001.ndjson"; return es }, "unknown kind"},
		"part gap":     {func(es []entry) []entry { es[1].hdr.Name = PartPath(record.KindRuntimeRule, 2); return es }, "out of order"},
		"empty part":   {setPart(`^records/runtime_rule/`, func([]byte) []byte { return nil }), "empty"},
		"no newline":   {setPart(`^records/runtime_rule/`, func(b []byte) []byte { return bytes.TrimSuffix(b, []byte("\n")) }), "newline"},
		"bad line":     {setPart(`^records/runtime_rule/`, func([]byte) []byte { return []byte("{}\n") }), "line 1"},
		"blank line":   {setPart(`^records/hosted_version/`, func(b []byte) []byte { return append([]byte("\n"), b...) }), "line 1"},
		"delete op":    {setPart(`^records/runtime_rule/`, func(b []byte) []byte { return bytes.Replace(b, []byte(`"op":"put"`), []byte(`"op":"delete"`), 1) }), "delete"},
		"kind mismatch": {func(es []entry) []entry {
			es[index(t, es, `^records/runtime_rule/`)].hdr.Name = PartPath(record.KindRuntimeRepository, 1)
			return es
		}, "a runtime_rule record in a runtime_repository part"},
		"wrong kind in part": {func(es []entry) []entry {
			i, j := index(t, es, `^records/federation_rule/`), index(t, es, `^records/runtime_repository/`)
			es[j].data = slices.Concat(es[j].data, es[i].data)
			return reseal(t, es, s.key)
		}, "a federation_rule record in a runtime_repository part"},
		"key order": {setPart(`^records/hosted_version/`, func(b []byte) []byte { ls := lines(b); slices.Reverse(ls); return join(ls) }), "does not sort after"},
		"duplicate key": {setPart(`^records/hosted_version/`, func(b []byte) []byte {
			ls := lines(b)
			return join(append(ls, ls[len(ls)-1]))
		}), "does not sort after"},
		"manifest order": {setPart(`^records/oci_manifest/`, func(b []byte) []byte { ls := lines(b); slices.Reverse(ls); return join(ls) }), "which it lists"},
		"manifest twice": {setPart(`^records/oci_manifest/`, func(b []byte) []byte { ls := lines(b); return join(append(ls, ls[0])) }), "appears twice"},
		"osv incomplete": {setPart(`^records/osv_feed/`, func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"total":2`), []byte(`"total":3`), 1)
		}), "ends at part 1 of 1 with 2 of 3"},
		"blob name": {func(es []entry) []entry { es[index(t, es, `^blobs/`)].hdr.Name = "blobs/sha256/XYZ"; return es }, "blobs/sha256/<64"},
		"unreferenced blob": {func(es []entry) []entry {
			return reseal(t, insertBlob(es, blobEntry(es[1], "not referenced")), s.key)
		}, "not referenced"},
		"blob content": {func(es []entry) []entry {
			i := index(t, es, `^blobs/`)
			es[i].data = slices.Clone(es[i].data)
			es[i].data[0] ^= 1
			return es
		}, "hashing to"},
		"missing blob": {func(es []entry) []entry {
			i := index(t, es, `^blobs/`)
			return reseal(t, slices.Delete(es, i, i+1), s.key)
		}, "missing from the bundle"},
		"manifest json":  {func(es []entry) []entry { es[index(t, es, `^bundle\.json$`)].data = []byte("{"); return es }, "manifest"},
		"manifest parts": {setPart(`^records/oci_tag/`, func(b []byte) []byte { return b }), ""},
		"manifest created": {func(es []entry) []entry {
			return setManifest(t, es, s.key, func(m *Manifest) { m.CreatedAt = m.CreatedAt.Add(time.Hour) })
		}, "created_at"},
		"manifest blobs":   {func(es []entry) []entry { return setManifest(t, es, s.key, func(m *Manifest) { m.Blobs.Count++ }) }, "blob list"},
		"manifest records": {func(es []entry) []entry { return setManifest(t, es, s.key, func(m *Manifest) { m.Records[0].Count++ }) }, "record parts"},
		"signature json":   {func(es []entry) []entry { es[index(t, es, `^bundle\.sig$`)].data = []byte("[]"); return es }, "signatures"},
		"missing sbom document": {func(es []entry) []entry {
			i := index(t, es, `^blobs/sha256/`+blob.Sum([]byte(`{"bomFormat":"CycloneDX"}`)).Hex()+`$`)
			return reseal(t, slices.Delete(es, i, i+1), s.key)
		}, "missing from the bundle"},
		"tag without manifest": {setPart(`^records/oci_tag/`, func(b []byte) []byte {
			return regexp.MustCompile(`"digest":"sha256:[0-9a-f]{64}"`).ReplaceAll(b, []byte(`"digest":"`+blob.Sum([]byte("no manifest")).String()+`"`))
		}), "which the bundle does not carry"},
		"blob ref without link": {func(es []entry) []entry {
			i := index(t, es, `^records/oci_blob_link/`)
			return reseal(t, slices.Delete(es, i, i+1), s.key)
		}, "which no oci_blob_link"},
		"manifest not canonical": {func(es []entry) []entry {
			i := index(t, es, `^bundle\.json$`)
			es[i].data = bytes.Replace(es[i].data, []byte("{\n  "), []byte("{\n   "), 1)
			es[index(t, es, `^bundle\.sig$`)].data, _ = sign(es[i].data, []ed25519.PrivateKey{s.key})
			return es
		}, "canonical"},
		"manifest duplicate key": {func(es []entry) []entry {
			i := index(t, es, `^bundle\.json$`)
			es[i].data = bytes.Replace(es[i].data, []byte("{\n  "), []byte("{\n  \"bundle_id\": \"other\",\n  "), 1)
			es[index(t, es, `^bundle\.sig$`)].data, _ = sign(es[i].data, []ed25519.PrivateKey{s.key})
			return es
		}, "manifest"},
		"pax comment": {func(es []entry) []entry {
			es[1].hdr.PAXRecords, es[1].hdr.Format = map[string]string{"comment": "rides along"}, tar.FormatPAX
			return es
		}, `PAX record "comment"`},
		"big manifest": {func(es []entry) []entry {
			es[index(t, es, `^bundle\.json$`)].data = make([]byte, MaxManifest+1)
			return es
		}, "over its bound"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			es := tc.tamper(readEntries(t, good))
			_, err := s.verify(writeEntries(t, es))
			if tc.want == "" {
				if err != nil {
					t.Errorf("resealed bundle: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// insertBlob inserts a blob entry at its place in digest order.
func insertBlob(es []entry, b entry) []entry {
	for i, e := range es {
		if (strings.HasPrefix(e.hdr.Name, blobsDir) && e.hdr.Name > b.hdr.Name) || e.hdr.Name == ManifestEntry {
			return slices.Insert(es, i, b)
		}
	}
	return append(es, b)
}

// blobEntry returns an entry holding content under its digest, with like's
// header fields.
func blobEntry(like entry, content string) entry {
	like.hdr.Name, like.data = BlobPath(blob.Sum([]byte(content))), []byte(content)
	return like
}

// setManifest rewrites and re-signs the manifest.
func setManifest(t *testing.T, es []entry, key ed25519.PrivateKey, f func(*Manifest)) []entry {
	t.Helper()
	i := index(t, es, `^bundle\.json$`)
	var m Manifest
	if err := jsonUnmarshal(es[i].data, &m); err != nil {
		t.Fatal(err)
	}
	f(&m)
	mb, err := encodeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sign(mb, []ed25519.PrivateKey{key})
	if err != nil {
		t.Fatal(err)
	}
	es[i].data = mb
	es[index(t, es, `^bundle\.sig$`)].data = sig
	return es
}

// TestVerifyCanceled checks that a canceled context stops the walk.
func TestVerifyCanceled(t *testing.T) {
	good, s := sampleBundle(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Verify(ctx, bytes.NewReader(good), VerifyOptions{TrustedKeys: []ed25519.PublicKey{s.pub}}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled verify: %v", err)
	}
	if _, err := (ctxReader{ctx: ctx, r: bytes.NewReader(nil)}).Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled read: %v", err)
	}
}

// TestVerifyTruncated checks that a bundle cut short anywhere is refused.
func TestVerifyTruncated(t *testing.T) {
	good, s := sampleBundle(t)
	for _, n := range []int{0, 100, 1024, len(good) / 2, len(good) - 1536} {
		if _, err := s.verify(good[:n]); !errors.Is(err, ErrInvalid) {
			t.Errorf("bundle cut at %d of %d: %v", n, len(good), err)
		}
	}
}

// TestVerifyRefusesTrailingData checks that nothing but zero padding may
// follow the tar archive's end: a second archive appended to a signed
// bundle is refused, on any reader.
func TestVerifyRefusesTrailingData(t *testing.T) {
	good, s := sampleBundle(t)
	extra := writeEntries(t, []entry{{hdr: tar.Header{Name: "blobs/evil", Mode: 0o644, Typeflag: tar.TypeReg}, data: []byte("evil")}})
	for name, b := range map[string][]byte{
		"second tar": slices.Concat(good, extra),
		"one byte":   slices.Concat(good, []byte{1}),
		"late byte":  slices.Concat(good, make([]byte, 100<<10), []byte{1}),
	} {
		if _, err := s.verify(b); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "follows the end") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.verify(slices.Concat(good, make([]byte, 10240))); err != nil {
		t.Errorf("zero padding: %v", err)
	}
	if _, err := s.verify(slices.Concat(good, make([]byte, maxTrailer-1024))); err != nil {
		t.Errorf("padding just under the bound: %v", err)
	}
	if _, err := s.verify(slices.Concat(good, make([]byte, maxTrailer+1))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "padding") {
		t.Errorf("padding over the bound: %v", err)
	}
	r := io.MultiReader(bytes.NewReader(good), iotest.ErrReader(errInjected))
	if _, err := Verify(t.Context(), r, VerifyOptions{TrustedKeys: []ed25519.PublicKey{s.pub}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("reader failing after the end: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v := &verifier{raw: bytes.NewReader(nil)}
	if err := v.drainTrailer(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled drain: %v", err)
	}
}

// paxHeader returns a raw PAX extended header block holding recs, which
// archive/tar's writer refuses to produce for GNU.sparse records.
func paxHeader(t *testing.T, recs ...string) []byte {
	t.Helper()
	var body []byte
	for _, r := range recs {
		n := len(r) + 3
		for len(fmt.Sprintf("%d %s\n", n, r)) != n {
			n++
		}
		body = fmt.Appendf(body, "%d %s\n", n, r)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "pax", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	b[156] = tar.TypeXHeader
	copy(b[148:156], "        ")
	sum := 0
	for _, c := range b[:512] {
		sum += int(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// TestVerifyRefusesPAXRecords checks that only the path, size and mtime
// PAX records pass: GNU sparse entries (which expand to far more than
// their stored bytes) and vendor records are refused.
func TestVerifyRefusesPAXRecords(t *testing.T) {
	good, s := sampleBundle(t)
	for name, recs := range map[string][]string{
		"sparse 0.1":  {"GNU.sparse.size=1000000000", "GNU.sparse.numblocks=1", "GNU.sparse.map=0,1"},
		"sparse name": {"GNU.sparse.name=stowhouse-bundle"},
		"xattr":       {"SCHILY.xattr.user.x=y"},
	} {
		b := slices.Concat(paxHeader(t, recs...), good)
		if _, err := s.verify(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The records archive/tar itself writes are accepted.
	es := readEntries(t, good)
	es[0].hdr.PAXRecords = map[string]string{"mtime": fmt.Sprintf("%d.%09d", es[0].hdr.ModTime.Unix(), es[0].hdr.ModTime.Nanosecond())}
	es[0].hdr.Format = tar.FormatPAX
	if _, err := s.verify(writeEntries(t, es)); err != nil {
		t.Errorf("allowed pax record: %v", err)
	}
	h := tar.Header{Typeflag: tar.TypeReg, Mode: 0o644, Format: tar.FormatGNU}
	if err := (&verifier{}).checkHeader(&h); err == nil || !strings.Contains(err.Error(), "GNU") {
		t.Errorf("gnu header: %v", err)
	}
}

// TestVerifyOneBadOneGoodSignature documents that a bundle carrying one
// signature that fails and one by a trusted key that verifies is accepted:
// the trusted signature is what counts, and an extra signature (a retired
// key's, or noise) does not invalidate it (ADR 0039 section 4).
func TestVerifyOneBadOneGoodSignature(t *testing.T) {
	good, s := sampleBundle(t)
	otherPub, otherKey := newKey(t)
	es := readEntries(t, good)
	mi := index(t, es, `^bundle\.json$`)
	sb, err := sign(es[mi].data, []ed25519.PrivateKey{otherKey, s.key})
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := ParseSignatures(sb)
	if err != nil {
		t.Fatal(err)
	}
	sigs.Signatures[0].Sig[0] ^= 1
	es[mi+1].data, _ = jsonMarshalIndent(sigs)
	vr, err := Verify(t.Context(), bytes.NewReader(writeEntries(t, es)), VerifyOptions{TrustedKeys: []ed25519.PublicKey{otherPub, s.pub}})
	if err != nil || vr.KeyID != KeyID(s.pub) {
		t.Errorf("one bad, one good: %+v, %v", vr, err)
	}
	if _, err := Verify(t.Context(), bytes.NewReader(writeEntries(t, es)), VerifyOptions{TrustedKeys: []ed25519.PublicKey{otherPub}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("only the bad signature trusted: %v", err)
	}
}

// TestVerifyMemoryBounds checks that what Verify holds before the
// signature check is bounded and an over-bound bundle refused.
func TestVerifyMemoryBounds(t *testing.T) {
	good, s := sampleBundle(t)
	for name, tc := range map[string]struct {
		l    verifyLimits
		want string
	}{
		"digests": {verifyLimits{digests: 1, oci: MaxOCIEntries, parts: MaxRecordParts}, "reference more than 1 blobs"},
		"oci":     {verifyLimits{digests: MaxReferencedDigests, oci: 1, parts: MaxRecordParts}, "more than 1 OCI"},
		"parts":   {verifyLimits{digests: MaxReferencedDigests, oci: MaxOCIEntries, parts: 1}, "more than 1 record parts"},
	} {
		_, err := Verify(t.Context(), bytes.NewReader(good), VerifyOptions{TrustedKeys: []ed25519.PublicKey{s.pub}, limits: &tc.l})
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
