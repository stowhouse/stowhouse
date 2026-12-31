package record

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var t0 = time.Date(2026, 11, 27, 10, 0, 0, 123456000, time.UTC)

func dg(s string) blob.Digest { return blob.Sum([]byte(s)) }

func hexN(n int) string { return strings.Repeat("ab", n) }

// samples returns a valid record of every kind, built from store rows.
func samples() []Record {
	hf := meta.HostedFile{Repo: "npm", Path: "pkg/-/pkg-1.0.0.tgz", Name: "pkg", Version: "1.0.0", Digest: dg("tgz"), Size: 3,
		ContentType: "application/octet-stream", SHA1: bytes.Repeat([]byte{1}, 20), SHA512: bytes.Repeat([]byte{2}, 64), CreatedAt: t0, CreatedBy: "alice"}
	gen := hf
	gen.Repo, gen.Path, gen.Name, gen.Version, gen.SHA512 = "files", "a/b.txt", "a/b.txt", "", nil
	gen.Properties = meta.Properties{"env": "ci"}
	return []Record{
		FromRuntimeRule(meta.RuntimeRule{Name: "young", Spec: []byte(`{"type":"min-age"}`), Version: 7, CreatedBy: "a", CreatedAt: t0, UpdatedBy: "b", UpdatedAt: t0}),
		FromRuntimeRepository(meta.RuntimeRepository{Name: "rt", Spec: []byte(`{"name":"rt"}`), RuleRefs: []string{"a", "b"}, CreatedBy: "a", CreatedAt: t0, UpdatedBy: "b", UpdatedAt: t0}),
		FromFederationRule(meta.FederationRule{Name: "ci", Spec: []byte(`{"issuer":"x"}`), CreatedBy: "a", CreatedAt: t0, UpdatedBy: "b", UpdatedAt: t0}),
		FromAttestation(meta.Attestation{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"},
			ArtifactDigest: "sha512:" + hexN(64), PredicateType: "p", BundleDigest: dg("bundle"), BundleSize: 6, Source: "upload",
			Verified: true, Result: []byte(`{"ok":true}`), TrustedRootID: "root", VerifiedAt: t0, CreatedAt: t0}),
		FromHostedClaim(meta.HostedClaim{Repo: "npm", Name: "pkg", ClaimedAt: t0, ClaimedBy: "alice"}),
		FromHostedVersion(meta.HostedVersion{Repo: "npm", Name: "pkg", Version: "1.0.0", Metadata: []byte(`{"name":"pkg"}`), Deprecated: "old",
			CreatedAt: t0, CreatedBy: "alice", Properties: meta.Properties{"build": "7"}}, []meta.HostedFile{hf}),
		FromHostedFile(gen),
		FromHostedDistTag(meta.HostedDistTag{Repo: "npm", Name: "pkg", Tag: "latest", Version: "1.0.0"}),
		FromOCIBlobLink(meta.OCIBlobLink{Repo: "oci", Name: "app", Digest: dg("layer"), CreatedAt: t0, CreatedBy: "d"}),
		FromOCIManifest(meta.OCIManifest{Repo: "oci", Name: "app", Digest: dg("m"), MediaType: "application/vnd.oci.image.manifest.v1+json",
			ArtifactType: "t", Subject: dg("s"), Annotations: `{"a":"b"}`, Size: 1, CreatedAt: t0, CreatedBy: "d"},
			[]meta.OCIRef{{Kind: meta.OCIRefBlob, Digest: dg("layer")}, {Kind: meta.OCIRefManifest, Digest: dg("child")}}),
		FromOCITag(meta.OCITag{Repo: "oci", Name: "app", Tag: "v1", Digest: dg("m")}),
		FromPromotion("install", meta.Promotion{ID: 42, From: "a", To: "b", Name: "pkg", Version: "1.0.0", Move: true, Replaced: true,
			Files: []meta.PromotedFile{{Path: "p", Digest: dg("tgz"), Size: 3}}, Actor: "promoter", Time: t0}),
		FromDocument(meta.Document{Repo: "proxy", Key: "/pkg", ETag: "\x00\xff", LastModified: "lm", ContentType: "ct", FetchedAt: t0, Digest: dg("doc"), Size: 3}),
		FromArtifact(meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "proxy", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"},
			Filename: "pkg-1.0.0.tgz"}, Digest: dg("tgz"), Size: 3, UpstreamURL: "https://x", CreatedAt: t0}),
		FromFeedState(meta.FeedState{Ecosystem: "npm", ETag: "e", LastModified: "l", LastAttempt: t0, LastSuccess: t0, Records: 2}, 1, 1,
			[]meta.MaliciousRecord{{Ecosystem: "npm", Name: "a", ID: "MAL-1", Modified: t0}, {Ecosystem: "npm", Name: "b", ID: "MAL-2",
				Versions: []string{"1"}, Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}}}}}}),
		// Appended last: tests index the samples above by position.
		FromSBOM(meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"}, ArtifactDigest: dg("tgz"),
			Format: meta.SBOMFormatSPDX, SpecVersion: "2.3", Name: "doc", Tool: "syft", DocumentDigest: dg("sbom"), DocumentSize: 9,
			Components: 2, Source: meta.SBOMSourceUpload, CreatedAt: t0, CreatedBy: "ci"},
			[]meta.SBOMComponent{{Name: "a", Version: "1", PURL: "pkg:npm/a@1", Licences: []string{"MIT"}}, {Name: "b"}}),
	}
}

// TestRoundTripEveryKind encodes and decodes a record of every kind and
// checks the result equals the original and re-encodes to the same bytes.
func TestRoundTripEveryKind(t *testing.T) {
	seen := map[string]bool{}
	for _, rec := range samples() {
		seen[rec.Kind()] = true
		line, err := Encode(rec)
		if err != nil {
			t.Fatalf("%s: encode: %v", rec.Kind(), err)
		}
		if !bytes.HasSuffix(line, []byte("\n")) || bytes.Count(line, []byte("\n")) != 1 {
			t.Errorf("%s: line %q is not one line", rec.Kind(), line)
		}
		l, err := Decode(bytes.TrimSuffix(line, []byte("\n")), OpPut)
		if err != nil {
			t.Fatalf("%s: decode %s: %v", rec.Kind(), line, err)
		}
		if k, _, _ := LookupKind(rec.Kind()); l.Kind != rec.Kind() || l.V != k.V || l.Op != OpPut {
			t.Errorf("%s: envelope %+v", rec.Kind(), l)
		}
		if !reflect.DeepEqual(l.Rec, rec) {
			t.Errorf("%s: decoded\n %+v\nwant %+v", rec.Kind(), l.Rec, rec)
		}
		again, _ := Encode(l.Rec)
		if !bytes.Equal(again, line) {
			t.Errorf("%s: re-encoded differently", rec.Kind())
		}
	}
	for _, k := range Kinds {
		if !seen[k.Name] {
			t.Errorf("no sample of kind %s", k.Name)
		}
	}
}

// TestMetaRoundTrip checks every From/Meta pair keeps the row.
func TestMetaRoundTrip(t *testing.T) {
	rr := meta.RuntimeRule{Name: "r", Spec: []byte(`{}`), CreatedBy: "a", CreatedAt: t0, UpdatedBy: "b", UpdatedAt: t0}
	if got := FromRuntimeRule(rr).Meta(); !reflect.DeepEqual(got, rr) {
		t.Errorf("runtime rule %+v", got)
	}
	repo := meta.RuntimeRepository{Name: "r", Spec: []byte(`{}`), CreatedBy: "a", CreatedAt: t0, UpdatedBy: "b", UpdatedAt: t0}
	if got := FromRuntimeRepository(repo).Meta(); got.RuleRefs == nil || len(got.RuleRefs) != 0 {
		t.Errorf("runtime repository without rule refs: %+v", got)
	}
	p := meta.Promotion{ID: 9, From: "a", To: "b", Name: "n", Version: "v", Actor: "x", Time: t0, Files: []meta.PromotedFile{}}
	got := FromPromotion("i", p).Meta()
	p.ID = 0
	if !reflect.DeepEqual(got, p) {
		t.Errorf("promotion %+v", got)
	}
	f := FromFeedState(meta.FeedState{Ecosystem: "e"}, 1, 1, []meta.MaliciousRecord{{Ecosystem: "e", Name: "n", ID: "i"}})
	if f.Records[0].Versions == nil || f.Records[0].Ranges == nil {
		t.Error("nil versions and ranges are not encoded as empty arrays")
	}
	sb := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "p", Version: "1"}, ArtifactDigest: dg("a"),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: dg("d"), DocumentSize: 1, Components: 2,
		Source: "upload", CreatedAt: t0, CreatedBy: "ci"}
	comps := []meta.SBOMComponent{{Name: "a", Licences: []string{"MIT"}}, {Name: "b"}}
	r := FromSBOM(sb, comps)
	if r.Components[1].Licences == nil {
		t.Error("nil licences are not encoded as an empty array")
	}
	if gotS, gotC := r.Meta(); !reflect.DeepEqual(gotS, sb) || !reflect.DeepEqual(gotC, comps) {
		t.Errorf("sbom %+v %+v", gotS, gotC)
	}
	if !slices.Equal(r.Digests(), []blob.Digest{dg("d")}) {
		t.Errorf("sbom digests %v", r.Digests())
	}
	r.Components[1].Licences = nil
	if err := r.Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("sbom component with null licences: %v", err)
	}
	r = FromSBOM(sb, comps)
	r.Format = "pdf"
	if err := r.Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("sbom with a bad format: %v", err)
	}
	if utc(time.Time{}) != (time.Time{}) {
		t.Error("utc of the zero time is not zero")
	}
}

func TestPromotionKeyOrder(t *testing.T) {
	a := FromPromotion("i", meta.Promotion{ID: 9}).Key()
	b := FromPromotion("i", meta.Promotion{ID: 10}).Key()
	if CompareKeys(a, b) >= 0 {
		t.Errorf("promotion 9's key %v does not sort before 10's %v", a, b)
	}
	if CompareKeys([]string{"a"}, []string{"a", "b"}) >= 0 || CompareKeys([]string{"b"}, []string{"a", "z"}) <= 0 {
		t.Error("CompareKeys")
	}
}

func TestDecodeRefusals(t *testing.T) {
	good, err := Encode(samples()[0])
	if err != nil {
		t.Fatal(err)
	}
	line := string(bytes.TrimSuffix(good, []byte("\n")))
	for name, tc := range map[string]struct {
		line string
		ops  []string
		want string
	}{
		"not json":         {"nope", []string{OpPut}, "invalid"},
		"unknown envelope": {strings.Replace(line, `"op":"put"`, `"op":"put","x":1`, 1), []string{OpPut}, "unknown field"},
		"unknown field":    {strings.Replace(line, `"name":"young"`, `"name":"young","extra":1`, 1), []string{OpPut}, "unknown field"},
		"trailing":         {line + " {}", []string{OpPut}, "trailing"},
		"unknown kind":     {strings.Replace(line, `"kind":"runtime_rule"`, `"kind":"robot_token"`, 1), []string{OpPut}, "unknown kind"},
		"newer version":    {strings.Replace(line, `"v":1`, `"v":2`, 1), []string{OpPut}, "version 2 is not known"},
		"delete refused":   {strings.Replace(line, `"op":"put"`, `"op":"delete"`, 1), []string{OpPut}, "not accepted"},
		"delete of a put":  {strings.Replace(line, `"op":"put"`, `"op":"delete"`, 1), []string{OpPut, OpDelete}, "unknown field"},
		"other op":         {strings.Replace(line, `"op":"put"`, `"op":"patch"`, 1), []string{OpPut, "patch"}, "not supported"},
		"invalid record":   {strings.Replace(line, `"name":"young"`, `"name":""`, 1), []string{OpPut}, "name is required"},
		"wrong type":       {strings.Replace(line, `"name":"young"`, `"name":7`, 1), []string{OpPut}, "invalid"},
		"too long":         {strings.Repeat(" ", MaxLine+1), []string{OpPut}, "over"},
	} {
		_, err := Decode([]byte(tc.line), tc.ops...)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// otherKind is a record of no known kind.
type otherKind struct{ *RuntimeRule }

func (otherKind) Kind() string { return "robot_token" }

// badJSON is a record whose fields cannot be encoded.
type badJSON struct {
	RuntimeRule
	Ch chan int `json:"ch"`
}

func TestEncodeRefusals(t *testing.T) {
	if _, err := Encode(otherKind{&RuntimeRule{}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown kind: %v", err)
	}
	if _, err := Encode(&badJSON{Ch: make(chan int)}); err == nil {
		t.Error("unencodable record encoded")
	}
	big := FromRuntimeRule(meta.RuntimeRule{Name: "r", Spec: []byte(`{"x":"` + strings.Repeat("a", MaxLine) + `"}`), CreatedBy: "a", CreatedAt: t0, UpdatedBy: "b", UpdatedAt: t0})
	if _, err := Encode(big); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized line: %v", err)
	}
	if _, err := Encode(&RuntimeRule{Name: "r", Spec: json.RawMessage(`{`)}); err == nil {
		t.Error("invalid raw JSON encoded")
	}
	if _, err := Encode(&OCITag{Repo: "r", Name: "n", Tag: "t"}); err == nil {
		t.Error("zero digest encoded")
	}
}

func TestLookupKind(t *testing.T) {
	k, i, ok := LookupKind(KindOSVFeed)
	if !ok || k.Name != KindOSVFeed || i != len(Kinds)-1 {
		t.Errorf("lookup %+v %d %t", k, i, ok)
	}
	if _, i, ok := LookupKind("nope"); ok || i != -1 {
		t.Error("lookup of an unknown kind succeeded")
	}
}

// TestValidateRefusals breaks one invariant of each kind at a time.
func TestValidateRefusals(t *testing.T) {
	s := samples()
	get := func(i int) Record {
		// A deep copy through the codec.
		line, _ := Encode(s[i])
		l, err := Decode(bytes.TrimSuffix(line, []byte("\n")), OpPut)
		if err != nil {
			t.Fatal(err)
		}
		return l.Rec
	}
	cases := map[string]func() Record{
		"rule spec":        func() Record { r := get(0).(*RuntimeRule); r.Spec = []byte(`[]`); return r },
		"rule time":        func() Record { r := get(0).(*RuntimeRule); r.UpdatedAt = time.Time{}; return r },
		"rule NUL":         func() Record { r := get(0).(*RuntimeRule); r.CreatedBy = "a\x00"; return r },
		"repo spec":        func() Record { r := get(1).(*RuntimeRepository); r.Spec = []byte(`1`); return r },
		"repo ref empty":   func() Record { r := get(1).(*RuntimeRepository); r.RuleRefs = []string{""}; return r },
		"repo ref order":   func() Record { r := get(1).(*RuntimeRepository); r.RuleRefs = []string{"b", "a"}; return r },
		"federation":       func() Record { r := get(2).(*FederationRule); r.Name = ""; return r },
		"attestation":      func() Record { r := get(3).(*Attestation); r.BundleSize = 0; return r },
		"claim name":       func() Record { r := get(4).(*HostedName); r.Name = ""; return r },
		"claim time":       func() Record { r := get(4).(*HostedName); r.ClaimedAt = time.Time{}; return r },
		"version repo":     func() Record { r := get(5).(*HostedVersion); r.Repo = ""; return r },
		"version time":     func() Record { r := get(5).(*HostedVersion); r.CreatedAt = time.Time{}; return r },
		"version metadata": func() Record { r := get(5).(*HostedVersion); r.Metadata = []byte(`"x"`); return r },
		"version file order": func() Record {
			r := get(5).(*HostedVersion)
			r.Files = append(r.Files, r.Files[0])
			return r
		},
		"properties":      func() Record { r := get(5).(*HostedVersion); r.Properties = meta.Properties{"a b": ""}; return r },
		"file properties": func() Record { r := get(6).(*HostedFile); r.Properties = meta.Properties{"a": "\n"}; return r },
		"file sha1":       func() Record { r := get(5).(*HostedVersion); r.Files[0].SHA1 = "zz"; return r },
		"file sha1 upper": func() Record { r := get(5).(*HostedVersion); r.Files[0].SHA1 = strings.ToUpper(hexN(20)); return r },
		"file sha512":     func() Record { r := get(5).(*HostedVersion); r.Files[0].SHA512 = hexN(10); return r },
		"file creator":    func() Record { r := get(5).(*HostedVersion); r.Files[0].CreatedBy = ""; return r },
		"file time":       func() Record { r := get(5).(*HostedVersion); r.Files[0].CreatedAt = time.Time{}; return r },
		"file size":       func() Record { r := get(5).(*HostedVersion); r.Files[0].Size = -1; return r },
		"generic name":    func() Record { r := get(6).(*HostedFile); r.Name = ""; return r },
		"generic digest":  func() Record { r := get(6).(*HostedFile); r.Digest = blob.Digest{}; return r },
		"dist-tag":        func() Record { r := get(7).(*HostedDistTag); r.Version = ""; return r },
		"link creator":    func() Record { r := get(8).(*OCIBlobLink); r.CreatedBy = ""; return r },
		"link time":       func() Record { r := get(8).(*OCIBlobLink); r.CreatedAt = time.Time{}; return r },
		"manifest creator": func() Record {
			r := get(9).(*OCIManifest)
			r.CreatedBy = ""
			return r
		},
		"manifest time":        func() Record { r := get(9).(*OCIManifest); r.CreatedAt = time.Time{}; return r },
		"manifest annotations": func() Record { r := get(9).(*OCIManifest); r.Annotations = "[]"; return r },
		"manifest media type":  func() Record { r := get(9).(*OCIManifest); r.MediaType = ""; return r },
		"manifest ref kind":    func() Record { r := get(9).(*OCIManifest); r.Refs[0].Kind = "layer"; return r },
		"manifest ref digest":  func() Record { r := get(9).(*OCIManifest); r.Refs[0].Digest = blob.Digest{}; return r },
		"manifest self":        func() Record { r := get(9).(*OCIManifest); r.Refs[1].Digest = r.Digest; return r },
		"manifest ref order": func() Record {
			r := get(9).(*OCIManifest)
			r.Refs[0], r.Refs[1] = r.Refs[1], r.Refs[0]
			return r
		},
		"tag":                 func() Record { r := get(10).(*OCITag); r.Tag = ""; return r },
		"tag digest":          func() Record { r := get(10).(*OCITag); r.Digest = blob.Digest{}; return r },
		"promotion origin":    func() Record { r := get(11).(*Promotion); r.Origin = "install-42"; return r },
		"promotion id":        func() Record { r := get(11).(*Promotion); r.Origin = "install/042"; return r },
		"promotion id digits": func() Record { r := get(11).(*Promotion); r.Origin = "install/4x"; return r },
		"promotion same":      func() Record { r := get(11).(*Promotion); r.To = r.From; return r },
		"promotion time":      func() Record { r := get(11).(*Promotion); r.Time = time.Time{}; return r },
		"promotion file":      func() Record { r := get(11).(*Promotion); r.Files[0].Size = -1; return r },
		"promotion file path": func() Record { r := get(11).(*Promotion); r.Files[0].Path = ""; return r },
		"document":            func() Record { r := get(12).(*Document); r.FetchedAt = time.Time{}; return r },
		"artifact":            func() Record { r := get(13).(*Artifact); r.Filename = ""; return r },
		"artifact time":       func() Record { r := get(13).(*Artifact); r.CreatedAt = time.Time{}; return r },
		"osv state":           func() Record { r := get(14).(*OSVFeed); r.Ecosystem = ""; return r },
		"osv part":            func() Record { r := get(14).(*OSVFeed); r.Part = 2; return r },
		"osv parts":           func() Record { r := get(14).(*OSVFeed); r.Parts = 3; return r },
		"osv record":          func() Record { r := get(14).(*OSVFeed); r.Records[0].ID = ""; return r },
		"osv order": func() Record {
			r := get(14).(*OSVFeed)
			r.Records[0], r.Records[1] = r.Records[1], r.Records[0]
			return r
		},
		"osv part size": func() Record {
			r := get(14).(*OSVFeed)
			r.Total = MaxOSVPart + 1
			r.Records = make([]Malicious, MaxOSVPart+1)
			for i := range r.Records {
				r.Records[i] = Malicious{Name: "n", ID: strings.Repeat("0", 6) + string(rune('a'+i%26)), Versions: []string{}, Ranges: []meta.Range{}}
			}
			return r
		},
	}
	for name, mk := range cases {
		if err := mk().Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for i := range s {
		if err := get(i).Validate(); err != nil {
			t.Errorf("sample %s: %v", s[i].Kind(), err)
		}
	}
}

func TestDigests(t *testing.T) {
	want := map[string]int{KindRuntimeRule: 0, KindRuntimeRepository: 0, KindFederationRule: 0, KindAttestation: 1, KindSBOM: 1, KindHostedName: 0,
		KindHostedVersion: 1, KindHostedFile: 1, KindHostedDistTag: 0, KindOCIBlobLink: 1, KindOCIManifest: 1, KindOCITag: 0,
		KindPromotion: 0, KindDocument: 1, KindArtifact: 1, KindOSVFeed: 0}
	for _, r := range samples() {
		if got := len(r.Digests()); got != want[r.Kind()] {
			t.Errorf("%s references %d blobs, want %d", r.Kind(), got, want[r.Kind()])
		}
	}
	if nonZero(blob.Digest{}) != nil || digestText(blob.Digest{}) != "" {
		t.Error("zero digest helpers")
	}
}

// FuzzDecode feeds arbitrary lines to the record decoder: it must never
// panic, and whatever it accepts must re-encode and decode to the same
// record.
func FuzzDecode(f *testing.F) {
	for _, r := range samples() {
		line, _ := Encode(r)
		f.Add(bytes.TrimSuffix(line, []byte("\n")))
	}
	for _, d := range deleteSamples() {
		line, _ := EncodeDelete(d)
		f.Add(bytes.TrimSuffix(line, []byte("\n")))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Decode(b, OpPut, OpDelete)
		if err != nil {
			return
		}
		if _, err := Decode(b, OpPut); l.Op == OpDelete && err == nil {
			t.Fatal("a delete line decoded where only puts are accepted")
		}
		line, err := EncodeLine(l)
		if err != nil {
			t.Fatalf("accepted record does not encode: %v", err)
		}
		again, err := Decode(bytes.TrimSuffix(line, []byte("\n")), OpPut, OpDelete)
		if err != nil {
			t.Fatalf("re-encoded record does not decode: %v", err)
		}
		a, _ := EncodeLine(again)
		if !bytes.Equal(a, line) {
			t.Fatalf("not stable:\n%s\n%s", line, a)
		}
	})
}

// TestKeysAndMeta checks every kind's key fields and that its Meta
// conversion gives back the row's identifying fields.
func TestKeysAndMeta(t *testing.T) {
	want := map[string]int{KindRuntimeRule: 1, KindRuntimeRepository: 1, KindFederationRule: 1, KindAttestation: 5, KindSBOM: 5, KindHostedName: 2,
		KindHostedVersion: 3, KindHostedFile: 2, KindHostedDistTag: 3, KindOCIBlobLink: 3, KindOCIManifest: 3, KindOCITag: 3,
		KindPromotion: 2, KindDocument: 2, KindArtifact: 5, KindOSVFeed: 2}
	for _, r := range samples() {
		k := r.Key()
		if len(k) != want[r.Kind()] || k[0] == "" {
			t.Errorf("%s key %v", r.Kind(), k)
		}
		var name string
		switch x := r.(type) {
		case *RuntimeRule:
			name = x.Meta().Name
		case *RuntimeRepository:
			name = x.Meta().Name
		case *FederationRule:
			name = x.Meta().Name
		case *Attestation:
			name = x.Meta().Coordinates.Ecosystem
		case *SBOM:
			m, _ := x.Meta()
			name = m.Coordinates.Ecosystem
		case *HostedName:
			name = x.Meta().Repo
		case *HostedVersion:
			v, _ := x.Meta()
			name = v.Repo
		case *HostedFile:
			name = x.Meta().Repo
		case *HostedDistTag:
			name = x.Meta().Repo
		case *OCIBlobLink:
			name = x.Meta().Repo
		case *OCIManifest:
			m, _ := x.Meta()
			name = m.Repo
		case *OCITag:
			name = x.Meta().Repo
		case *Promotion:
			name = "install"
		case *Document:
			name = x.Meta().Repo
		case *Artifact:
			name = x.Meta().Repo
		case *OSVFeed:
			st, _ := x.Meta()
			name = st.Ecosystem
		}
		if name != k[0] {
			t.Errorf("%s: Meta gives %q, key starts %q", r.Kind(), name, k[0])
		}
	}
	m := FromOCIManifest(meta.OCIManifest{Repo: "r", Name: "n", Digest: dg("x")}, nil)
	if mm, _ := m.Meta(); m.Subject != nil || !mm.Subject.IsZero() {
		t.Error("a manifest without a subject gained one")
	}
}

// TestArtifactURLStripped checks that an upstream URL's credentials (user
// information, a presigned query, a fragment) never reach a bundle, and
// that a record carrying them is refused.
func TestArtifactURLStripped(t *testing.T) {
	for in, want := range map[string]string{ //nolint:gosec // Fake credentials the test strips.
		"https://registry.npmjs.org/x/-/x-1.0.0.tgz":                                   "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
		"https://bucket.s3.amazonaws.com/x.tgz?X-Amz-Signature=abc&X-Amz-Credential=k": "https://bucket.s3.amazonaws.com/x.tgz",
		"https://user:secret@host/x.tgz#token=abc":                                     "https://host/x.tgz",
		"https://host/x.tgz?":                                                          "https://host/x.tgz",
		"":                                                                             "",
		"%zz":                                                                          "",
	} {
		if got := StripURL(in); got != want {
			t.Errorf("StripURL(%q) = %q, want %q", in, got, want)
		}
		a := FromArtifact(meta.Artifact{UpstreamURL: in})
		if a.UpstreamURL != want {
			t.Errorf("FromArtifact(%q) carries %q", in, a.UpstreamURL)
		}
	}
	a := FromArtifact(meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "r", Filename: "f",
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "x", Version: "1.0.0"}},
		Digest: blob.Sum([]byte("x")), Size: 1, CreatedAt: t0})
	a.UpstreamURL = "https://host/x.tgz?sig=abc"
	if err := a.Validate(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "upstream_url") {
		t.Errorf("artifact with a query: %v", err)
	}
}

// TestOCITagVersions checks oci_tag version 2 carries the tag's time and
// version 1, which had none, still decodes, with a zero time, and refuses
// a time it never had.
func TestOCITagVersions(t *testing.T) {
	want := meta.OCITag{Repo: "oci", Name: "app", Tag: "v1", Digest: dg("m"), UpdatedAt: t0}
	b, err := Encode(FromOCITag(want))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"v":2`)) || !bytes.Contains(b, []byte(`"updated_at":"2026-11-27T10:00:00.123456Z"`)) {
		t.Fatalf("line %s", b)
	}
	l, err := Decode(bytes.TrimSuffix(b, []byte("\n")), OpPut)
	if err != nil || !reflect.DeepEqual(l.Rec.(*OCITag).Meta(), want) {
		t.Fatalf("v2 decodes to %+v, %v", l.Rec, err)
	}
	v1 := `{"kind":"oci_tag","v":1,"op":"put","rec":{"repo":"oci","name":"app","tag":"v1","digest":"` + dg("m").String() + `"}}`
	l, err = Decode([]byte(v1), OpPut)
	if err != nil {
		t.Fatal(err)
	}
	if got := l.Rec.(*OCITag).Meta(); got.Digest != want.Digest || !got.UpdatedAt.IsZero() {
		t.Errorf("v1 decodes to %+v", got)
	}
	v1time := strings.Replace(v1, `"tag":"v1"`, `"tag":"v1","updated_at":"2026-11-27T10:00:00Z"`, 1)
	if _, err := Decode([]byte(v1time), OpPut); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("a v1 line with a time: %v", err)
	}
}

// TestSBOMEncoding: an SBOM's encoding is carried when it is not JSON and
// left out when it is, so a record of a JSON SBOM is the line it always
// was; an encoding its format does not have is refused.
func TestSBOMEncoding(t *testing.T) {
	sb := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "p", Version: "1"}, ArtifactDigest: dg("a"),
		Format: meta.SBOMFormatSPDX, SpecVersion: "2.3", DocumentDigest: dg("d"), DocumentSize: 1,
		Source: "upload", CreatedAt: t0, CreatedBy: "ci"}
	line, err := Encode(FromSBOM(sb, nil))
	if err != nil || bytes.Contains(line, []byte("encoding")) {
		t.Fatalf("a JSON SBOM encodes as %s, %v", line, err)
	}
	for _, encoding := range []string{meta.SBOMEncodingTagValue, meta.SBOMEncodingRDFXML} {
		sb.Encoding = encoding
		line, err := Encode(FromSBOM(sb, nil))
		if err != nil || !bytes.Contains(line, []byte(`"encoding":"`+encoding+`"`)) {
			t.Fatalf("encoded %s, %v", line, err)
		}
		got, err := Decode(bytes.TrimSuffix(line, []byte("\n")), OpPut)
		if err != nil {
			t.Fatal(err)
		}
		if m, _ := got.Rec.(*SBOM).Meta(); m.Encoding != encoding || !reflect.DeepEqual(m, sb) {
			t.Errorf("decoded %+v, want %+v", m, sb)
		}
	}
	sb.Encoding = meta.SBOMEncodingXML // CycloneDX's, not SPDX's.
	if err := FromSBOM(sb, nil).Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("an encoding of another format: err = %v", err)
	}
}

// TestEncodeIsEnvelope checks the lines written around a record are the
// bytes encoding/json gives the whole Envelope.
func TestEncodeIsEnvelope(t *testing.T) {
	check := func(line []byte, err error, op string, rec Record) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var body, want bytes.Buffer
		enc := json.NewEncoder(&body)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(rec); err != nil {
			t.Fatal(err)
		}
		k, _, _ := LookupKind(rec.Kind())
		enc = json.NewEncoder(&want)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(Envelope{Kind: k.Name, V: k.V, Op: op, Rec: body.Bytes()}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(line, want.Bytes()) {
			t.Errorf("line %s\nwant %s", line, want.Bytes())
		}
	}
	odd := &RuntimeRule{Name: "<a>&\"\u2028\xff\x01", Spec: []byte("{ \"k\" : [ 1, \"<b>\u2029\\u003c\" ] }\n"), CreatedAt: t0, UpdatedAt: t0}
	for _, r := range append(samples(), odd) {
		line, err := Encode(r)
		check(line, err, OpPut, r)
	}
	for _, d := range deleteSamples() {
		line, err := EncodeDelete(d)
		check(line, err, OpDelete, d)
	}
}
