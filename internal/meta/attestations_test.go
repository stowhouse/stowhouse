package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

var (
	sha256Digest = "sha256:" + strings.Repeat("ab", 32)
	sha512Digest = "sha512:" + strings.Repeat("cd", 64)
)

func testAttestation(t *testing.T, c, digest, bundle string) Attestation {
	t.Helper()
	return Attestation{
		Coordinates:    mustCoord(t, c),
		ArtifactDigest: digest,
		PredicateType:  "https://slsa.dev/provenance/v1",
		BundleDigest:   blob.Sum([]byte(bundle)),
		BundleSize:     int64(len(bundle)),
		Source:         "upload",
		Result:         json.RawMessage(`{"error": "not yet verified"}`),
		CreatedAt:      t0,
	}
}

func testAttestations(t *testing.T, s Store) {
	ctx := context.Background()
	a := testAttestation(t, "npm:@acme/lib@1.0.0", sha512Digest, "bundle-1")
	got, err := s.PutAttestation(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == 0 || !got.CreatedAt.Equal(us(t0)) || got.Verified || got.TrustedRootID != "" || !got.VerifiedAt.IsZero() {
		t.Errorf("stored = %+v", got)
	}
	if !sameJSON(t, got.Result, a.Result) {
		t.Errorf("result = %s", got.Result)
	}

	// The same bundle for the same artifact again updates the row: the
	// verification fields change, the ID and creation time stay.
	upd := a
	upd.Verified, upd.TrustedRootID, upd.VerifiedAt = true, "sha256:root", t0.Add(time.Hour)
	upd.Result, upd.Source, upd.CreatedAt = json.RawMessage(`{"kind":"dsse"}`), "npm-publish", t0.Add(2*time.Hour)
	upd.BundleSize = 999 // The bundle's identity is its digest; its size does not change.
	again, err := s.PutAttestation(ctx, upd)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != got.ID || again.BundleSize != a.BundleSize || !again.CreatedAt.Equal(us(t0)) || !again.Verified || again.TrustedRootID != "sha256:root" ||
		!again.VerifiedAt.Equal(us(t0.Add(time.Hour))) || again.Source != "npm-publish" || !sameJSON(t, again.Result, upd.Result) {
		t.Errorf("updated = %+v", again)
	}

	// A second bundle for the artifact, the same bundle for another
	// version, and a bundle for another package with the same digest.
	second, err := s.PutAttestation(ctx, testAttestation(t, "npm:@acme/lib@1.0.0", sha512Digest, "bundle-2"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.PutAttestation(ctx, testAttestation(t, "npm:@acme/lib@2.0.0", sha512Digest, "bundle-1"))
	if err != nil {
		t.Fatal(err)
	}
	py, err := s.PutAttestation(ctx, testAttestation(t, "pypi:acme@1.0", sha256Digest, "bundle-3"))
	if err != nil {
		t.Fatal(err)
	}
	ids := func(as []Attestation) []int64 {
		var out []int64
		for _, a := range as {
			out = append(out, a.ID)
		}
		return out
	}
	list, err := s.ListAttestations(ctx, mustCoord(t, "npm:@acme/lib@1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []int64{got.ID, second.ID}; !equalIDs(ids(list), want) {
		t.Errorf("ListAttestations = %v, want %v", ids(list), want)
	}
	if list[0].TrustedRootID != "sha256:root" || list[0].BundleDigest != a.BundleDigest || list[0].Coordinates != a.Coordinates {
		t.Errorf("listed = %+v", list[0])
	}
	byDigest, err := s.ListAttestationsByDigest(ctx, sha512Digest)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int64{got.ID, second.ID, other.ID}; !equalIDs(ids(byDigest), want) {
		t.Errorf("ListAttestationsByDigest = %v, want %v", ids(byDigest), want)
	}
	if l, _ := s.ListAttestationsByDigest(ctx, sha256Digest); len(l) != 1 || l[0].ID != py.ID {
		t.Errorf("ListAttestationsByDigest(sha256) = %+v", l)
	}
	for _, c := range []coord.Coordinates{
		mustCoord(t, "npm:@acme/lib@3.0.0"), {Ecosystem: "npm", Name: "x"}, {Ecosystem: "npm", Name: "a\x00", Version: "1"},
	} {
		if l, err := s.ListAttestations(ctx, c); err != nil || l == nil || len(l) != 0 {
			t.Errorf("ListAttestations(%q) = %v, %v; want empty", c, l, err)
		}
	}
	for _, d := range []string{"sha256:" + strings.Repeat("00", 32), "nope", ""} {
		if l, err := s.ListAttestationsByDigest(ctx, d); err != nil || l == nil || len(l) != 0 {
			t.Errorf("ListAttestationsByDigest(%q) = %v, %v; want empty", d, l, err)
		}
	}
	pkg, err := s.ListPackageAttestations(ctx, "npm", "@acme/lib")
	if err != nil {
		t.Fatal(err)
	}
	if want := []int64{got.ID, second.ID, other.ID}; !equalIDs(ids(pkg), want) {
		t.Errorf("ListPackageAttestations = %v, want %v", ids(pkg), want)
	}
	if l, err := s.ListPackageAttestations(ctx, "pypi", "acme"); err != nil || len(l) != 1 ||
		!reflect.DeepEqual(l[0], Attestation{ID: py.ID, Coordinates: py.Coordinates, ArtifactDigest: py.ArtifactDigest, PredicateType: py.PredicateType}) {
		t.Errorf("ListPackageAttestations(pypi acme) = %+v, %v; want only ID, coordinates, artifact digest and predicate type", l, err)
	}
	for _, p := range [][2]string{{"npm", "@acme/other"}, {"pypi", "@acme/lib"}, {"npm", "a\x00"}, {"npm", ""}} {
		if l, err := s.ListPackageAttestations(ctx, p[0], p[1]); err != nil || l == nil || len(l) != 0 {
			t.Errorf("ListPackageAttestations(%q, %q) = %v, %v; want empty", p[0], p[1], l, err)
		}
	}

	// Garbage collection sees the bundle blob as referenced.
	if ref, err := s.DigestReferenced(ctx, a.BundleDigest); err != nil || !ref {
		t.Errorf("DigestReferenced(bundle) = %v, %v", ref, err)
	}
}

func equalIDs(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A new attestation removes the cached decisions of its version under
// every rule set, since they were made without it (a provenance rule's
// remembered refusal); the same bundle again, and another version's, do
// not.
func testAttestationForgetsDecisions(t *testing.T, s Store) {
	ctx := context.Background()
	c, other := mustCoord(t, "npm:lib@1.0.0"), mustCoord(t, "npm:lib@2.0.0")
	put := func(cs ...coord.Coordinates) {
		for _, c := range cs {
			for _, hash := range []string{"rules-a", "rules-b"} {
				if err := s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: hash, Verdict: "deny", Reason: "no attestation",
					DecidedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	cached := func(c coord.Coordinates, hash string) bool {
		_, err := s.GetDecision(ctx, c, hash, t0.Add(time.Hour))
		return err == nil
	}
	put(c, other)
	a := testAttestation(t, "npm:lib@1.0.0", sha256Digest, "bundle-1")
	if _, err := s.PutAttestation(ctx, a); err != nil {
		t.Fatal(err)
	}
	if cached(c, "rules-a") || cached(c, "rules-b") {
		t.Error("a new attestation kept decisions cached before it was stored")
	}
	if !cached(other, "rules-a") || !cached(other, "rules-b") {
		t.Error("a new attestation removed the decisions of another version")
	}
	put(c)
	if _, err := s.PutAttestation(ctx, a); err != nil {
		t.Fatal(err)
	}
	if !cached(c, "rules-a") || !cached(c, "rules-b") {
		t.Error("storing the same attestation again removed cached decisions")
	}

	// PyPI: a hosted file's attestation is filed under the release key
	// ("1"), a proxied one under its PEP 440 version, and a download is
	// judged at the version it names: every spelling of the release is
	// forgotten, another release and another project are not.
	same := []coord.Coordinates{mustCoord(t, "pypi:acme@1.0.0"), mustCoord(t, "pypi:acme@1.0"), mustCoord(t, "pypi:acme@1")}
	kept := []coord.Coordinates{mustCoord(t, "pypi:acme@1.0.1"), mustCoord(t, "pypi:acme@10"), mustCoord(t, "pypi:other@1.0.0")}
	for i, filed := range []string{"pypi:acme@1", "pypi:acme@1.0.0"} {
		put(same...)
		put(kept...)
		if _, err := s.PutAttestation(ctx, testAttestation(t, filed, sha256Digest, fmt.Sprintf("pypi-bundle-%d", i))); err != nil {
			t.Fatal(err)
		}
		for _, c := range same {
			if cached(c, "rules-a") || cached(c, "rules-b") {
				t.Errorf("an attestation filed under %s kept the decisions of %s", filed, c)
			}
		}
		for _, c := range kept {
			if !cached(c, "rules-a") || !cached(c, "rules-b") {
				t.Errorf("an attestation filed under %s removed the decisions of %s", filed, c)
			}
		}
	}
}

// The versions whose decisions a new attestation forgets are spelled out,
// so the store deletes by key and reads no cached version: for PyPI the
// release key and its trailing-zero spellings, with the epoch,
// pre-release and local parts kept; for anything else the version alone.
func TestAttestedDecisionVersions(t *testing.T) {
	for in, want := range map[string][]string{
		"npm:lib@1.0.0":       {"1.0.0"},
		"oci:acme/app@1.0":    {"1.0"},
		"pypi:acme@not a ver": {"not a ver"},
		"pypi:acme@1":         {"1", "1.0", "1.0.0", "1.0.0.0", "1.0.0.0.0", "1.0.0.0.0.0", "1.0.0.0.0.0.0"},
		"pypi:acme@1.0.0":     {"1.0.0", "1", "1.0", "1.0.0.0", "1.0.0.0.0", "1.0.0.0.0.0", "1.0.0.0.0.0.0"},
		"pypi:acme@2!1.2.0rc1+local": {"2!1.2.0rc1+local", "2!1.2rc1+local", "2!1.2.0.0rc1+local", "2!1.2.0.0.0rc1+local",
			"2!1.2.0.0.0.0rc1+local", "2!1.2.0.0.0.0.0rc1+local", "2!1.2.0.0.0.0.0.0rc1+local"},
	} {
		eco, rest, _ := strings.Cut(in, ":")
		name, ver, _ := strings.Cut(rest, "@")
		got := AttestedDecisionVersions(coord.Coordinates{Ecosystem: eco, Name: name, Version: ver})
		if !slices.Equal(got, want) {
			t.Errorf("AttestedDecisionVersions(%s) = %q, want %q", in, got, want)
		}
	}
}

func testAttestationValidation(t *testing.T, s Store) {
	ctx := context.Background()
	for name, mod := range map[string]func(a *Attestation){
		"no version":           func(a *Attestation) { a.Coordinates.Version = "" },
		"bad coordinates":      func(a *Attestation) { a.Coordinates.Ecosystem = "NPM" },
		"no digest":            func(a *Attestation) { a.ArtifactDigest = "" },
		"unknown algorithm":    func(a *Attestation) { a.ArtifactDigest = "md5:" + strings.Repeat("0", 32) },
		"short digest":         func(a *Attestation) { a.ArtifactDigest = "sha256:00" },
		"upper hex":            func(a *Attestation) { a.ArtifactDigest = "sha256:" + strings.Repeat("AB", 32) },
		"not hex":              func(a *Attestation) { a.ArtifactDigest = "sha256:" + strings.Repeat("zz", 32) },
		"no bundle":            func(a *Attestation) { a.BundleDigest = blob.Digest{} },
		"empty bundle":         func(a *Attestation) { a.BundleSize = 0 },
		"bundle too large":     func(a *Attestation) { a.BundleSize = MaxAttestationBundleBytes + 1 },
		"no source":            func(a *Attestation) { a.Source = "" },
		"no creation time":     func(a *Attestation) { a.CreatedAt = time.Time{} },
		"root without time":    func(a *Attestation) { a.TrustedRootID = "sha256:root" },
		"time without root":    func(a *Attestation) { a.VerifiedAt = t0 },
		"verified, no root":    func(a *Attestation) { a.Verified = true },
		"result not object":    func(a *Attestation) { a.Result = json.RawMessage(`[1]`) },
		"result empty":         func(a *Attestation) { a.Result = nil },
		"result invalid":       func(a *Attestation) { a.Result = json.RawMessage(`{`) },
		"result NUL":           func(a *Attestation) { a.Result = json.RawMessage(`{"a":"\u0000"}`) },
		"unstorable source":    func(a *Attestation) { a.Source = "x\x00" },
		"unstorable root":      func(a *Attestation) { a.TrustedRootID, a.VerifiedAt = "\xff", t0 },
		"unstorable predicate": func(a *Attestation) { a.PredicateType = "\xff" },
	} {
		t.Run(name, func(t *testing.T) {
			a := testAttestation(t, "npm:lib@1.0.0", sha256Digest, "b")
			mod(&a)
			if _, err := s.PutAttestation(ctx, a); !errors.Is(err, ErrInvalid) {
				t.Errorf("PutAttestation: err = %v, want ErrInvalid", err)
			}
		})
	}
	if l, _ := s.ListAttestationsByDigest(ctx, sha256Digest); len(l) != 0 {
		t.Errorf("an invalid put stored %+v", l)
	}
}

// Concurrent puts of the same bundle leave one row.
func testAttestationConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	var wg sync.WaitGroup
	ids := make([]int64, 8)
	for i := range ids {
		wg.Go(func() {
			a, err := s.PutAttestation(ctx, testAttestation(t, "npm:lib@1.0.0", sha256Digest, "same"))
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = a.ID
		})
	}
	wg.Wait()
	for _, id := range ids[1:] {
		if id != ids[0] {
			t.Errorf("ids = %v, want one row", ids)
		}
	}
	if l, _ := s.ListAttestations(ctx, mustCoord(t, "npm:lib@1.0.0")); len(l) != 1 {
		t.Errorf("rows = %d, want 1", len(l))
	}
}

// An artifact of a version holds at most MaxAttestationsPerArtifact
// attestations, also under concurrent puts; updating one at the cap and
// adding one to another artifact of the same version or to another
// version still work.
func testAttestationCap(t *testing.T, s Store) {
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make([]error, MaxAttestationsPerArtifact+8)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = s.PutAttestation(ctx, testAttestation(t, "npm:lib@1.0.0", sha256Digest, fmt.Sprintf("bundle-%d", i)))
		})
	}
	wg.Wait()
	refused := 0
	for _, err := range errs {
		switch {
		case errors.Is(err, ErrInvalid):
			refused++
		case err != nil:
			t.Errorf("put: %v", err)
		}
	}
	if refused != 8 {
		t.Errorf("refused %d puts, want 8", refused)
	}
	list, err := s.ListAttestations(ctx, mustCoord(t, "npm:lib@1.0.0"))
	if err != nil || len(list) != MaxAttestationsPerArtifact {
		t.Fatalf("rows = %d, %v; want %d", len(list), err, MaxAttestationsPerArtifact)
	}
	upd := testAttestation(t, "npm:lib@1.0.0", sha256Digest, "")
	upd.BundleDigest, upd.BundleSize, upd.Source = list[0].BundleDigest, list[0].BundleSize, "re-verified"
	if _, err := s.PutAttestation(ctx, upd); err != nil {
		t.Errorf("update at the cap: %v", err)
	}
	if _, err := s.PutAttestation(ctx, testAttestation(t, "npm:lib@2.0.0", sha256Digest, "bundle-0")); err != nil {
		t.Errorf("another version: %v", err)
	}
	if _, err := s.PutAttestation(ctx, testAttestation(t, "npm:lib@1.0.0", "sha256:"+strings.Repeat("cd", 32), "bundle-other")); err != nil {
		t.Errorf("another artifact of the full version: %v", err)
	}
}

// TestPostgresAttestationLockOrder: a new attestation that also fills a
// hosted version's metadata takes the version's row before it forgets the
// version's cached decisions, the order of PutHosted and PromoteHosted.
// The other order would deadlock with a publish or promotion of the same
// version. Here another transaction holds a cached decision: the put must
// be found waiting for it with the hosted_versions row already locked.
func TestPostgresAttestationLockOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	publishForPromotion(t, s, "prod", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "one")
	c := mustCoord(t, "npm:lib@1.0.0")
	if err := s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: "rules", Verdict: "deny", Reason: "no attestation",
		DecidedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	holder, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM policy_decisions WHERE name = 'lib' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	a := testAttestation(t, "npm:lib@1.0.0", sha256Digest, "bundle-1")
	a.Metadata = &MetadataSet{Repo: "prod", Path: []string{"attested"}, Value: json.RawMessage(`true`)}
	done := make(chan error, 1)
	go func() {
		_, err := s.PutAttestation(ctx, a)
		done <- err
	}()
	const rowLock = `SELECT 1 FROM hosted_versions WHERE repo = 'prod' AND name = 'lib' AND version = '1.0.0' FOR UPDATE NOWAIT`
	deadline := time.Now().Add(15 * time.Second)
	for locked := false; !locked; {
		select {
		case err := <-done:
			t.Fatalf("the put did not wait for the cached decision another transaction holds: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		_, err := pg.pool.Exec(ctx, rowLock)
		switch {
		case err == nil && time.Now().After(deadline):
			t.Fatal("the put waits for the version's decisions without holding its hosted_versions row: the reverse of PutHosted's order")
		case err == nil:
		case strings.Contains(err.Error(), "55P03"):
			locked = true
		default:
			t.Fatal(err)
		}
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDecision(ctx, c, "rules", t0.Add(time.Hour)); err == nil {
		t.Error("the new attestation kept the cached decision")
	}
	v, err := s.GetHostedVersion(ctx, "prod", "lib", "1.0.0")
	if err != nil || !strings.Contains(string(v.Metadata), `"attested"`) {
		t.Errorf("metadata = %s, %v", v.Metadata, err)
	}
}
