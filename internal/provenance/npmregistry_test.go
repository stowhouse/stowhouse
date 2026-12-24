package provenance_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// npmKeys are the real keys of registry.npmjs.org, as recorded from
// /-/npm/v1/keys on 2026-12-24: the first expired on 2025-01-29.
func npmKeys(t testing.TB) []provenance.NPMRegistryKey {
	t.Helper()
	b, err := os.ReadFile("testdata/npm-registry-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct{ Keys []provenance.NPMRegistryKey }
	if err := json.Unmarshal(b, &d); err != nil || len(d.Keys) != 2 {
		t.Fatalf("%d keys, %v", len(d.Keys), err)
	}
	return d.Keys
}

// realVersion is left-pad@1.3.0 with the npm registry's own signature, from
// the packument recorded for the npm format's tests.
func realVersion(t testing.TB) (coord.Coordinates, provenance.NPMSignatures) {
	t.Helper()
	b, err := os.ReadFile("../format/npm/testdata/upstream/left-pad.json")
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Time     map[string]time.Time
		Versions map[string]struct {
			Dist struct {
				Integrity  string
				Signatures []provenance.NPMSignature
			}
		}
	}
	// "time" may hold other shapes; only versions' times are read.
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	v := p.Versions["1.3.0"].Dist
	if len(v.Signatures) != 1 {
		t.Fatalf("signatures = %v", v.Signatures)
	}
	return coord.Coordinates{Ecosystem: config.FormatNPM, Name: "left-pad", Version: "1.3.0"},
		provenance.NPMSignatures{Integrity: v.Integrity, Signatures: v.Signatures, Published: p.Time["1.3.0"]}
}

// sriDigest is the digest the npm format gives the rules for integrity.
func sriDigest(t testing.TB, sri string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sri, "sha512-"))
	if err != nil {
		t.Fatal(err)
	}
	return "sha512:" + hex.EncodeToString(b)
}

func npmRegistryRule(t testing.TB, onError, block string) config.Rule {
	t.Helper()
	return rule(t, "name: npm\ntype: signature\non_error: "+onError+"\nsignature:\n  npm_registry:\n"+block)
}

func pinned(keys ...provenance.NPMRegistryKey) string {
	var b strings.Builder
	b.WriteString("    keys:\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "      - {key: %q, keyid: %q, expires: %q}\n", k.Key, k.KeyID, k.Expires)
	}
	return b.String()
}

// The real signature of a real version verifies with the registry's real
// keys, pinned or fetched, and nothing else does.
func TestNPMRegistryRule(t *testing.T) {
	keys := npmKeys(t)
	c, orig := realVersion(t)
	digest := sriDigest(t, orig.Integrity)
	unnamed := keys[0]
	unnamed.KeyID = ""
	fetched := func(ks []provenance.NPMRegistryKey, err error) func(*provenance.NPMSignatures) {
		return func(s *provenance.NPMSignatures) {
			s.Keys = func(context.Context) ([]provenance.NPMRegistryKey, error) { return ks, err }
		}
	}
	const fetch, lenient = "    fetch_keys: true\n", "    missing: allow\n"
	for name, tc := range map[string]struct {
		block   string
		change  func(*provenance.NPMSignatures)
		version string // judged as this version
		digest  string
		want    policy.Verdict
		reason  string
	}{
		"pinned":              {block: pinned(keys...), want: policy.Allow, reason: "verified npm registry signature"},
		"pinned, id computed": {block: pinned(unnamed), want: policy.Allow, reason: "verified"},
		"fetched":             {block: fetch, change: fetched(keys, nil), want: policy.Allow, reason: "verified"},
		"fetched, stale":      {block: fetch, change: fetched(keys, provenance.ErrEvidenceStale), want: policy.Allow, reason: "verified"},
		"another version":     {block: pinned(keys...) + lenient, version: "1.3.1", want: policy.Deny, reason: "does not verify"},
		"other bytes": {block: pinned(keys...) + lenient, digest: npmDigest(tarball), change: func(s *provenance.NPMSignatures) {
			b, _ := hex.DecodeString(sha512Hex(tarball))
			s.Integrity = "sha512-" + base64.StdEncoding.EncodeToString(b)
		}, want: policy.Deny, reason: "does not verify"},
		"integrity of other bytes": {block: pinned(keys...) + lenient, digest: npmDigest(tarball), want: policy.Deny, reason: "gives no SHA-512"},
		"published after expiry": {block: pinned(keys...) + lenient, change: func(s *provenance.NPMSignatures) {
			s.Published = time.Date(2025, 1, 29, 0, 0, 0, 0, time.UTC)
		}, want: policy.Deny, reason: "expired 2025-01-29"},
		"no publish time":    {block: pinned(keys...) + lenient, change: func(s *provenance.NPMSignatures) { s.Published = time.Time{} }, want: policy.Deny, reason: "no publish time"},
		"unknown key":        {block: pinned(keys[1]) + lenient, want: policy.Deny, reason: "by no key the rule trusts"},
		"key under its name": {block: pinned(provenance.NPMRegistryKey{Key: keys[1].Key, KeyID: keys[0].KeyID}) + lenient, want: policy.Deny, reason: "does not verify"},
		"not base64":         {block: pinned(keys...) + lenient, change: func(s *provenance.NPMSignatures) { s.Signatures[0].Sig = "%" }, want: policy.Deny, reason: "does not verify"},
		"malformed":          {block: pinned(keys...) + lenient, change: func(s *provenance.NPMSignatures) { s.Signatures, s.Malformed = nil, true }, want: policy.Deny, reason: "malformed"},
		"too many":           {block: pinned(keys...) + lenient, change: func(s *provenance.NPMSignatures) { s.Signatures = make([]provenance.NPMSignature, 17) }, want: policy.Deny, reason: "more than 16"},
		"a second, unknown": {block: pinned(keys...), change: func(s *provenance.NPMSignatures) {
			s.Signatures = append(s.Signatures, provenance.NPMSignature{KeyID: "next"})
		}, want: policy.Allow},
		"a second, wrong": {block: pinned(keys...), change: func(s *provenance.NPMSignatures) {
			s.Signatures = append(s.Signatures, provenance.NPMSignature{KeyID: keys[1].KeyID, Sig: s.Signatures[0].Sig})
		}, want: policy.Deny, reason: "does not verify"},
		"missing":              {block: pinned(keys...), change: func(s *provenance.NPMSignatures) { s.Signatures = nil }, want: policy.Deny, reason: "no npm registry signature"},
		"missing, lenient":     {block: pinned(keys...) + lenient, change: func(s *provenance.NPMSignatures) { s.Signatures = nil }, want: policy.Allow, reason: "no npm registry signature"},
		"no keys":              {block: fetch, change: fetched(nil, nil), want: policy.Deny, reason: "lists no npm signing keys"},
		"no keys, lenient":     {block: fetch + lenient, change: fetched(nil, nil), want: policy.Allow, reason: "lists no npm signing keys"},
		"only unusable keys":   {block: fetch + lenient, change: fetched([]provenance.NPMRegistryKey{{Key: "MFkw", KeyID: keys[0].KeyID}}, nil), want: policy.Deny, reason: "by no key"},
		"keys unreachable":     {block: fetch + lenient, change: fetched(nil, errors.New("upstream is down")), want: policy.Deny, reason: "upstream is down"},
		"no upstream for keys": {block: fetch + lenient, want: policy.Deny, reason: "no upstream"},
	} {
		t.Run(name, func(t *testing.T) {
			s, c, d := orig, c, digest
			s.Signatures = append([]provenance.NPMSignature(nil), orig.Signatures...)
			if tc.change != nil {
				tc.change(&s)
			}
			if tc.version != "" {
				c.Version = tc.version
			}
			if tc.digest != "" {
				d = tc.digest
			}
			ctx := provenance.WithNPMSignatures(t.Context(), c, d, s)
			res, err := engine(t, newWorld(t).facts, 0, npmRegistryRule(t, config.FailClosed, tc.block)).Evaluate(ctx, c, info(d, policy.AttestationNone))
			if err != nil {
				t.Fatal(err)
			}
			wantVerdict(t, res, tc.want, tc.reason)
		})
	}
}

// Keys that cannot be fetched go to on_error, a wrong signature does not.
func TestNPMRegistryRuleFailOpen(t *testing.T) {
	c, s := realVersion(t)
	d := sriDigest(t, s.Integrity)
	eng := engine(t, newWorld(t).facts, 0, npmRegistryRule(t, config.FailOpen, "    fetch_keys: true\n"))
	judge := func(keys []provenance.NPMRegistryKey, err error) policy.Result {
		s.Keys = func(context.Context) ([]provenance.NPMRegistryKey, error) { return keys, err }
		res, rerr := eng.Evaluate(provenance.WithNPMSignatures(t.Context(), c, d, s), c, info(d, ""))
		if rerr != nil {
			t.Fatal(rerr)
		}
		return res
	}
	wantVerdict(t, judge(nil, errors.New("upstream is down")), policy.Allow, "")
	wantVerdict(t, judge(npmKeys(t)[1:], nil), policy.Deny, "by no key")
}

// A key generated here: the message signed is name@version:integrity, a
// scoped name included.
func TestNPMRegistryRuleScoped(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := hex.DecodeString(sha512Hex(tarball))
	sri := "sha512-" + base64.StdEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte("@acme/lib@1.0.0:" + sri))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	ctx := provenance.WithNPMSignatures(t.Context(), npmLib, npmDigest(tarball), provenance.NPMSignatures{
		Integrity: sri, Signatures: []provenance.NPMSignature{{KeyID: "acme", Sig: base64.StdEncoding.EncodeToString(sig)}}})
	r := npmRegistryRule(t, config.FailClosed, "    keys: [{keyid: acme, key: "+base64.StdEncoding.EncodeToString(der)+"}]\n")
	res, err := engine(t, newWorld(t).facts, 0, r).Evaluate(ctx, npmLib, info(npmDigest(tarball), ""))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Allow, `key "acme"`)
}

// A listing does not leave out a version for having no attestation: the rule
// is satisfied by the registry's signature, which it checks at download.
func TestNPMRegistryRuleListing(t *testing.T) {
	eng := engine(t, newWorld(t).facts, 0, npmRegistryRule(t, config.FailClosed, "    fetch_keys: true\n"))
	res, err := eng.EvaluateMany(t.Context(), []coord.Coordinates{npmLib}, info("", policy.AttestationNone))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res[0], policy.Allow, "")
}
