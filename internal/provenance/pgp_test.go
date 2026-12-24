package provenance_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

var (
	jar      = []byte("the jar bytes")
	mavenLib = mavenCoords("com.acme.app")
)

const jarName = "lib-1.0.0.jar"

func mavenCoords(group string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatMaven, Name: group + ":lib", Version: "1.0.0"}
}

// trusted is one trusted_keys entry trusting k for groups.
func trusted(t testing.TB, groups string, k *testutil.PGPKey) string {
	t.Helper()
	return "      - groups: [" + groups + "]\n        keys:\n          - |\n            " +
		strings.ReplaceAll(strings.TrimSpace(string(k.ArmoredPublicKey(t))), "\n", "\n            ") + "\n"
}

// pgpRule is a signature rule with a pgp block: settings are lines of the
// block, entries its trusted_keys.
func pgpRule(t testing.TB, onError, settings, more string, entries ...string) config.Rule {
	t.Helper()
	return rule(t, "name: pgp\ntype: signature\non_error: "+onError+"\nsignature:\n"+more+"  pgp:\n"+settings+"    trusted_keys:\n"+strings.Join(entries, ""))
}

// putBlob stores b and returns its digest.
func (w *world) putBlob(t testing.TB, b []byte) string {
	t.Helper()
	info, err := w.blobs.Put(t.Context(), bytes.NewReader(b), [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	return info.Digest.String()
}

// mavenFile is a Provider of the facts of the file named name with digest.
func mavenFile(digest, name string) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, ArtifactDigest: digest, ArtifactName: name}, nil
	})
}

// judgeJar judges jar as c's at the artifact stage, with asc beside it (none
// when nil).
func (w *world) judgeJar(t testing.TB, r config.Rule, c coord.Coordinates, asc []byte) policy.Result {
	t.Helper()
	d := w.putBlob(t, jar)
	sig := provenance.PGPSignature{Subject: d}
	if asc != nil {
		sig.Signature = w.putBlob(t, asc)
	}
	ctx := provenance.WithPGPSignature(t.Context(), c, d, func(context.Context) (provenance.PGPSignature, error) { return sig, nil })
	res, err := engine(t, w.facts, 0, r).Evaluate(ctx, c, mavenFile(d, jarName))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A Maven file is allowed on a good signature by a key trusted for its
// groupId and on nothing else. The keys are generated here.
func TestPGPRule(t *testing.T) {
	w := newWorld(t)
	acme, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	rsa := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 2048})
	sha1Key := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Hash: crypto.SHA1})
	year := 365 * 24 * time.Hour
	expired := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: time.Now().Add(-2 * year), Lifetime: year})
	rules := map[string]config.Rule{
		"default": pgpRule(t, config.FailOpen, "", "", trusted(t, `"com.acme.*"`, acme)),
		"missing": pgpRule(t, config.FailOpen, "    missing: allow\n", "", trusted(t, `"com.acme.*"`, acme)),
		"listed":  pgpRule(t, config.FailOpen, "    unlisted_groups: allow\n", "", trusted(t, `"com.acme.*"`, acme)),
		"present": pgpRule(t, config.FailOpen, "", "  require: present\n", trusted(t, `"com.acme.*"`, acme)),
		"several": pgpRule(t, config.FailOpen, "", "", trusted(t, `"*"`, other), trusted(t, `"com.acme.*", com.acme`, rsa), trusted(t, `com.acme.app`, acme)),
		"sha1":    pgpRule(t, config.FailOpen, "", "", trusted(t, `"*"`, sha1Key)),
		"expired": pgpRule(t, config.FailOpen, "", "", trusted(t, `"*"`, expired)),
	}
	wrong := acme.DetachSign(t, []byte("another jar"), true)
	for name, tc := range map[string]struct {
		rule, group string
		asc         []byte
		want        policy.Verdict
		reason      string
	}{
		"good":                   {"default", "com.acme.app", acme.DetachSign(t, jar, true), policy.Allow, "verified OpenPGP signature by key " + fmt.Sprintf("%X", acme.Fingerprint())},
		"good, binary":           {"default", "com.acme.app", acme.DetachSign(t, jar, false), policy.Allow, "verified OpenPGP"},
		"other bytes":            {"default", "com.acme.app", wrong, policy.Deny, "is not good"},
		"other bytes, lenient":   {"missing", "com.acme.app", wrong, policy.Deny, "is not good"},
		"unknown key":            {"default", "com.acme.app", other.DetachSign(t, jar, true), policy.Deny, "by no key the rule trusts"},
		"unknown key, lenient":   {"missing", "com.acme.app", other.DetachSign(t, jar, true), policy.Deny, "by no key the rule trusts"},
		"not a signature":        {"missing", "com.acme.app", []byte("<html>"), policy.Deny, "is not good"},
		"empty":                  {"missing", "com.acme.app", []byte{}, policy.Deny, "is not good"},
		"huge":                   {"missing", "com.acme.app", bytes.Repeat([]byte{'a'}, provenance.MaxPGPSignatureBytes+1), policy.Deny, "larger than"},
		"missing":                {"default", "com.acme.app", nil, policy.Deny, "no OpenPGP signature (lib-1.0.0.jar.asc)"},
		"missing, lenient":       {"missing", "com.acme.app", nil, policy.Allow, "no OpenPGP signature"},
		"unlisted":               {"missing", "org.other", acme.DetachSign(t, jar, true), policy.Deny, `no OpenPGP key for groupId "org.other"`},
		"unlisted, lenient":      {"listed", "org.other", nil, policy.Allow, "unlisted_groups: allow"},
		"listed, lenient":        {"listed", "com.acme.app", nil, policy.Deny, "no OpenPGP signature"},
		"the group itself":       {"default", "com.acme", acme.DetachSign(t, jar, true), policy.Deny, "no OpenPGP key"},
		"a prefix, not a parent": {"default", "com.acmecorp.app", acme.DetachSign(t, jar, true), policy.Deny, "no OpenPGP key"},
		"present":                {"present", "com.acme.app", wrong, policy.Allow, "not verified"},
		"exact entry":            {"several", "com.acme.app", acme.DetachSign(t, jar, true), policy.Allow, "verified"},
		"exact entry decides":    {"several", "com.acme.app", rsa.DetachSign(t, jar, true), policy.Deny, "by no key"},
		"longest entry":          {"several", "com.acme.web.ui", rsa.DetachSign(t, jar, true), policy.Allow, "verified"},
		"longest entry decides":  {"several", "com.acme.web.ui", other.DetachSign(t, jar, true), policy.Deny, "by no key"},
		"any group":              {"several", "org.other", other.DetachSign(t, jar, true), policy.Allow, "verified"},
		"SHA-1":                  {"sha1", "org.other", sha1Key.DetachSign(t, jar, true), policy.Deny, "is not good"},
		"signed before expiry":   {"expired", "org.other", expired.DetachSign(t, jar, true), policy.Allow, "verified"},
		"signed after expiry":    {"expired", "org.other", expired.DetachSignAt(t, jar, time.Now().Add(-time.Hour)), policy.Deny, "is not good"},
	} {
		t.Run(name, func(t *testing.T) {
			res := w.judgeJar(t, rules[tc.rule], mavenCoords(tc.group), tc.asc)
			wantVerdict(t, res, tc.want, tc.reason)
		})
	}
}

// A lookup that fails goes to on_error; a signature that is known to exist
// and cannot be read or checked refuses whatever on_error says.
func TestPGPRuleFailures(t *testing.T) {
	w := newWorld(t)
	acme := testutil.NewPGPKey(t)
	d := w.putBlob(t, jar)
	asc := w.putBlob(t, acme.DetachSign(t, jar, true))
	gone := "sha256:" + strings.Repeat("ab", 32)
	lookup := func(sig provenance.PGPSignature, err error) context.Context {
		return provenance.WithPGPSignature(t.Context(), mavenLib, d, func(context.Context) (provenance.PGPSignature, error) { return sig, err })
	}
	down := errors.New("upstream is down")
	for name, tc := range map[string]struct {
		ctx          context.Context
		open, closed policy.Verdict
		reason       string
	}{
		"upstream down":     {lookup(provenance.PGPSignature{}, down), policy.Allow, policy.Deny, "upstream is down"},
		"not looked up":     {t.Context(), policy.Allow, policy.Deny, "was not looked up"},
		"unreadable":        {lookup(provenance.PGPSignature{}, fmt.Errorf("%w: truncated", provenance.ErrEvidenceUnreadable)), policy.Deny, policy.Deny, "truncated"},
		"signature gone":    {lookup(provenance.PGPSignature{Signature: gone, Subject: d}, nil), policy.Deny, policy.Deny, "could not be checked"},
		"of something else": {lookup(provenance.PGPSignature{Signature: asc, Subject: gone}, nil), policy.Deny, policy.Deny, "looked up for"},
	} {
		for onError, want := range map[string]policy.Verdict{config.FailOpen: tc.open, config.FailClosed: tc.closed} {
			// missing: allow must not cover any of them.
			r := pgpRule(t, onError, "    missing: allow\n", "", trusted(t, `"*"`, acme))
			res, err := engine(t, w.facts, 0, r).Evaluate(tc.ctx, mavenLib, mavenFile(d, jarName))
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != want || !strings.Contains(res.Rules[0].Reason, tc.reason) {
				t.Errorf("%s, %s: %s %q, want %s with %q", name, onError, res.Verdict, res.Rules[0].Reason, want, tc.reason)
			}
		}
	}
}

// A deploy sends a file before its signature: the file is let in, and the
// signature is judged when it arrives.
func TestPGPRulePublish(t *testing.T) {
	w := newWorld(t)
	acme, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	eng := engine(t, w.facts, 0, pgpRule(t, config.FailClosed, "", "", trusted(t, `"com.acme.*"`, acme)))
	d := w.putBlob(t, jar)
	publish := func(ctx context.Context, c coord.Coordinates, digest, name string) policy.Result {
		res, err := eng.EvaluatePublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: digest, ArtifactName: name})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	wantVerdict(t, publish(t.Context(), mavenLib, d, jarName), policy.Allow, "judged when it is read")
	wantVerdict(t, publish(t.Context(), mavenCoords("org.other"), d, jarName), policy.Deny, "no OpenPGP key")
	for _, tc := range []struct {
		key  *testutil.PGPKey
		want policy.Verdict
		why  string
	}{{acme, policy.Allow, "verified"}, {other, policy.Deny, "by no key"}} {
		asc := w.putBlob(t, tc.key.DetachSign(t, jar, true))
		ctx := provenance.WithPGPSignature(t.Context(), mavenLib, asc, func(context.Context) (provenance.PGPSignature, error) {
			return provenance.PGPSignature{Signature: asc, Subject: d, Hosted: true}, nil
		})
		wantVerdict(t, publish(ctx, mavenLib, asc, jarName+".asc"), tc.want, tc.why)
		// Its file is not stored: checked when that is read.
		wantVerdict(t, publish(t.Context(), mavenLib, asc, jarName+".asc"), policy.Allow, "judged when it is read")
	}
}

// Before the file is fetched the rule allows, under a cache key that never
// answers for the file.
func TestPGPRuleContentPending(t *testing.T) {
	w := newWorld(t)
	acme := testutil.NewPGPKey(t)
	eng := engine(t, w.facts, time.Hour, pgpRule(t, config.FailClosed, "", "", trusted(t, `"*"`, acme)))
	if !eng.NeedsContent(config.FormatMaven) || eng.NeedsContent(config.FormatNPM) {
		t.Fatal("NeedsContent is for Maven, and only Maven")
	}
	pending := policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, ArtifactName: jarName, ContentPending: true}, nil
	})
	d := w.putBlob(t, jar)
	ctx := provenance.WithPGPSignature(t.Context(), mavenLib, d, func(context.Context) (provenance.PGPSignature, error) {
		return provenance.PGPSignature{Subject: d}, nil
	})
	for range 2 {
		for _, tc := range []struct {
			p    policy.Provider
			want policy.Verdict
		}{{pending, policy.Allow}, {mavenFile("", jarName), policy.Deny}, {mavenFile(d, jarName), policy.Deny}, {mavenFile("", jarName+".asc"), policy.Allow}} {
			res, err := eng.Evaluate(ctx, mavenLib, tc.p)
			if err != nil || res.Verdict != tc.want {
				t.Fatalf("verdict = %s (%s), %v, want %s", res.Verdict, res.Reason, err, tc.want)
			}
		}
	}
}

// refusal_ttl remembers a proxied file's refusal, and never a hosted one's:
// the signature is deployed after the file.
func TestPGPRuleRefusalTTL(t *testing.T) {
	w := newWorld(t)
	acme := testutil.NewPGPKey(t)
	d := w.putBlob(t, jar)
	for _, hosted := range []bool{false, true} {
		eng := engine(t, w.facts, time.Hour, pgpRule(t, config.FailClosed, "", "  refusal_ttl: 1m\n", trusted(t, `"*"`, acme)))
		lookups := 0
		ctx := provenance.WithPGPSignature(t.Context(), mavenLib, d, func(context.Context) (provenance.PGPSignature, error) {
			lookups++
			return provenance.PGPSignature{Subject: d, Hosted: hosted}, nil
		})
		for range 2 {
			res, err := eng.Evaluate(ctx, mavenLib, mavenFile(d, jarName))
			if err != nil || !res.Refused() {
				t.Fatalf("%+v, %v", res, err)
			}
		}
		if want := map[bool]int{false: 1, true: 2}[hosted]; lookups != want {
			t.Errorf("hosted %t: %d lookups, want %d", hosted, lookups, want)
		}
	}
}

// A rule that names other signers too allows on either, and missing: allow
// covers a file with no evidence at all, not one whose bundle is refused.
func TestPGPRuleWithIdentities(t *testing.T) {
	acme, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	identities := "  identities:\n    - {issuer: \"" + release.Issuer + "\", subject: \"" + release.Subject + "\"}\n"
	subject := fakesigstore.SHA256Subject(jarName, jar)
	good, bad := attest(t, release, subject), attest(t, attacker, subject)
	goodASC, badASC := acme.DetachSign(t, jar, true), other.DetachSign(t, jar, true)
	for name, tc := range map[string]struct {
		missing string
		bundle  []byte
		asc     []byte
		want    policy.Verdict
	}{
		"signature":                     {"refuse", nil, goodASC, policy.Allow},
		"bundle":                        {"refuse", good, nil, policy.Allow},
		"bundle beside a bad signature": {"refuse", good, badASC, policy.Allow},
		"neither":                       {"refuse", nil, nil, policy.Deny},
		"neither, lenient":              {"allow", nil, nil, policy.Allow},
		"bad bundle, lenient":           {"allow", bad, nil, policy.Deny},
		"bad signature, lenient":        {"allow", nil, badASC, policy.Deny},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			if tc.bundle != nil {
				w.put(t, mavenLib, pypiDigest(jar), tc.bundle)
			}
			r := pgpRule(t, config.FailClosed, "    missing: "+tc.missing+"\n", identities, trusted(t, `"*"`, acme))
			wantVerdict(t, w.judgeJar(t, r, mavenLib, tc.asc), tc.want, "")
		})
	}
}

// The block says nothing about another ecosystem: there the rule finds no
// signer it trusts, whatever missing says.
func TestPGPRuleOtherEcosystem(t *testing.T) {
	w := newWorld(t)
	r := pgpRule(t, config.FailClosed, "    missing: allow\n    unlisted_groups: allow\n", "", trusted(t, `"*"`, testutil.NewPGPKey(t)))
	res, err := engine(t, w.facts, 0, r).Evaluate(t.Context(), npmLib, info(npmDigest(tarball), ""))
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, res, policy.Deny, "no signature covers")
}
