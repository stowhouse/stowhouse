package maven

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// pgpRule is a signature rule that trusts k for the tests' groupId.
func pgpRule(t *testing.T, k *testutil.PGPKey, missing string) config.Rule {
	t.Helper()
	return config.Rule{Name: "signed", Type: provenance.RuleSignature, OnError: config.FailClosed, Params: &provenance.SignatureParams{
		PGP: &provenance.PGPParams{Missing: missing,
			TrustedKeys: []provenance.PGPTrustedKeys{{Groups: []string{group}, Keys: []string{string(k.ArmoredPublicKey(t))}}}}}}
}

func libFile(version, suffix string) string {
	return fakeupstream.MavenFile(group, artifact, version, suffix)
}

// upstreamFile is the body of p on the fake upstream.
func (e *env) upstreamFile(t *testing.T, p string) []byte {
	t.Helper()
	direct := env{repoURL: e.up.URL}
	resp, body := direct.get(t, "/"+p)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upstream %s = %d", p, resp.StatusCode)
	}
	return body
}

// A proxied file is served on the good signature upstream has beside it,
// which is fetched before the file is served and kept.
func TestProxyPGPSignature(t *testing.T) {
	key, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	jar := libFile("1.0", ".jar")
	for name, tc := range map[string]struct {
		missing string
		asc     func(e *env, body []byte)
		want    int
		reason  string
	}{
		"good": {"", func(e *env, b []byte) { e.up.SetFile(jar+".asc", key.DetachSign(t, b, true), old) }, http.StatusOK, ""},
		"no checksum beside it": {"", func(e *env, b []byte) {
			e.up.SetFile(jar+".asc", key.DetachSign(t, b, true), old)
			e.up.RemoveChecksums(jar + ".asc")
		}, http.StatusOK, ""},
		"another key":     {"allow", func(e *env, b []byte) { e.up.SetFile(jar+".asc", other.DetachSign(t, b, true), old) }, http.StatusForbidden, "by no key"},
		"other bytes":     {"allow", func(e *env, _ []byte) { e.up.SetFile(jar+".asc", key.DetachSign(t, []byte("x"), true), old) }, http.StatusForbidden, "not good"},
		"too large":       {"allow", func(e *env, _ []byte) { e.up.SetFile(jar+".asc", make([]byte, 1<<20), old) }, http.StatusForbidden, "could not be read"},
		"missing":         {"", func(*env, []byte) {}, http.StatusForbidden, "no OpenPGP signature"},
		"missing allowed": {"allow", func(*env, []byte) {}, http.StatusOK, ""},
		"unreachable":     {"allow", func(e *env, _ []byte) { e.up.Fail(jar+".asc", http.StatusBadGateway) }, http.StatusForbidden, "signature"},
		"wrong checksum": {"allow", func(e *env, b []byte) {
			e.up.SetFile(jar+".asc", other.DetachSign(t, b, true), old)
			e.up.Tamper(jar+".asc", key.DetachSign(t, b, true))
		}, http.StatusForbidden, "could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{rules: []config.Rule{pgpRule(t, key, tc.missing)}})
			e.add(t, "1.0", old)
			body := e.upstreamFile(t, jar)
			tc.asc(e, body)
			for range 2 {
				for _, m := range []string{http.MethodHead, http.MethodGet} {
					resp, got := e.do(t, m, "/"+jar, nil)
					if resp.StatusCode != tc.want {
						t.Fatalf("%s = %d %s, want %d", m, resp.StatusCode, got, tc.want)
					}
					if m == http.MethodGet && !strings.Contains(string(got), tc.reason) {
						t.Errorf("body = %s, want %q", got, tc.reason)
					}
				}
			}
			if resp, _ := e.get(t, "/"+jar+".sha1"); resp.StatusCode != tc.want {
				t.Errorf("the checksum = %d, want %d as the file", resp.StatusCode, tc.want)
			}
			if name == "good" {
				// The signature itself is served, and from the cache.
				n := len(e.up.Requests())
				if resp, _ := e.get(t, "/"+jar+".asc"); resp.StatusCode != http.StatusOK || len(e.up.Requests()) != n {
					t.Errorf(".asc = %d after %d more requests", resp.StatusCode, len(e.up.Requests())-n)
				}
			}
		})
	}
}

// The POM is judged as every other file is, by its own signature: one
// file's verdict never answers for another's.
func TestProxyPGPSignaturePerFile(t *testing.T) {
	key := testutil.NewPGPKey(t)
	e := newEnv(t, envOptions{rules: []config.Rule{pgpRule(t, key, "")}})
	e.add(t, "1.0", old)
	jar, pom := libFile("1.0", ".jar"), libFile("1.0", ".pom")
	sig := key.DetachSign(t, e.upstreamFile(t, jar), true)
	e.up.SetFile(jar+".asc", sig, old)
	e.up.SetFile(pom+".asc", sig, old)
	for range 2 {
		if resp, _ := e.get(t, "/"+jar); resp.StatusCode != http.StatusOK {
			t.Errorf("jar = %d", resp.StatusCode)
		}
		if resp, _ := e.get(t, "/"+pom); resp.StatusCode != http.StatusForbidden {
			t.Errorf("pom with the jar's signature = %d, want 403", resp.StatusCode)
		}
	}
}

// A version another rule refuses is not fetched, nor is its signature; and
// without a pgp block nothing asks for a signature.
func TestProxyPGPSignatureFetches(t *testing.T) {
	key := testutil.NewPGPKey(t)
	jar := "/" + libFile("1.0", ".jar")
	for name, tc := range map[string]struct {
		rules []config.Rule
		want  int
		never string
	}{
		"refused by another rule": {[]config.Rule{pgpRule(t, key, ""), minAge(7 * 24 * time.Hour)}, http.StatusForbidden, jar},
		"no pgp block":            {[]config.Rule{minAge(time.Hour)}, http.StatusOK, jar + ".asc"},
	} {
		e := newEnv(t, envOptions{rules: tc.rules})
		published := old
		if tc.want != http.StatusOK {
			published = time.Now().Add(-time.Hour)
		}
		e.add(t, "1.0", published)
		if resp, _ := e.get(t, jar); resp.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d", name, resp.StatusCode, tc.want)
		}
		got := e.up.Requests()
		if slices.Contains(got, tc.never) || slices.Contains(got, jar+".asc") {
			t.Errorf("%s: requests = %q", name, got)
		}
	}
}

// newSignedHostedEnv is newHostedEnv whose releases repository has rule.
func newSignedHostedEnv(t *testing.T, rule config.Rule) *hostedEnv {
	t.Helper()
	e := newHostedEnv(t)
	for _, repo := range []string{"releases", "redeploy"} {
		eng, err := policy.New(policy.Options{Repo: repo, Rules: []config.Rule{rule}, DecisionCacheTTL: time.Hour, Store: e.store,
			Facts: provenance.NewFacts(nil, e.blobs, &sigstore.TrustedRoot{})})
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo].deps.Policy = eng
		// The publish check is hosted.Repo's, which has its own engine.
		h, err := Format{}.NewHostedHandler(e.repos[repo], e.raw[repo].deps)
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo] = h.(*HostedHandler)
		e.h[repo] = e.raw[repo].deps.Auth.WritableMiddleware(repo, h)
	}
	return e
}

// mvn deploy uploads a file before its signature. The file is accepted and
// not served until a good signature follows; a wrong signature is refused
// when it arrives.
func TestHostedPGPSignature(t *testing.T) {
	key, other := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	e := newSignedHostedEnv(t, pgpRule(t, key, ""))
	jar, pom := libFile("1.0", ".jar"), libFile("1.0", ".pom")
	e.put("releases", jar, "jar bytes", http.StatusCreated)
	e.put("releases", jar+".sha1", hexSum("sha1", []byte("jar bytes")), http.StatusCreated)
	if body := e.get("releases", jar, http.StatusForbidden); !strings.Contains(body, "no OpenPGP signature") {
		t.Errorf("before its signature: %s", body)
	}
	e.put("releases", jar+".asc", string(other.DetachSign(t, []byte("jar bytes"), true)), http.StatusForbidden)
	e.put("releases", jar+".asc", string(key.DetachSign(t, []byte("other"), true)), http.StatusForbidden)
	e.get("releases", jar, http.StatusForbidden)
	asc := string(key.DetachSign(t, []byte("jar bytes"), true))
	e.put("releases", jar+".asc", asc, http.StatusCreated)
	if got := e.get("releases", jar, http.StatusOK); got != "jar bytes" {
		t.Errorf("jar = %q", got)
	}
	if got := e.get("releases", jar+".asc", http.StatusOK); got != asc {
		t.Errorf(".asc = %q", got)
	}
	// Each file needs its own.
	e.put("releases", pom, "<project/>", http.StatusCreated)
	e.get("releases", pom, http.StatusForbidden)

	// A signature that arrives first is judged when the file is read.
	early := libFile("2.0", ".jar")
	e.put("releases", early+".asc", string(other.DetachSign(t, []byte("jar bytes"), true)), http.StatusCreated)
	e.put("releases", early, "jar bytes", http.StatusCreated)
	if body := e.get("releases", early, http.StatusForbidden); !strings.Contains(body, "by no key") {
		t.Errorf("jar beside another's signature: %s", body)
	}
}

// Replacing a file or its signature is judged anew: a cached allow of the
// old pair does not answer.
func TestHostedPGPSignatureRedeploy(t *testing.T) {
	key := testutil.NewPGPKey(t)
	e := newSignedHostedEnv(t, pgpRule(t, key, ""))
	jar := libFile("1.0", ".jar")
	sign := func(body string, want int) {
		e.put("redeploy", jar+".asc", string(key.DetachSign(t, []byte(body), true)), want)
	}
	e.put("redeploy", jar, "one", http.StatusCreated)
	sign("one", http.StatusCreated)
	e.get("redeploy", jar, http.StatusOK)
	e.put("redeploy", jar, "two", http.StatusOK)
	e.get("redeploy", jar, http.StatusForbidden)
	sign("two", http.StatusOK)
	e.get("redeploy", jar, http.StatusOK)
}

// The generated metadata of a SNAPSHOT is no file anyone signed.
func TestHostedPGPSignatureSnapshot(t *testing.T) {
	key := testutil.NewPGPKey(t)
	e := newSignedHostedEnv(t, pgpRule(t, key, ""))
	dir := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/1.0-SNAPSHOT/"
	jar := dir + artifact + "-1.0-20261127.100000-1.jar"
	e.put("releases", jar, "jar bytes", http.StatusCreated)
	e.put("releases", jar+".asc", string(key.DetachSign(t, []byte("jar bytes"), true)), http.StatusCreated)
	e.get("releases", dir+"maven-metadata.xml", http.StatusOK)
	e.get("releases", jar, http.StatusOK)
}

// A licence rule that reads POMs and a pgp block judge the same files
// (ADR 0090): the licence rule leaves the POM to be served and refuses the
// jar, the signature decides about each file, and no verdict, remembered or
// not, answers for another file.
func TestProxyPGPSignatureWithPOMLicence(t *testing.T) {
	key := testutil.NewPGPKey(t)
	for name, tc := range map[string]struct {
		licence          string
		signJar, signPOM bool
		jar, pom         int
	}{
		"both good":           {"MIT", true, true, http.StatusOK, http.StatusOK},
		"licence refused":     {"GPL-3.0-only", true, true, http.StatusForbidden, http.StatusOK},
		"unsigned jar":        {"MIT", false, true, http.StatusForbidden, http.StatusOK},
		"unsigned POM":        {"MIT", true, false, http.StatusOK, http.StatusForbidden},
		"neither rule passes": {"GPL-3.0-only", false, false, http.StatusForbidden, http.StatusForbidden},
	} {
		for _, pomFirst := range []bool{true, false} {
			e := newEnv(t, envOptions{rules: []config.Rule{licenceRule("", config.LicenceSourcePOM), pgpRule(t, key, "")}})
			e.add(t, "1.0", old)
			jar, pom := libFile("1.0", ".jar"), libFile("1.0", ".pom")
			body := []byte(pomXML("", tc.licence))
			e.up.SetFile(pom, body, old)
			if tc.signPOM {
				e.up.SetFile(pom+".asc", key.DetachSign(t, body, true), old)
			}
			if tc.signJar {
				e.up.SetFile(jar+".asc", key.DetachSign(t, e.upstreamFile(t, jar), true), old)
			}
			files := []string{jar, pom}
			if pomFirst {
				slices.Reverse(files)
			}
			for range 2 {
				for _, f := range files {
					want := tc.jar
					if f == pom {
						want = tc.pom
					}
					if resp, got := e.get(t, "/"+f); resp.StatusCode != want {
						t.Errorf("%s, POM first %v: %s = %d %s, want %d", name, pomFirst, f, resp.StatusCode, got, want)
					}
				}
			}
		}
	}
}

// A rule's packages (ADR 0113) leave other artifacts unchecked: their
// signature is not even asked for.
func TestProxyPGPSignatureScopedRule(t *testing.T) {
	for name, tc := range map[string]struct {
		packages []string
		want     int
	}{"covered": {[]string{group + ":*"}, http.StatusForbidden}, "another": {[]string{"org.other:*"}, http.StatusOK}} {
		t.Run(name, func(t *testing.T) {
			rule := pgpRule(t, testutil.NewPGPKey(t), "")
			rule.Packages = tc.packages
			e := newEnv(t, envOptions{rules: []config.Rule{rule}})
			e.add(t, "1.0", old)
			jar := libFile("1.0", ".jar")
			for range 2 {
				if resp, body := e.get(t, "/"+jar); resp.StatusCode != tc.want {
					t.Fatalf("GET = %d %.200s, want %d", resp.StatusCode, body, tc.want)
				}
			}
			asked := slices.ContainsFunc(e.up.Requests(), func(r string) bool { return strings.Contains(r, ".jar.asc") })
			if asked != (tc.want == http.StatusForbidden) {
				t.Errorf("signature asked for: %v", asked)
			}
		})
	}
}
