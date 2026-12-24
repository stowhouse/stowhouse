package maven

import (
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func pomPath(v string) string { return fakeupstream.MavenFile(group, artifact, v, ".pom") }

// TestListingTimesOnlyNewestVersions checks that a listing fetches POMs
// for its newest versions only, and that the older ones are judged with an
// unknown publish time: on_error decides them.
func TestListingTimesOnlyNewestVersions(t *testing.T) {
	for _, onError := range []string{config.FailOpen, config.FailClosed} {
		t.Run(onError, func(t *testing.T) {
			rule := minAge(7 * 24 * time.Hour)
			rule.OnError = onError
			e := newEnv(t, envOptions{rules: []config.Rule{rule}})
			e.handler.timedVersions = 2
			for i, v := range []string{"1.0", "1.1", "2.0", "2.1"} {
				e.add(t, v, old.Add(time.Duration(i)*time.Hour))
			}
			resp, body := e.get(t, metaPath)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			want := []string{"1.0", "1.1", "2.0", "2.1"}
			if onError == config.FailClosed {
				want = []string{"2.0", "2.1"}
			}
			if got := versionsOf(t, body).versions; !slices.Equal(got, want) {
				t.Errorf("versions %v, want %v", got, want)
			}
			for _, v := range []string{"1.0", "1.1"} {
				if n := len(e.upstreamRequests(pomPath(v))); n != 0 {
					t.Errorf("POM of old version %s fetched %d times", v, n)
				}
			}
			for _, v := range []string{"2.0", "2.1"} {
				if n := len(e.upstreamRequests(pomPath(v))); n != 1 {
					t.Errorf("POM of new version %s fetched %d times, want 1", v, n)
				}
			}
		})
	}
}

// TestListingPOMFailureIsPerVersion checks that one POM that cannot be
// fetched decides only its own version, by on_error, not the listing.
func TestListingPOMFailureIsPerVersion(t *testing.T) {
	for _, onError := range []string{config.FailOpen, config.FailClosed} {
		t.Run(onError, func(t *testing.T) {
			rule := minAge(7 * 24 * time.Hour)
			rule.OnError = onError
			e := newEnv(t, envOptions{rules: []config.Rule{rule}})
			e.add(t, "1.0", old)
			e.add(t, "1.1", old)
			e.up.Fail(pomPath("1.1"), http.StatusInternalServerError)
			resp, body := e.get(t, metaPath)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			want := []string{"1.0", "1.1"}
			if onError == config.FailClosed {
				want = []string{"1.0"}
			}
			if got := versionsOf(t, body).versions; !slices.Equal(got, want) {
				t.Errorf("versions %v, want %v", got, want)
			}
		})
	}
}

func TestMissingPOMIsNegativelyCached(t *testing.T) {
	e := newEnv(t, envOptions{})
	jar := "/" + fakeupstream.MavenFile(group, "nopom", "1.0", ".jar")
	for range 3 {
		if r, _ := e.get(t, jar); r.StatusCode != http.StatusNotFound {
			t.Fatalf("status %d", r.StatusCode)
		}
	}
	if n := len(e.upstreamRequests("nopom-1.0.pom")); n != 1 {
		t.Errorf("missing POM asked of upstream %d times, want 1", n)
	}
}

func TestVerifyPrefersStrongestChecksum(t *testing.T) {
	jar := fakeupstream.MavenFile(group, artifact, "1.0", ".jar")
	for _, tc := range []struct {
		published []string
		want      string
	}{
		{[]string{"sha512", "sha256", "sha1"}, "sha512"},
		{[]string{"sha256", "sha1"}, "sha256"},
		{[]string{"sha1"}, "sha1"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			e.up.PublishChecksums(tc.published...)
			e.add(t, "1.0", old)
			if r, b := e.get(t, jarPath("1.0")); r.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", r.StatusCode, b)
			}
			if !strings.Contains(e.logs.String(), `"verified_by":"`+tc.want+`"`) {
				t.Errorf("not verified by %s:\n%s", tc.want, e.logs.String())
			}
			for _, algo := range verifyAlgorithms {
				n := len(e.upstreamRequests(jar + "." + algo))
				stronger := slices.Index(verifyAlgorithms, algo) < slices.Index(verifyAlgorithms, tc.want)
				switch {
				case algo == tc.want && n != 1, stronger && n != 1:
					t.Errorf(".%s asked %d times, want 1", algo, n)
				case !stronger && algo != tc.want && n != 0:
					t.Errorf(".%s asked %d times, want 0 (a stronger checksum was found)", algo, n)
				}
			}

			// Tampered bytes fail against that checksum.
			t2 := newEnv(t, envOptions{})
			t2.up.PublishChecksums(tc.published...)
			t2.add(t, "1.0", old)
			t2.up.Tamper(jar, []byte("evil"))
			if r, _ := t2.get(t, jarPath("1.0")); r.StatusCode != http.StatusBadGateway {
				t.Errorf("tampered: %d", r.StatusCode)
			}
			if !auditDenied(t, t2, libCoord+"@1.0", "."+tc.want) {
				t.Errorf("refusal does not name .%s", tc.want)
			}
		})
	}
}

func TestMalformedChecksumIsNotCached(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.add(t, "1.0", old)
	jar := fakeupstream.MavenFile(group, artifact, "1.0", ".jar")
	e.up.SetFile(jar+".sha1", []byte("<html>gateway error</html>"), old)
	if r, b := e.get(t, jarPath("1.0")); r.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "malformed") {
		t.Fatalf("malformed checksum: %d %s", r.StatusCode, b)
	}
	// Upstream fixes it, in BSD form: the next request asks again.
	sum := hexSum("sha1", fetchFake(t, e.up.URL+"/"+jar))
	e.up.SetFile(jar+".sha1", []byte("SHA1 (lib-1.0.jar) = "+sum+"\n"), old)
	if r, b := e.get(t, jarPath("1.0")); r.StatusCode != http.StatusOK {
		t.Fatalf("after the fix: %d %s", r.StatusCode, b)
	}
	if n := len(e.upstreamRequests(jar + ".sha1")); n != 2 {
		t.Errorf(".sha1 asked %d times, want 2 (the malformed one must not stay cached)", n)
	}
}

// fetchFake reads url from a fake upstream directly.
func fetchFake(t *testing.T, url string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRequireChecksumsOff(t *testing.T) {
	e := newEnv(t, envOptions{optionalChecksums: true})
	e.add(t, "1.0", old)
	e.up.RemoveChecksums(fakeupstream.MavenFile(group, artifact, "1.0", ".jar"))
	if r, b := e.get(t, jarPath("1.0")); r.StatusCode != http.StatusOK || string(b[:2]) != "PK" {
		t.Fatalf("unverified jar with require_checksums false: %d", r.StatusCode)
	}
	if !strings.Contains(e.logs.String(), "unverified") {
		t.Error("serving an unverified file is not logged")
	}
	// A published checksum is still checked.
	e.add(t, "1.1", old)
	e.up.Tamper(fakeupstream.MavenFile(group, artifact, "1.1", ".jar"), []byte("evil"))
	if r, _ := e.get(t, jarPath("1.1")); r.StatusCode != http.StatusBadGateway {
		t.Errorf("tampered jar with require_checksums false: %d", r.StatusCode)
	}
}

func TestMaxArtifactBytes(t *testing.T) {
	e := newEnv(t, envOptions{maxArtifactBytes: 16})
	e.add(t, "1.0", old)
	if r, b := e.get(t, jarPath("1.0")); r.StatusCode != http.StatusBadGateway || !strings.Contains(string(b), "larger than the configured limit") {
		t.Errorf("jar over max_artifact_bytes: %d %s", r.StatusCode, b)
	}
}

func TestMetadataChecksumsMatchRenderedBody(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}})
	e.add(t, "1.0", old)
	e.add(t, "1.1", time.Now())
	_, body := e.get(t, metaPath)
	m := versionsOf(t, body)
	if m.lastUpdated <= old.Format(lastUpdatedLayout) || len(m.lastUpdated) != len(lastUpdatedLayout) {
		t.Errorf("lastUpdated %q of a filtered listing is not the render-input time", m.lastUpdated)
	}
	for _, algo := range checksums {
		if _, sum := e.get(t, metaPath+"."+algo); string(sum) != hexSum(algo, body) {
			t.Errorf("%s of the metadata does not match the body served", algo)
		}
	}
	if n := auditCount(t, e, "decision", libCoord+"@1.1"); n != 1 {
		t.Errorf("%d refusal events for the listing and its checksums, want 1 (one rendering)", n)
	}

	// Nothing filtered and latest/release unchanged: upstream's lastUpdated stays.
	e2 := newEnv(t, envOptions{})
	e2.add(t, "1.0", old)
	if got := versionsOf(t, getBody(t, e2, metaPath)).lastUpdated; got != old.Format(lastUpdatedLayout) {
		t.Errorf("unchanged listing lastUpdated %q, want upstream's %q", got, old.Format(lastUpdatedLayout))
	}
}

func getBody(t *testing.T, e *env, p string) []byte {
	t.Helper()
	_, b := e.get(t, p)
	return b
}

func TestReleaseSkipsPreReleases(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.add(t, "1.0", old)
	e.add(t, "2.0-rc1", old)
	m := versionsOf(t, getBody(t, e, metaPath))
	if m.latest != "2.0-rc1" || m.release != "1.0" {
		t.Errorf("latest %q release %q, want 2.0-rc1 and 1.0", m.latest, m.release)
	}
	e2 := newEnv(t, envOptions{})
	e2.add(t, "1.0-alpha1", old)
	e2.add(t, "1.0-beta1", old)
	if m := versionsOf(t, getBody(t, e2, metaPath)); m.release != "1.0-beta1" || m.latest != "1.0-beta1" {
		t.Errorf("only pre-releases: latest %q release %q", m.latest, m.release)
	}
}

func TestVersionLevelMetadataIsNotFound(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.up.SetMetadata(group+"."+artifact, "1.0", []byte(`<metadata><groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></metadata>`))
	if r, b := e.get(t, "/org/example/lib/1.0/maven-metadata.xml"); r.StatusCode != http.StatusNotFound {
		t.Errorf("version-level metadata: %d %s", r.StatusCode, b)
	}
}

func TestListingCacheExpiryAndBound(t *testing.T) {
	c := newListingCache()
	now := time.Now()
	c.put("a", rendering{body: []byte("a"), expires: now.Add(time.Second)}, now)
	if _, ok := c.get("a", now, 0); !ok {
		t.Fatal("fresh entry missing")
	}
	if _, ok := c.get("a", now.Add(2*time.Second), 0); ok {
		t.Error("expired entry returned")
	}
	if _, ok := c.get("a", now.Add(2*time.Second), checksumGrace); !ok {
		t.Error("expired entry not returned within the checksum grace")
	}
	if _, ok := c.get("a", now.Add(time.Second+checksumGrace+time.Millisecond), checksumGrace); ok {
		t.Error("entry returned past the checksum grace")
	}
	if _, ok := c.entries["a"]; ok {
		t.Error("entry past the checksum grace not dropped")
	}
	for i := range maxCachedListings {
		c.put(strconv.Itoa(i), rendering{expires: now.Add(time.Duration(i%2) * time.Hour)}, now)
	}
	c.put("new", rendering{expires: now.Add(time.Hour)}, now.Add(time.Minute))
	if _, ok := c.get("new", now.Add(time.Minute), 0); !ok || len(c.entries) > maxCachedListings {
		t.Errorf("after eviction: %d entries", len(c.entries))
	}
	for i := range maxCachedListings {
		c.put("x"+strconv.Itoa(i), rendering{expires: now.Add(time.Hour)}, now)
	}
	if len(c.entries) > maxCachedListings {
		t.Errorf("cache grew past its bound: %d", len(c.entries))
	}
}
