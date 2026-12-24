package server

import (
	"crypto/sha1" //nolint:gosec // The hosted store keeps SHA-1 checksums; not used for security.
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	tokenOneRepo = "stw_server_onerepo" //nolint:gosec // Test token.
	tokenPublish = "stw_server_publish" //nolint:gosec // Test token.
)

// evaluateAccessWorld serves the recorded npm and PyPI worlds to a token
// that reads everything, one for the repository npm, one for some of its
// packages and one that only writes, and to anonymous readers if anonymous.
func evaluateAccessWorld(t *testing.T, anonymous bool, change func(*config.Config)) (*running, *fakeStore, *world) {
	t.Helper()
	w := newWorld(t)
	cfg := w.configWith(t, "public", fmt.Sprintf("auth:\n  anonymous_read: %t", anonymous)+`
  tokens:
    - {name: reader, sha256: `+auth.Hash(tokenReader)+`, repositories: ["*"], scopes: [read]}
    - {name: onerepo, sha256: `+auth.Hash(tokenOneRepo)+`, repositories: [npm], scopes: [read]}
    - {name: scoped, sha256: `+auth.Hash(tokenScoped)+`, repositories: ["*"], scopes: [read], paths: ["app-*"]}
    - {name: publish, sha256: `+auth.Hash(tokenPublish)+`, repositories: ["*"], scopes: [write]}
`)
	h := config.DefaultHosted()
	cfg.Repositories = append(cfg.Repositories, config.Repository{Name: "own", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h})
	if change != nil {
		change(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	return r, store, w
}

func evaluateBody(repo string, fetch bool, coords ...string) string {
	b, _ := json.Marshal(map[string]any{"repo": repo, "coordinates": coords, "fetch": fetch})
	return string(b)
}

// TestEvaluateRequests checks who may ask, what a refusal tells and what
// bounds a request.
func TestEvaluateRequests(t *testing.T) {
	r, _, w := evaluateAccessWorld(t, false, func(c *config.Config) {
		c.Repositories = append(c.Repositories, filesRepo("files"))
	})
	const ok = "npm:app-lib@1.0.0"
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("npm:app-lib@1.0.%d", i)
		}
		return out
	}
	for _, tc := range []struct {
		name, token, body string
		code              int
		contains          string
	}{
		{"a reader", tokenReader, evaluateBody("npm", false, ok), 200, `"unknown"`},
		{"a reader of the repository", tokenOneRepo, evaluateBody("npm", false, ok), 200, `"unknown"`},
		{"anonymous", "", evaluateBody("npm", false, ok), 401, `"unauthenticated"`},
		{"an unknown token", "stw_nope", evaluateBody("npm", false, ok), 401, `"unauthenticated"`},
		{"a writer", tokenPublish, evaluateBody("npm", false, ok), 403, `"forbidden"`},
		{"another repository", tokenOneRepo, evaluateBody("pypi", false, "pypi:six@1.16.0"), 403, `"forbidden"`},
		{"a missing repository", tokenOneRepo, evaluateBody("nope", false, ok), 403, `"forbidden"`},
		{"a missing repository, to one who reads all", tokenReader, evaluateBody("nope", false, ok), 404, `"not_found"`},
		{"no coordinates", tokenReader, evaluateBody("npm", false), 400, "at least one"},
		{"no version", tokenReader, evaluateBody("npm", false, "npm:app-lib"), 400, "coordinates[0]"},
		{"not coordinates", tokenReader, evaluateBody("npm", false, ok, "app-lib"), 400, "coordinates[1]"},
		{"another ecosystem", tokenReader, evaluateBody("npm", false, "pypi:six@1.16.0"), 400, "serves npm"},
		{"a file of a tarball", tokenReader, evaluateBody("npm", false, ok+"#x"), 400, "one file"},
		{"a generic repository", tokenReader, evaluateBody("files", false, ok), 400, "generic"},
		{"the most coordinates", tokenReader, evaluateBody("npm", false, many(evaluate.MaxItems)...), 200, `"unknown"`},
		{"too many", tokenReader, evaluateBody("npm", false, many(evaluate.MaxItems+1)...), 400, "more than the 1000"},
		{"too many to fetch", tokenReader, evaluateBody("npm", true, many(evaluate.MaxFetchItems+1)...), 400, "100 with fetch"},
		{"an unknown field", tokenReader, `{"repo":"npm","coordinates":["` + ok + `"],"now":true}`, 400, "unknown field"},
		{"two objects", tokenReader, evaluateBody("npm", false, ok) + "{}", 400, "after the object"},
		{"a large body", tokenReader, `{"repo":"` + strings.Repeat("a", evaluate.MaxBodyBytes) + `"}`, 413, `"too_large"`},
	} {
		hdr := []string{"Content-Type", "application/json"}
		if tc.token != "" {
			hdr = append(hdr, bearer(tc.token)...)
		}
		code, body := r.send(t, http.MethodPost, evaluate.Path, tc.body, hdr...)
		if code != tc.code || !strings.Contains(body, tc.contains) {
			t.Errorf("%s = %d %.300s, want %d with %s", tc.name, code, body, tc.code, tc.contains)
		}
	}
	if code, _ := r.send(t, http.MethodPost, evaluate.Path, evaluateBody("npm", false, ok), bearer(tokenReader)...); code != http.StatusUnsupportedMediaType {
		t.Errorf("without a content type = %d", code)
	}
	if code, _ := r.get(t, evaluate.Path, bearer(tokenReader)...); code != http.StatusMethodNotAllowed && code != http.StatusNotFound {
		t.Errorf("GET = %d", code)
	}
	if n := len(w.npm.Requests()) + len(w.pypi.Requests()); n != 0 {
		t.Errorf("the upstreams were asked: %v %v", w.npm.Requests(), w.pypi.Requests())
	}
}

// TestEvaluateTellsNoMoreThanADownload: a token limited to some packages of
// a hosted repository learns nothing of the others, whether they exist or
// not, and on a proxy, where paths do not limit what is read, as much as a
// download tells it.
func TestEvaluateTellsNoMoreThanADownload(t *testing.T) {
	r, store, _ := evaluateAccessWorld(t, false, nil)
	for _, name := range []string{"app-lib", "secret"} {
		content := "tarball of " + name
		info, err := r.srv.blobs.Put(t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
		if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "own", Name: name, Actor: "ci", Time: time.Now(), Claim: true,
			Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
			Files: []meta.HostedFile{{Path: name + "/-/" + name + "-1.0.0.tgz", Version: "1.0.0", Digest: info.Digest, Size: int64(len(content)),
				SHA1: sum[:], Pin: info.Pin}}}); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"app-lib", "secret", "never-was"}
	for repo, want := range map[string][]evaluate.Outcome{
		"own": {evaluate.Allowed, evaluate.Forbidden, evaluate.Forbidden},
		"npm": {evaluate.Allowed, evaluate.NotFound, evaluate.NotFound},
	} {
		var reasons []string
		for i, name := range names {
			g := r.evaluated(t, tokenScoped, repo, true, "npm:"+name+"@1.0.0")[0]
			code, _ := r.get(t, "/repository/"+repo+"/"+name+"/-/"+name+"-1.0.0.tgz", bearer(tokenScoped)...)
			if g.Outcome != want[i] || code != map[evaluate.Outcome]int{evaluate.Allowed: 200, evaluate.Forbidden: 403, evaluate.NotFound: 404}[g.Outcome] {
				t.Errorf("%s of %s = %+v, want %s; a download = %d", name, repo, g, want[i], code)
			}
			if g.Outcome == evaluate.Forbidden {
				if len(g.Rules) != 0 || g.Rule != "" || g.Cached || g.Stale {
					t.Errorf("a package the token may not read = %+v", g)
				}
				reasons = append(reasons, g.Reason)
			}
		}
		if len(slices.Compact(reasons)) > 1 {
			t.Errorf("a missing package is told from one the token may not read: %q", reasons)
		}
	}
}

// TestEvaluateRecordsNothing asks about allowed, refused and unknown
// versions and compares the audit log, the metrics of what clients do and
// the versions' last use before and after.
func TestEvaluateRecordsNothing(t *testing.T) {
	r, store, _ := evaluateAccessWorld(t, true, func(c *config.Config) {
		h := config.DefaultHosted()
		c.Repositories = append(c.Repositories, config.Repository{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &h},
			config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm"}}})
	})
	seedImage(t, r, store, "images", "library/app", "1.0")
	r.get(t, "/repository/npm/app-lib/-/app-lib-1.0.0.tgz")
	metrics := func() []string {
		_, body := r.get(t, "/metrics")
		var out []string
		for _, l := range strings.Split(body, "\n") {
			for _, p := range []string{"stowhouse_http_requests", "stowhouse_policy_", "stowhouse_group_member", "stowhouse_cache_", "stowhouse_download", "stowhouse_audit_"} {
				// The requests of this test are the server's own routes'.
				if strings.HasPrefix(l, p) && !strings.Contains(l, `repo=""`) {
					out = append(out, l)
				}
			}
		}
		return out
	}
	if err := r.srv.access.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Evaluating takes a token, also where reading takes none.
	if code, body := r.send(t, http.MethodPost, evaluate.Path, evaluateBody("npm", false, "npm:app-lib@1.0.0"), "Content-Type", "application/json"); code != http.StatusUnauthorized {
		t.Errorf("anonymous, where reading is = %d %s", code, body)
	}
	beforeMetrics, beforeAudit := metrics(), r.audit.String()
	before := store.Snapshot(false)
	for _, repo := range []string{"npm", "all"} {
		got := r.evaluated(t, tokenReader, repo, true, "npm:app-lib@1.0.0", "npm:left-pad@1.3.0", "npm:fresh-lib@1.0.0", "npm:never-was@1.0.0", "npm:is-number@7.0.0")
		want := []evaluate.Outcome{evaluate.Allowed, evaluate.Refused, evaluate.Refused, evaluate.NotFound, evaluate.Allowed}
		for i, g := range got {
			if g.Outcome != want[i] {
				t.Errorf("%s: %+v, want %s", repo, g, want[i])
			}
		}
	}
	r.evaluated(t, tokenReader, "pypi", true, "pypi:six@1.16.0", "pypi:six@1.17.0")
	if got := r.evaluated(t, tokenReader, "images", false, "oci:library/app@1.0")[0]; got.Outcome != evaluate.Allowed {
		t.Errorf("a hosted image = %+v", got)
	}
	if err := r.srv.access.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := metrics(); !slices.Equal(beforeMetrics, after) {
		t.Errorf("metrics changed:\n%s", changedLines(strings.Join(beforeMetrics, "\n"), strings.Join(after, "\n")))
	}
	if after := r.audit.String(); after != beforeAudit {
		t.Errorf("audit log grew:\n%s", strings.TrimPrefix(after, beforeAudit))
	}
	if after := store.Snapshot(false); after != before {
		t.Errorf("the store changed:\n%s", changedLines(before, after))
	}
	if !strings.Contains(r.logs.String(), `"msg":"policy evaluated on request","repo":"npm","principal":"reader"`) {
		t.Errorf("no log line of the evaluation:\n%.2000s", r.logs.String())
	}
}

// TestEvaluateGroup asks a group whose hosted member holds a version its
// proxy refuses, and one whose first proxy refuses what the second has:
// the answers are those of an install through the group.
func TestEvaluateGroup(t *testing.T) {
	r, _, _ := evaluateAccessWorld(t, true, func(c *config.Config) {
		second := c.Repositories[0]
		second.Name, second.Policy = "npm2", nil
		c.Repositories = append(c.Repositories, second,
			config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm", "npm2"}}},
			config.Repository{Name: "lax", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm2", "npm"}}})
	})
	for _, repo := range []string{"all", "lax"} {
		for _, c := range [][2]string{
			{"npm:fresh-lib@1.0.0", "/fresh-lib/-/fresh-lib-1.0.0.tgz"},
			{"npm:left-pad@1.3.0", "/left-pad/-/left-pad-1.3.0.tgz"},
			{"npm:app-lib@1.0.0", "/app-lib/-/app-lib-1.0.0.tgz"},
			{"npm:never-was@1.0.0", "/never-was/-/never-was-1.0.0.tgz"},
		} {
			got := r.evaluated(t, tokenReader, repo, true, c[0])[0]
			code, body := r.get(t, "/repository/"+repo+c[1])
			want := map[int]evaluate.Outcome{200: evaluate.Allowed, 403: evaluate.Refused, 404: evaluate.NotFound}[code]
			if got.Outcome != want {
				t.Errorf("%s %s = %+v, a download = %d %.200s", repo, c[0], got, code, body)
			}
		}
	}
}

// TestEvaluateMavenPackaging asks a hosted repository about a version with
// a jar, one that is a POM alone and one that is not there.
func TestEvaluateMavenPackaging(t *testing.T) {
	r, _, _ := evaluateAccessWorld(t, false, func(c *config.Config) {
		h := config.DefaultHosted()
		c.Repositories = append(c.Repositories, config.Repository{Name: "jars", Format: config.FormatMaven, Type: config.TypeHosted, Hosted: &h})
	})
	for _, file := range []string{"lib/1.0/lib-1.0.pom", "lib/1.0/lib-1.0.jar", "bom/1.0/bom-1.0.pom"} {
		if code, body := r.send(t, http.MethodPut, "/repository/jars/com/acme/"+file, mavenContent(file), bearer(tokenPublish)...); code/100 != 2 {
			t.Fatalf("PUT %s = %d %s", file, code, body)
		}
	}
	for c, want := range map[string]evaluate.Outcome{
		"maven:com.acme:lib@1.0": evaluate.Allowed, "maven:com.acme:bom@1.0": evaluate.Allowed, "maven:com.acme:lib@2.0": evaluate.NotFound,
		"maven:com.acme:bom@1.0#bom-1.0.jar": evaluate.NotFound,
	} {
		if got := r.evaluated(t, tokenReader, "jars", false, c)[0]; got.Outcome != want || got.Coordinates != c {
			t.Errorf("%s = %+v, want %s", c, got, want)
		}
	}
}

// mavenContent is what the test above deploys as file.
func mavenContent(file string) string {
	artifact, _, _ := strings.Cut(file, "/")
	if strings.HasSuffix(file, ".jar") {
		return "a jar"
	}
	return "<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>" + artifact + "</artifactId><version>1.0</version></project>"
}

// TestEvaluateUnknown: a fact only the content or a fresh document tells
// makes the outcome unknown, and names what is missing.
func TestEvaluateUnknown(t *testing.T) {
	cargo := fakeupstream.NewCargo(t)
	cargo.Add(t, "app-lib", "1.0.0", nil, time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC))
	r, _, w := evaluateAccessWorld(t, true, func(c *config.Config) {
		c.Policy.Rules = append(c.Policy.Rules,
			config.Rule{Name: "licences", Type: config.RuleLicence, OnError: config.FailClosed, Params: &config.LicenceParams{Deny: []string{"GPL-3.0-only"}}},
			config.Rule{Name: "licences-dry", Type: config.RuleLicence, OnError: config.FailClosed, DryRun: true, Params: &config.LicenceParams{Deny: []string{"GPL-3.0-only"}}})
		for name, rules := range map[string][]string{"crates": {"licences"}, "crates-dry": {"licences-dry"}, "crates-both": {"licences", "licences-dry"}} {
			up := config.DefaultUpstream()
			up.URL, up.ArtifactHosts = cargo.URL, []string{}
			c.Repositories = append(c.Repositories, config.Repository{Name: name, Format: config.FormatCargo, Type: config.TypeProxy, Upstream: up, Policy: rules})
		}
		c.Repositories[0].Upstream.MetadataTTL = config.Duration(time.Millisecond)
	})
	const crate = "cargo:app-lib@1.0.0"
	got := r.evaluated(t, tokenReader, "crates", true, crate)[0]
	if got.Outcome != evaluate.Unknown || len(got.Missing) == 0 || got.Rules[0].Outcome != evaluate.RuleOutcomeUnknown {
		t.Errorf("a crate's licence before the crate is cached = %+v", got)
	}
	// The second rule that lacks it says what, and not of which repository,
	// which in a group would name the member.
	got = r.evaluated(t, tokenReader, "crates-both", true, crate)[0]
	if len(got.Rules) != 2 || !slices.Equal(got.Rules[1].Missing, got.Rules[0].Missing) || strings.Contains(strings.Join(got.Missing, " "), "crates-both") {
		t.Errorf("two rules that lack one fact = %+v", got)
	}
	for _, p := range cargo.Requests() {
		if strings.Contains(p, ".crate") || strings.Contains(p, "download") {
			t.Errorf("the crate was fetched: %s", p)
		}
	}
	if got := r.evaluated(t, tokenReader, "crates-dry", true, crate)[0]; got.Outcome != evaluate.Allowed || got.Rules[0].Outcome != evaluate.RuleOutcomeUnknown {
		t.Errorf("a dry-run rule that lacks a fact = %+v, want allowed", got)
	}
	if code, body := r.get(t, "/repository/crates/api/v1/crates/app-lib/1.0.0/download"); code != http.StatusOK {
		t.Fatalf("download = %d %s", code, body)
	}
	if got := r.evaluated(t, tokenReader, "crates", false, crate)[0]; got.Outcome != evaluate.Allowed || !got.Cached {
		t.Errorf("after a download = %+v", got)
	}

	// Metadata past its TTL is judged as it is, and the answer says so.
	r.get(t, "/repository/npm/app-lib")
	time.Sleep(5 * time.Millisecond)
	asked := len(w.npm.Requests())
	stale := r.evaluated(t, tokenReader, "npm", false, "npm:app-lib@1.0.0", "npm:app-lib@2.0.0")
	if !stale[0].Stale || stale[0].Outcome != evaluate.Allowed {
		t.Errorf("a version in a stale document = %+v", stale[0])
	}
	if !stale[1].Stale || stale[1].Outcome != evaluate.Unknown {
		t.Errorf("a version missing from a stale document = %+v", stale[1])
	}
	if n := len(w.npm.Requests()); n != asked {
		t.Error("the upstream was asked")
	}
}

// TestEvaluateMisnamedFile: an rpm or apt file is found by its path, so an
// answer about another version than the one named would mislead.
func TestEvaluateMisnamedFile(t *testing.T) {
	r, _ := evaluateServer(t, evaluateCases(t))
	path := fakeupstream.DebPath("main", "good-lib", "1.0-1", "amd64")
	got := r.evaluated(t, tokenWriter, "aptx", true, "apt:denied-lib@1.0-1#"+path)[0]
	if got.Outcome != evaluate.NotFound || !strings.Contains(got.Reason, "apt:good-lib@1.0-1") {
		t.Errorf("another version's file = %+v", got)
	}
	// An index is served, and no version judged for it.
	for coords, url := range map[string]string{
		"apt:anything@9.9#dists/bookworm/InRelease":         "/repository/aptx/dists/bookworm/InRelease",
		"rpm:anything@1-1.noarch#repodata/repomd.xml":       "/repository/rpmx/repodata/repomd.xml",
		"apt:good-lib@1.0-1#dists/bookworm/../../InRelease": "",
	} {
		repo := coords[:3] + "x"
		if url != "" {
			if code, body := r.get(t, url); code != http.StatusOK {
				t.Fatalf("GET %s = %d %.200s", url, code, body)
			}
		}
		if got := r.evaluated(t, tokenWriter, repo, true, coords)[0]; got.Outcome != evaluate.NotFound || len(got.Rules) != 0 {
			t.Errorf("%s = %+v, want not_found", coords, got)
		}
	}
}

// TestEvaluateWithoutRules: a repository without policy rules still answers
// for the versions it has.
func TestEvaluateWithoutRules(t *testing.T) {
	var cases []evaluateCase
	for _, c := range evaluateCases(t) {
		c.repo.Policy = nil
		cases = append(cases, c)
	}
	r, _ := evaluateServer(t, cases)
	for _, c := range cases {
		for _, v := range c.versions {
			want := evaluate.Allowed
			if v.want == evaluate.NotFound {
				want = v.want
			}
			if got := r.evaluated(t, tokenWriter, c.repo.Name, true, v.coords)[0]; got.Outcome != want || got.Outcome == evaluate.Allowed && !strings.Contains(got.Reason, "no policy rules") {
				t.Errorf("%s = %+v, want %s", v.coords, got, want)
			}
		}
	}
}

// TestEvaluateLimitedToken: a token that may not read every repository is
// told that an approval lets a version through, not which.
func TestEvaluateLimitedToken(t *testing.T) {
	r, _, _ := evaluateAccessWorld(t, false, func(c *config.Config) {
		c.Policy.Rules = append(c.Policy.Rules, config.Rule{Name: "banned", Type: config.RulePackageList, OnError: config.FailClosed,
			Params: &config.PackageList{Deny: []config.PackageListEntry{{Ecosystem: "npm", Packages: []string{"app-lib"}}}}})
		c.Repositories[0].Policy = []string{"banned"}
		c.Policy.Approvals = append(c.Policy.Approvals, config.Approval{ID: "sec-42", Repository: "npm", Package: "app-lib", Versions: []string{"1.0.0"},
			Rules: []string{"banned"}, Reason: "reviewed", Expires: time.Now().Add(time.Hour)})
	})
	for token, named := range map[string]bool{tokenReader: true, tokenOneRepo: false} {
		got := r.evaluated(t, token, "npm", true, "npm:app-lib@1.0.0")[0]
		if got.Outcome != evaluate.Allowed || len(got.Rules) != 1 || got.Rules[0].Enforced || got.Rules[0].Outcome != "deny" {
			t.Errorf("= %+v, want allowed by an approval", got)
		}
		if b, err := json.Marshal(got); err != nil || strings.Contains(string(b), "sec-42") != named {
			t.Errorf("the approval is named: %s, %v; want %t", b, err, named)
		}
	}
}

// TestEvaluateRefusalNotObserved: a package the token may not read is an
// outcome, not a refused request in the metrics and the log.
func TestEvaluateRefusalNotObserved(t *testing.T) {
	r, _, _ := evaluateAccessWorld(t, false, nil)
	observed := func() (metric, line bool) {
		_, body := r.get(t, "/metrics", bearer(tokenReader)...)
		return strings.Contains(body, `stowhouse_auth_failures_total{repo="own",reason="forbidden"}`), strings.Contains(r.logs.String(), `"msg":"auth: refused"`)
	}
	if got := r.evaluated(t, tokenScoped, "own", false, "npm:secret@1.0.0")[0]; got.Outcome != evaluate.Forbidden {
		t.Errorf("= %+v, want forbidden", got)
	}
	if metric, line := observed(); metric || line {
		t.Errorf("an evaluation is observed as a refused request: metric %t, log line %t", metric, line)
	}
	r.get(t, "/repository/own/secret/-/secret-1.0.0.tgz", bearer(tokenScoped)...)
	if metric, line := observed(); !metric || !line {
		t.Errorf("a refused download is not observed: metric %t, log line %t", metric, line)
	}
}

// TestEvaluateImageByDigest: asking about an image by its digest fetches the
// manifest, and does not make it one first seen now.
func TestEvaluateImageByDigest(t *testing.T) {
	cases := evaluateCases(t)
	i := slices.IndexFunc(cases, func(c evaluateCase) bool { return c.format == config.FormatOCI })
	r, store := evaluateServer(t, cases)
	artifacts := func() string {
		_, a, _ := strings.Cut(store.Snapshot(true), "\narts ")
		a, _, _ = strings.Cut(a, "\n")
		return a
	}
	before := artifacts()
	coords := "oci:approved/lib@" + cases[i].approved
	if got := r.evaluated(t, tokenWriter, "ocix", false, coords)[0]; got.Outcome != evaluate.Unknown || len(got.Missing) == 0 {
		t.Errorf("nothing cached = %+v, want unknown", got)
	}
	if got := r.evaluated(t, tokenWriter, "ocix", true, coords)[0]; got.Outcome != evaluate.Allowed || len(got.Approvals) != 1 {
		t.Errorf("fetched = %+v, want allowed", got)
	}
	if after := artifacts(); after != before {
		t.Errorf("the evaluation indexed the manifest: %s", after)
	}
	if got := r.evaluated(t, tokenWriter, "ocix", false, coords)[0]; got.Outcome != evaluate.Allowed {
		t.Errorf("cached = %+v, want allowed", got)
	}
	if got := r.evaluated(t, tokenWriter, "ocix", true, "oci:approved/lib@sha256:"+strings.Repeat("1", 64))[0]; got.Outcome != evaluate.NotFound {
		t.Errorf("a digest the upstream does not have = %+v", got)
	}
}

// TestEvaluateProxiedPOM: a version that is a POM alone is asked about by
// that POM, which a licence rule serves, and not by a jar it has not.
func TestEvaluateProxiedPOM(t *testing.T) {
	up := fakeupstream.NewMaven(t)
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up.Add(t, fakeupstream.MavenArtifact{Group: "com.acme", Artifact: "parent", Version: "1.0", Packaging: "pom", Published: old})
	up.Add(t, fakeupstream.MavenArtifact{Group: "com.acme", Artifact: "lib", Version: "1.0", Published: old})
	r, _, _ := evaluateAccessWorld(t, true, func(c *config.Config) {
		c.Policy.Rules = append(c.Policy.Rules, config.Rule{Name: "pom-licences", Type: config.RuleLicence, OnError: config.FailClosed,
			Params: &config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny, Sources: []string{config.LicenceSourcePOM}}})
		u := config.DefaultUpstream()
		u.URL, u.ArtifactHosts = up.URL, []string{}
		c.Repositories = append(c.Repositories, config.Repository{Name: "jars", Format: config.FormatMaven, Type: config.TypeProxy, Upstream: u, Policy: []string{"pom-licences"}})
	})
	for coords, want := range map[string]evaluate.Outcome{"maven:com.acme:parent@1.0": evaluate.Allowed, "maven:com.acme:lib@1.0": evaluate.Refused} {
		if got := r.evaluated(t, tokenReader, "jars", true, coords)[0]; got.Outcome != want {
			t.Errorf("%s = %+v, want %s", coords, got, want)
		}
	}
	if code, body := r.get(t, "/repository/jars/com/acme/parent/1.0/parent-1.0.pom"); code != http.StatusOK {
		t.Errorf("the POM = %d %s", code, body)
	}
}
