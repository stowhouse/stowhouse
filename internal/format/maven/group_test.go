package maven

import (
	"crypto/sha1" //nolint:gosec // Maven's SHA-1 checksums.
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// seed stores a POM of version v of org.example:lib in repo as deployed
// at when, straight into the store.
func (e *hostedEnv) seed(repo, v string, when time.Time) {
	e.t.Helper()
	body := "pom " + v
	info, err := e.blobs.Put(e.t.Context(), strings.NewReader(body), blob.Digest{})
	if err != nil {
		e.t.Fatal(err)
	}
	sha1 := sha1.Sum([]byte(body)) //nolint:gosec // Maven's SHA-1.
	_, err = e.store.PutHosted(e.t.Context(), meta.HostedPublish{
		Repo: repo, Name: group + ":" + artifact, Version: &meta.HostedVersion{Version: v}, AddToVersion: true, Claim: true,
		Files: []meta.HostedFile{{Path: "org/example/lib/" + v + "/lib-" + v + ".pom", Digest: info.Digest, Size: info.Size,
			SHA1: sha1[:], ContentType: "text/xml", Pin: info.Pin}},
		Actor: "seed", Time: when,
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// mavenArtifact is a jar version of g:a old enough for every rule.
func mavenArtifact(g, a, v string) fakeupstream.MavenArtifact {
	return fakeupstream.MavenArtifact{Group: g, Artifact: a, Version: v, Published: old}
}

// TestGroupMergesHostedMembers merges two hosted members' versions of one
// artifact: the union in Maven's order, a version the first member's
// policy refused left out of the second's contribution, <latest> and
// <release> computed again, checksums over the merged bytes.
func TestGroupMergesHostedMembers(t *testing.T) {
	e := newHostedEnv(t)
	e.seed("young", "1.0", old)
	e.deploy("young", "3.0", release("3.0"))
	for _, v := range []string{"1.0", "3.0", "2.0-SNAPSHOT"} {
		e.put("releases", "/"+strings.ReplaceAll(group, ".", "/")+"/"+artifact+"/"+v+"/"+artifact+"-"+v+".pom", "pom "+v, http.StatusCreated)
	}
	body := e.get("strict", metaPath, http.StatusOK)
	m := versionsOf(t, []byte(body))
	if !slices.Equal(m.versions, []string{"1.0", "2.0-SNAPSHOT"}) || m.latest != "2.0-SNAPSHOT" || m.release != "1.0" || m.lastUpdated == "" {
		t.Errorf("merged metadata = %+v\n%s", m, body)
	}
	if sum := e.get("strict", metaPath+".sha256", http.StatusOK); sum != hexSum("sha256", []byte(body)) {
		t.Errorf("merged .sha256 = %q", sum)
	}
	if again := e.get("strict", metaPath, http.StatusOK); again != body {
		t.Error("merged metadata is not deterministic")
	}
	// The version young refused is final for its files too.
	e.get("strict", "/org/example/lib/3.0/lib-3.0.pom", http.StatusForbidden)
	if got := e.get("strict", "/org/example/lib/1.0/lib-1.0.pom", http.StatusOK); got != "pom 1.0" {
		t.Errorf("file through the group = %q", got)
	}
	if rec := e.do(http.MethodGet, "strict", metaPath, "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous group read = %d", rec.Code)
	}
}

// TestGroupProxyMember serves an artifact only the proxy has, with the
// proxy's refused version left out; a name a hosted member has (or once
// had) or an exclusive name is never asked of the proxy.
func TestGroupProxyMember(t *testing.T) {
	e := newHostedEnv(t)
	e.proxy.add(t, "1.0", old)
	e.proxy.add(t, "2.0", time.Now())
	body := e.get("public", metaPath, http.StatusOK)
	if m := versionsOf(t, []byte(body)); !slices.Equal(m.versions, []string{"1.0"}) || m.latest != "1.0" {
		t.Errorf("proxied metadata through the group = %+v", m)
	}
	if got := e.get("public", jarPath("1.0"), http.StatusOK); got == "" {
		t.Error("proxied jar is empty")
	}
	e.get("public", jarPath("2.0"), http.StatusForbidden)

	// Once the hosted member has the name, the proxy's versions are gone.
	e.deploy("releases", "9.0", release("9.0"))
	if m := versionsOf(t, []byte(e.get("public", metaPath, http.StatusOK))); !slices.Equal(m.versions, []string{"9.0"}) {
		t.Errorf("internal name merged with the public one: %v", m.versions)
	}
	e.get("public", jarPath("1.0"), http.StatusNotFound)
	// The claim outlives the files.
	if rec := e.do(http.MethodDelete, "releases", "/org/example/lib/9.0/lib-9.0.jar", tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if rec := e.do(http.MethodDelete, "releases", "/org/example/lib/9.0/lib-9.0.pom", tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	e.get("public", metaPath, http.StatusNotFound)
	e.get("public", jarPath("1.0"), http.StatusNotFound)

	// An exclusive name is never asked of the proxy.
	e.proxy.up.Add(t, mavenArtifact("com.internal", "app", "1.0"))
	e.get("strict", "/com/internal/app/maven-metadata.xml", http.StatusNotFound)
	e.get("strict", "/com/internal/app/1.0/app-1.0.jar", http.StatusNotFound)
	e.get("public", "/com/internal/app/maven-metadata.xml", http.StatusOK)
}

// TestGroupProbeDoesNotAuditRefusals asks a group for files a hosted
// member lacks of an artifact whose only version that member refuses.
// The group's HEAD probe of the member's metadata judges that version
// each time and must audit nothing; the client's own reads of the
// metadata and of the refused file are audited, each once.
func TestGroupProbeDoesNotAuditRefusals(t *testing.T) {
	e := newHostedEnv(t)
	e.deploy("young", "3.0", release("3.0"))
	e.proxy.add(t, "9.9", old)
	// denials counts young's audited deny decisions for version 3.0.
	denials := func() int {
		n := 0
		for _, l := range e.audit.Lines(t) {
			if l["action"] == "decision" && l["decision"] == "deny" && l["repo"] == "young" &&
				l["coords"] == coords(group, artifact, "3.0").String() {
				n++
			}
		}
		return n
	}
	for range 3 {
		// young has the name, so the proxy is not asked.
		e.get("strict", jarPath("9.9"), http.StatusNotFound)
	}
	if n := denials(); n != 0 {
		t.Errorf("the group's probes audited %d refusals of young's 3.0, want 0\n%s", n, e.audit.String())
	}
	if got := e.proxy.upstreamRequests("9.9"); len(got) != 0 {
		t.Errorf("the proxy was asked for an internal name: %v", got)
	}

	// The same HEAD from a client, to the member or through the group, is
	// no probe.
	if rec := e.do(http.MethodHead, "young", metaPath, tokReader, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("HEAD young metadata = %d", rec.Code)
	}
	if n := denials(); n != 1 {
		t.Errorf("a client's HEAD of the member's metadata audited %d refusals, want 1", n)
	}
	if rec := e.do(http.MethodHead, "strict", metaPath, tokReader, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("HEAD strict metadata = %d", rec.Code)
	}
	e.get("strict", metaPath, http.StatusForbidden)
	if n := denials(); n != 3 {
		t.Errorf("metadata reads through the group audited %d refusals in all, want 3", n)
	}
	// A refused file is audited where it is served, on every request.
	e.get("strict", jarPath("3.0"), http.StatusForbidden)
	e.get("strict", jarPath("3.0"), http.StatusForbidden)
	if n := denials(); n != 5 {
		t.Errorf("refused downloads audited %d refusals in all, want 5", n)
	}
}

// TestGroupProbeDoesNotAuditDryRunFindings is the dry-run side of the
// test above: the probed hosted member would refuse its only version.
// The group's probes write no decision event, and a client's read of the
// metadata, through the group or from the member, still records the
// finding each time.
func TestGroupProbeDoesNotAuditDryRunFindings(t *testing.T) {
	e := newHostedEnv(t)
	e.deploy("trial", "3.0", release("3.0"))
	e.proxy.add(t, "9.9", old)
	// decisions counts trial's audited decisions for version 3.0, all of
	// them dry-run findings: a dry-run repository refuses nothing.
	decisions := func() int {
		n := 0
		for _, l := range e.audit.Lines(t) {
			if l["action"] == "decision" && l["repo"] == "trial" && l["coords"] == coords(group, artifact, "3.0").String() {
				if l["decision"] == "deny" {
					t.Errorf("a dry-run repository audited a denial: %v", l)
				}
				n++
			}
		}
		return n
	}
	for range 3 {
		// trial has the name, so the proxy is not asked.
		e.get("trying", jarPath("9.9"), http.StatusNotFound)
	}
	if n := decisions(); n != 0 {
		t.Errorf("the group's probes audited %d dry-run findings of trial's 3.0, want 0\n%s", n, e.audit.String())
	}
	if got := e.proxy.upstreamRequests("9.9"); len(got) != 0 {
		t.Errorf("the proxy was asked for an internal name: %v", got)
	}

	rec := e.do(http.MethodGet, "trying", metaPath, tokReader, nil)
	if rec.Code != http.StatusOK || !slices.Equal(versionsOf(t, rec.Body.Bytes()).versions, []string{"3.0"}) {
		t.Fatalf("metadata through the group = %d\n%s", rec.Code, rec.Body.String())
	}
	if n := decisions(); n != 1 {
		t.Errorf("a metadata read through the group audited %d dry-run findings, want 1", n)
	}
	if rec := e.do(http.MethodHead, "trial", metaPath, tokReader, nil); rec.Code != http.StatusOK ||
		rec.Header().Get(format.PolicyHeader) != "dry-run would-refuse 1" {
		t.Fatalf("HEAD trial metadata = %d %q", rec.Code, rec.Header().Get(format.PolicyHeader))
	}
	if n := decisions(); n != 2 {
		t.Errorf("a client's HEAD of the member's metadata audited %d dry-run findings in all, want 2", n)
	}
}

// TestGroupWritesAndSnapshots deploys through the group's writable member
// and resolves a SNAPSHOT through the group.
func TestGroupWritesAndSnapshots(t *testing.T) {
	e := newHostedEnv(t)
	e.deploy("public", "1.0-SNAPSHOT", map[string]string{"lib-1.0-20261127.100000-1.jar": "jar 1"})
	snap := versionsOf(t, []byte(e.get("public", "/org/example/lib/1.0-SNAPSHOT/maven-metadata.xml", http.StatusOK)))
	if snap.snapshotBuild != "1" || len(snap.snapshotVersions) != 1 {
		t.Errorf("snapshot metadata through the group = %+v", snap)
	}
	if got := e.get("public", "/org/example/lib/1.0-SNAPSHOT/lib-1.0-20261127.100000-1.jar", http.StatusOK); got != "jar 1" {
		t.Errorf("snapshot jar through the group = %q", got)
	}
	if got := e.get("releases", "/org/example/lib/1.0-SNAPSHOT/lib-1.0-20261127.100000-1.jar", http.StatusOK); got != "jar 1" {
		t.Errorf("deploy through the group did not reach the writable member: %q", got)
	}
	if rec := e.do(http.MethodPut, "strict", jarPath("1.0"), tokWriter, []byte("x")); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT to a group without writable_member = %d", rec.Code)
	}
	e.get("public", "/org/../x/maven-metadata.xml", http.StatusNotFound)
	if _, err := NewGroup(config.Repository{Name: "g", Format: config.FormatNPM}, format.Deps{}); err == nil ||
		!strings.Contains(err.Error(), "not maven") {
		t.Errorf("NewGroup of an npm repository: %v", err)
	}
}

// TestGroupSkipsBadMemberMetadata leaves out a member document that does
// not parse or names another artifact, and merges the rest.
func TestGroupSkipsBadMemberMetadata(t *testing.T) {
	e := newHostedEnv(t)
	e.deploy("releases", "1.0", release("1.0"))
	answer := func(body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
	}
	members := groupMembers{
		"junk":    {Name: "junk", Type: config.TypeHosted, Format: config.FormatMaven, Handler: answer("<nope")},
		"other":   {Name: "other", Type: config.TypeHosted, Format: config.FormatMaven, Handler: answer("<metadata><groupId>x</groupId></metadata>")},
		"missing": {Name: "missing", Type: config.TypeHosted, Format: config.FormatMaven, Handler: http.NotFoundHandler()},
	}
	members["releases"] = format.Member{Name: "releases", Type: config.TypeHosted, Format: config.FormatMaven, Handler: e.h["releases"]}
	g, err := NewGroup(config.Repository{Name: "g", Format: config.FormatMaven, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"junk", "other", "releases"}}}, format.Deps{Members: members})
	if err != nil {
		t.Fatal(err)
	}
	get := func(g http.Handler, p string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/g"+p, nil)
		req.SetBasicAuth("token", tokReader)
		g.ServeHTTP(rec, req)
		return rec
	}
	rec := get(g, metaPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("merged = %d %s", rec.Code, rec.Body.String())
	}
	if m := versionsOf(t, rec.Body.Bytes()); !slices.Equal(m.versions, []string{"1.0"}) {
		t.Errorf("merged versions = %v", m.versions)
	}
	if rec := get(g, "/elsewhere"); rec.Code != http.StatusNotFound {
		t.Errorf("path outside the mount = %d", rec.Code)
	}
	empty, err := NewGroup(config.Repository{Name: "g", Format: config.FormatMaven, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"missing"}}}, format.Deps{Members: members})
	if err != nil {
		t.Fatal(err)
	}
	if rec := get(empty, metaPath); rec.Code != http.StatusNotFound {
		t.Errorf("metadata no member has = %d", rec.Code)
	}
	if _, err := NewGroup(config.Repository{Name: "g", Format: config.FormatMaven, Type: config.TypeGroup}, format.Deps{}); err == nil {
		t.Error("NewGroup without members succeeded")
	}
}

func TestSortVersions(t *testing.T) {
	vs := []string{"1.10", "", "1.9", "1.0-SNAPSHOT", "1.0", "~"}
	sortVersions(vs)
	// Whether "" and "~" parse is the version package's business; the
	// releases are in Maven's order after them either way.
	if want := []string{"1.0-SNAPSHOT", "1.0", "1.9", "1.10"}; !slices.Equal(vs[2:], want) {
		t.Errorf("sorted = %q", vs)
	}
}

// TestGroupIDPatterns pins how name patterns match Maven package names:
// '*' does not stop at a dot, so "com.acme*" also matches other
// organizations' groupIds, while the documented pair "com.acme:*" and
// "com.acme.*" matches exactly com.acme and its subgroups. A token scoped
// to "com.acme:*" cannot deploy com.acmeevil's artifacts.
func TestGroupIDPatterns(t *testing.T) {
	pair := []string{"com.acme:*", "com.acme.*"}
	matches := func(patterns []string, name string) bool {
		for _, p := range patterns {
			if config.MatchPathPattern(p, name) {
				return true
			}
		}
		return false
	}
	for name, want := range map[string]bool{
		"com.acme:lib": true, "com.acme.tools:cli": true, "com.acme.a.b:x": true,
		"com.acmeevil:x": false, "com.acmecorp:lib": false, "org.acme:lib": false,
	} {
		if got := matches(pair, name); got != want {
			t.Errorf("pair matches %q = %v, want %v", name, got, want)
		}
	}
	for _, name := range []string{"com.acmeevil:x", "com.acmecorp:lib"} {
		if !config.MatchPathPattern("com.acme*", name) {
			t.Errorf(`"com.acme*" does not match %q; the docs warn that it does`, name)
		}
	}
	e := newHostedEnv(t)
	if rec := e.do(http.MethodPut, "releases", "/com/acmeevil/x/1.0/x-1.0.jar", tokScoped, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("token scoped to com.acme:* deploying com.acmeevil:x = %d", rec.Code)
	}
}

func TestMergeMetadata(t *testing.T) {
	rt := route{group: "g", artifact: "a"}
	docs := []memberMetadata{
		{meta: &metadata{hasVersioning: true, versions: []string{"2.0", "1.0"}, lastUpdated: "20240101000000"}, refused: map[string]bool{"3.0": true}},
		{meta: &metadata{hasVersioning: true, versions: []string{"3.0", "1.0", "1.5", ""}, lastUpdated: "20250101000000"}},
	}
	m := mergeMetadata(rt, docs)
	if !slices.Equal(m.versions, []string{"1.0", "1.5", "2.0"}) || m.latest != "2.0" || m.release != "2.0" ||
		m.lastUpdated != "20250101000000" || m.groupID != "g" || m.artifactID != "a" {
		t.Errorf("merged = %+v", m)
	}
	plugins := mergeMetadata(rt, []memberMetadata{
		{meta: &metadata{plugins: []plugin{{name: "Clean", prefix: "clean", artifactID: "maven-clean-plugin"}}}},
		{meta: &metadata{plugins: []plugin{{name: "Other clean", prefix: "clean", artifactID: "x"}, {name: "Jar", prefix: "jar", artifactID: "maven-jar-plugin"}}}},
	})
	if plugins.hasVersioning || len(plugins.plugins) != 2 || plugins.plugins[0].name != "Clean" {
		t.Errorf("merged plugins = %+v", plugins)
	}
}
