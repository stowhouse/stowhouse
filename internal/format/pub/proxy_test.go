package pub

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestProxy: the versions policy allows are listed with archives in this
// repository, and an archive is the upstream's, fetched once.
func TestProxy(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "web", "0.9.0", nil)
	e.up.Add(t, "web", "1.10.0", nil)
	b := e.up.Add(t, "web", "1.2.0", map[string]any{"retracted": true})
	e.up.Add(t, "web", "2.0.0-dev.1", nil)
	e.up.Set("web", map[string]any{"isDiscontinued": true, "replacedBy": "web2", "advisoriesUpdated": "2026-05-04T16:03:47.124153Z", "more": 1})
	if got := e.versions("one", "web"); got != "1.2.0 1.10.0 2.0.0-dev.1; 2.0.0-dev.1" {
		t.Errorf("versions %q", got)
	}
	d := e.listed("one", "web")
	v := d.Versions[0]
	if !d.IsDiscontinued || d.ReplacedBy != "web2" || d.AdvisoriesUpdated == "" || !v.Retracted || len(v.ArchiveSHA256) != 64 || v.Published == "" ||
		!strings.Contains(string(v.Pubspec), `"name":"web"`) {
		t.Errorf("document %+v", d)
	}
	if e.audited(meta.ActionDecision, "pub:web@0.9.0", "no-old") != 2 {
		t.Error("the refusal of a listed version is not audited")
	}
	var one versionDoc
	e.get("one", versionPath("web", "1.2.0"), &one)
	if one.ArchiveURL != base+"one/"+archivePath("web", "1.2.0") || one.ArchiveSHA256 != v.ArchiveSHA256 {
		t.Errorf("version %+v", one)
	}
	e.want(403, "too old", "GET", "one", versionPath("web", "0.9.0"), tokReader, nil)
	e.want(403, "too old", "GET", "one", archivePath("web", "0.9.0"), tokReader, nil)
	e.want(404, "", "GET", "one", versionPath("web", "3.0.0"), tokReader, nil)
	e.want(404, "", "GET", "one", archivePath("web", "3.0.0"), tokReader, nil)
	e.want(404, "", "GET", "one", listingPath("nothing"), tokReader, nil)

	if !bytes.Equal(e.install("one", "web", "1.2.0"), b) || e.audited(meta.ActionServe, "pub:web@1.2.0", "") != 1 {
		t.Error("another archive, or not audited")
	}
	// Where pub.dev has it.
	if got := e.want(200, "", "GET", "one", "api/archives/web-1.2.0.tar.gz", tokReader, nil); !bytes.Equal(got.Body.Bytes(), b) {
		t.Error("another archive at the other path")
	}
	// A version does not change: what the upstream has there now is not
	// asked for.
	e.up.Replace("web", "1.2.0", []byte("other"))
	if !bytes.Equal(e.install("one", "web", "1.2.0"), b) {
		t.Error("a cached archive was fetched again")
	}

	// Nothing left says why.
	e.up.Add(t, "old", "0.1.0", nil)
	e.want(403, "too old", "GET", "one", listingPath("old"), tokReader, nil)
	// The latest the upstream names is refused: the highest release is.
	e.up.Add(t, "tool", "1.0.0", nil)
	e.up.Add(t, "tool", "1.1.0-beta", nil)
	e.up.Add(t, "tool", "0.5.0", nil)
	if got := e.versions("one", "tool"); got != "1.0.0 1.1.0-beta; 1.0.0" {
		t.Errorf("versions %q", got)
	}

	for _, c := range []struct {
		status         int
		sub, method, p string
		token          string
	}{
		{405, "read-only", "POST", uploadPath, tokWriter},
		{405, "read-only", "GET", newPath, tokWriter},
		{405, "read-only", "PUT", archivePath("web", "9.0.0"), tokWriter},
		{404, "", "GET", "api/packages/web/other", tokReader},
		{404, "", "GET", "api/packages/9web", tokReader},
		{404, "", "GET", "api/packages/we-b", tokReader},
		{404, "", "GET", "packages/web/versions/v1.0.0.tar.gz", tokReader},
		{404, "", "GET", "packages/web/versions/1.0.tar.gz", tokReader},
		{404, "", "GET", "api/packages/web%2Fx", tokReader},
		{401, "", "GET", listingPath("web"), ""},
		{401, "", "GET", listingPath("web"), "stw_wrong"},
	} {
		e.want(c.status, c.sub, c.method, "one", c.p, c.token, nil)
	}
	rec := e.do("GET", "one", listingPath("web"), "", nil)
	if got := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, `Bearer realm="pub", message="`) || !strings.Contains(got, "dart pub token add") {
		t.Errorf("challenge %q", got)
	}
}

// TestProxyIntegrity: an archive that does not have the SHA-256 its
// repository states is not served, and not kept.
func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t)
	good := e.up.Add(t, "web", "1.0.0", nil)
	e.up.Replace("web", "1.0.0", []byte("tampered"))
	e.want(502, "archive_sha256", "GET", "one", archivePath("web", "1.0.0"), tokReader, nil)
	if e.audited(meta.ActionDecision, "pub:web@1.0.0", "pub:checksum") != 1 {
		t.Error("not audited as a refusal by pub:checksum")
	}
	e.up.Replace("web", "1.0.0", good)
	if !bytes.Equal(e.install("one", "web", "1.0.0"), good) {
		t.Error("the right archive is not served after the wrong one")
	}
	// A repository that states none is taken at its word.
	plain := e.up.Add(t, "plain", "1.0.0", map[string]any{"archive_sha256": nil})
	if d := e.listed("one", "plain"); d.Versions[0].ArchiveSHA256 != "" {
		t.Errorf("a SHA-256 the upstream did not state: %+v", d.Versions[0])
	}
	if !bytes.Equal(e.install("one", "plain", "1.0.0"), plain) {
		t.Error("another archive")
	}
}

// TestProxyAge: min-age counts from when the upstream says a version was
// published, and from when it was first seen here when it does not say.
func TestProxyAge(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "web", "1.0.0", nil) // ten days old
	e.up.Add(t, "web", "1.1.0", map[string]any{"published": time.Now().UTC().Format(time.RFC3339Nano)})
	e.up.Add(t, "web", "1.2.0", map[string]any{"published": nil})
	if got := e.versions("aged", "web"); got != "1.0.0; 1.0.0" {
		t.Errorf("versions %q", got)
	}
	e.want(403, "age", "GET", "aged", archivePath("web", "1.1.0"), tokReader, nil)
	e.want(403, "age", "GET", "aged", archivePath("web", "1.2.0"), tokReader, nil)
}

// TestProxyUpstreamAnswers: what an upstream may answer wrongly.
func TestProxyUpstreamAnswers(t *testing.T) {
	e := newEnv(t)
	e.up2.Add(t, "evil", "1.0.0", nil)
	e.want(403, "upstream.exclude", "GET", "two", listingPath("evil"), tokReader, nil)
	e.want(403, "upstream.exclude", "GET", "two", archivePath("evil", "1.0.0"), tokReader, nil)

	resolve := func(s string) (string, error) { return s, nil }
	for name, c := range map[string]struct{ doc, want string }{
		"another package": {`{"name":"other","versions":[]}`, "is that of"},
		"not JSON":        {`<html>`, "the document of web"},
	} {
		if _, err := parseListing(strings.NewReader(c.doc), "web", resolve); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	spec := `"pubspec":{"name":"web"}`
	l, err := parseListing(strings.NewReader(`{"name":"web","replacedBy":"../x","advisoriesUpdated":"soon","latest":{"version":"9"},"versions":[
		{"version":"1.0.0","archive_url":"https://up/a.tar.gz",`+spec+`,"published":"never"},
		{"version":"1.0.0","archive_url":"https://up/a.tar.gz",`+spec+`},
		{"version":"v2.0.0","archive_url":"https://up/a.tar.gz",`+spec+`},
		{"version":"3.0.0",`+spec+`},
		{"version":"4.0.0","archive_url":"https://up/a.tar.gz"},
		{"version":"5.0.0","archive_url":"https://up/a.tar.gz","archive_sha256":"abc",`+spec+`},
		{"version":"6.0.0","archive_url":"https://up/a.tar.gz","archive_sha256":"`+strings.Repeat("AB", 32)+`",`+spec+`}]}`), "web", resolve)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rel := range l.releases {
		got = append(got, rel.Version)
	}
	if strings.Join(got, " ") != "1.0.0 6.0.0" || l.dropped != 5 || l.ReplacedBy != "" || l.AdvisoriesUpdated != "" ||
		!l.releases[0].published.IsZero() || l.releases[1].ArchiveSHA256 != strings.Repeat("ab", 32) {
		t.Errorf("releases %v, %d dropped (%s), %+v", got, l.dropped, l.example, l.listingDoc)
	}
}

// TestProxyAdvisories: the upstream's advisories are passed on.
func TestProxyAdvisories(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "web", "1.0.0", nil)
	e.up.Advise("web", map[string]any{"id": "GHSA-xxxx", "affected": []any{map[string]any{"package": map[string]any{"ecosystem": "Pub", "name": "web"}}}})
	e.up.Set("web", map[string]any{"advisoriesUpdated": "2026-05-04T16:03:47Z"})
	var d advisoriesDoc
	e.get("one", advisoriesPath("web"), &d)
	var first map[string]any
	if len(d.Advisories) != 1 || json.Unmarshal(d.Advisories[0], &first) != nil || first["id"] != "GHSA-xxxx" || d.AdvisoriesUpdated == nil {
		t.Errorf("advisories %s", d.Advisories)
	}
	// An upstream without the endpoint.
	e.get("one", advisoriesPath("nothing"), &d)
	if len(d.Advisories) != 0 {
		t.Errorf("advisories of a package without any: %s", d.Advisories)
	}
}
