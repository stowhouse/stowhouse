package ui_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestDownloadCounts checks the counts on a hosted package's page, a
// generic repository's files, a cached package's page and an image's, and
// that a version older than the counting says since when it was counted.
func TestDownloadCounts(t *testing.T) {
	e, _ := hpEnv(t)
	createHosted(t, e, "images", config.FormatOCI, nil)
	viewer, _ := e.signIn(t, "victor", "viewers")
	at := time.Now().Add(-3 * time.Hour)
	putArtifact(t, e.store, "left-pad", "1.3.0", at)
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	count := func(repo, name, version string, n int64) {
		t.Helper()
		if _, err := e.store.TouchAccess(t.Context(), []meta.AccessTouch{{Repo: repo, Name: name, Version: version, At: at, Downloads: n, DownloadedAt: at}}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	count("npm-int", "@acme/widget", "1.0.0", 3)
	count("files", "dist/a.txt", "", 1)
	count("npm", "left-pad", "1.3.0", 12)
	count("images", "team/app", digest, 7)
	for path, want := range map[string][]string{
		"/ui/hosted/npm-int/packages/@acme%2Fwidget":        {">3 downloads, last 3h 0m ago</span>", ">no downloads yet</span>"},
		"/ui/hosted/files/packages/dist%2Fa.txt":            {"Downloads</th>", ">1 download, last 3h 0m ago</span>"},
		"/ui/hosted/files/files?dir=dist":                   {"Downloads</th>", ">1 download, last 3h 0m ago</span>", ">no downloads yet</span>"},
		"/ui/hosted/files/files?prefix=":                    {"Downloads</th>", ">1 download, last 3h 0m ago</span>", ">no downloads yet</span>"},
		"/ui/repositories/npm/versions?package=left-pad":    {"Downloads</th>", "12 downloads"},
		"/ui/repositories/images/versions?package=team/app": {`<h2 id="downloads-h">Downloads</h2>`, digest, `<td class="num">7</td>`},
	} {
		// Counting began before everything was published, a day ago.
		e.store.SetDownloadsSince(at.Add(-24 * time.Hour))
		expect(t, path, e.get(t, path, viewer), http.StatusOK, want...)
	}
	hpAbsent(t, "npm files", e.get(t, "/ui/hosted/npm-int/files?prefix=", viewer), "Downloads</th>")
	hpAbsent(t, "npm folder", e.get(t, "/ui/hosted/npm-int/files", viewer), "Downloads</th>")

	e.store.SetDownloadsSince(time.Now().Add(time.Hour))
	since := " since " + time.Now().Add(time.Hour).UTC().Format(time.DateOnly)
	expect(t, "published before counting began", e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget", viewer), http.StatusOK,
		">3 downloads"+since+", last 3h 0m ago</span>", ">no downloads"+since+"</span>")
}

// TestDownloadCountsOff turns access tracking off: pages show no count.
func TestDownloadCountsOff(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) { c.Access.Enabled = false })
	viewer, _ := e.signIn(t, "victor", "viewers")
	putArtifact(t, e.store, "left-pad", "1.3.0", time.Now())
	r := e.get(t, "/ui/repositories/npm/versions?package=left-pad", viewer)
	expect(t, "off", r, http.StatusOK, `<span class="muted">not counted</span>`)
	if strings.Contains(r.body, "no downloads") {
		t.Error("a page claims no downloads while nothing is counted")
	}
}
