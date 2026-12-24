package pypi

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// TestRepositoryDryRun checks a repository in policy dry-run: versions and
// files policy would refuse stay listed and downloadable, are audited as
// dry-run, and responses carry format.PolicyHeader consistently with the
// page ETag.
func TestRepositoryDryRun(t *testing.T) {
	const wheel, sdist = "six-1.17.0-py2.py3-none-any.whl", "six-1.17.0.tar.gz"
	week := 7 * 24 * time.Hour
	for _, tc := range []struct {
		name string
		// now is the policy clock.
		now func(t *testing.T) time.Time
		// wheelHeader is the PolicyHeader expected on the wheel download.
		wheelHeader string
	}{
		{
			// Only the sdist (uploaded after the wheel) is under the minimum
			// age: a per-file finding.
			name:        "file only",
			now:         func(t *testing.T) time.Time { return fixtureUploadTime(t, sdist).Add(week - time.Second) },
			wheelHeader: "",
		},
		{
			name:        "whole version",
			now:         func(t *testing.T) time.Time { return fixtureUploadTime(t, wheel).Add(time.Hour) },
			wheelHeader: "dry-run would-refuse min-age",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{rules: []config.Rule{minAge(week)}, now: tc.now(t), dryRun: true})
			resp, body := e.get(t, "/simple/six/", acceptJSON)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d %s", resp.StatusCode, body)
			}
			p := decodePage(t, body)
			if !slices.Equal(p.Versions, []string{"1.16.0", "1.17.0"}) || len(p.Files) != 4 {
				t.Errorf("dry-run removed versions or files: %v %v", p.Versions, p.filenames())
			}
			if got := resp.Header.Get(format.PolicyHeader); got != "dry-run would-refuse 1" {
				t.Errorf("page %s = %q", format.PolicyHeader, got)
			}
			etag := resp.Header.Get("ETag")
			resp, _ = e.get(t, "/simple/six/", http.Header{"Accept": {mediaJSON}, "If-None-Match": {etag}})
			if resp.StatusCode != http.StatusNotModified || resp.Header.Get(format.PolicyHeader) != "dry-run would-refuse 1" {
				t.Errorf("revalidation: status %d, %s %q", resp.StatusCode, format.PolicyHeader, resp.Header.Get(format.PolicyHeader))
			}

			// The sdist has no file fixture, so only the wheel is downloaded.
			resp, _ = e.get(t, "/files/six/1.17.0/"+wheel, nil)
			if resp.StatusCode != http.StatusOK || resp.Header.Get(format.PolicyHeader) != tc.wheelHeader {
				t.Errorf("wheel: status %d, %s %q, want %q", resp.StatusCode, format.PolicyHeader, resp.Header.Get(format.PolicyHeader), tc.wheelHeader)
			}
			// The serve event is written after the body reaches the client,
			// and a page request's line may land after it, so wait for the
			// serve event itself.
			serve := e.audit.WaitLine(t, 5*time.Second, func(l map[string]any) bool { return l["action"] == "serve" })
			if serve == nil || serve["decision"] != "allow" || serve["dry_run"] != (tc.wheelHeader != "") {
				t.Errorf("wheel serve audit %v", serve)
			}
		})
	}
}

func TestPageETagWouldRefuse(t *testing.T) {
	doc := &upstream.Document{}
	refused := map[string]bool{"1.0": true}
	plain := pageETag(doc, mediaJSON, "https://h", refused, nil, nil)
	if got := pageETag(doc, mediaJSON, "https://h", refused, nil, map[string]bool{}); got != plain {
		t.Error("an empty would-refuse set changed the ETag")
	}
	would := pageETag(doc, mediaJSON, "https://h", refused, nil, map[string]bool{"2.0": true})
	other := pageETag(doc, mediaJSON, "https://h", refused, nil, map[string]bool{"3.0": true})
	if would == plain || would == other {
		t.Error("the would-refuse set does not change the ETag")
	}
}
