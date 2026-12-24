package npm

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// TestRepositoryDryRun checks a repository in policy dry-run: a version
// min-age would refuse is listed and served, audited as dry-run, and the
// responses carry format.PolicyHeader, consistently with the ETag.
func TestRepositoryDryRun(t *testing.T) {
	pub := fixturePublishTime(t, "is-number.json", "7.0.0")
	e := newEnv(t, envOptions{
		rules:  []config.Rule{osvRule(), minAge(7 * 24 * time.Hour)},
		synced: true,
		now:    pub.Add(time.Hour),
		dryRun: true,
	})
	resp, body := e.get(t, "/is-number", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	doc := decodePackument(t, body)
	if _, ok := doc.Versions["7.0.0"]; !ok || doc.DistTags["latest"] != "7.0.0" {
		t.Fatalf("dry-run removed 7.0.0 (latest %q)", doc.DistTags["latest"])
	}
	if got := resp.Header.Get(format.PolicyHeader); got != "dry-run would-refuse 1" {
		t.Errorf("packument %s = %q", format.PolicyHeader, got)
	}
	etag := resp.Header.Get("ETag")
	resp, _ = e.get(t, "/is-number", http.Header{"If-None-Match": {etag}})
	if resp.StatusCode != http.StatusNotModified || resp.Header.Get(format.PolicyHeader) != "dry-run would-refuse 1" {
		t.Errorf("revalidation: status %d, %s %q", resp.StatusCode, format.PolicyHeader, resp.Header.Get(format.PolicyHeader))
	}

	resp, _ = e.get(t, "/is-number/-/is-number-7.0.0.tgz", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(format.PolicyHeader) != "dry-run would-refuse min-age" {
		t.Errorf("tarball 7.0.0: status %d, %s %q", resp.StatusCode, format.PolicyHeader, resp.Header.Get(format.PolicyHeader))
	}
	resp, _ = e.get(t, "/is-number/-/is-number-6.0.0.tgz", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(format.PolicyHeader) != "" {
		t.Errorf("tarball 6.0.0: status %d, %s %q", resp.StatusCode, format.PolicyHeader, resp.Header.Get(format.PolicyHeader))
	}

	lines := e.audit.Lines(t)
	// Two packument decisions (the 304 evaluates too), the 7.0.0 serve and
	// the 6.0.0 serve.
	if len(lines) != 4 {
		t.Fatalf("audit lines %v", lines)
	}
	for _, l := range lines[:3] {
		if l["coords"] != "npm:is-number@7.0.0" || l["decision"] != "allow" || l["dry_run"] != true ||
			!strings.Contains(l["reason"].(string), "dry-run rule min-age would deny") {
			t.Errorf("audit line %v", l)
		}
	}
	if l := lines[3]; l["action"] != "serve" || l["dry_run"] != false {
		t.Errorf("6.0.0 serve %v", l)
	}
}

// TestRepositoryDryRunFailClosed checks that a fail-closed rule that cannot
// decide (the OSV feed never synced) refuses nothing in dry-run.
func TestRepositoryDryRunFailClosed(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{osvRule()}, dryRun: true})
	resp, body := e.get(t, "/is-number", nil)
	if resp.StatusCode != http.StatusOK || len(decodePackument(t, body).Versions) != 15 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := resp.Header.Get(format.PolicyHeader); got != "dry-run would-refuse 15" {
		t.Errorf("packument %s = %q", format.PolicyHeader, got)
	}
	resp, _ = e.get(t, "/is-number/-/is-number-6.0.0.tgz", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(format.PolicyHeader) != "dry-run would-refuse osv" {
		t.Errorf("tarball: status %d, %s %q", resp.StatusCode, format.PolicyHeader, resp.Header.Get(format.PolicyHeader))
	}
}

// TestRuleDryRunNoHeader checks that a per-rule dry-run finding in an
// enforcing repository is audited but adds no header.
func TestRuleDryRunNoHeader(t *testing.T) {
	r := minAge(7 * 24 * time.Hour)
	r.DryRun = true
	pub := fixturePublishTime(t, "left-pad.json", "1.3.0")
	e := newEnv(t, envOptions{rules: []config.Rule{r}, now: pub.Add(time.Hour)})
	for _, path := range []string{"/left-pad", "/left-pad/-/left-pad-1.3.0.tgz"} {
		resp, _ := e.get(t, path, nil)
		if resp.StatusCode != http.StatusOK || resp.Header.Get(format.PolicyHeader) != "" {
			t.Errorf("%s: status %d, %s %q", path, resp.StatusCode, format.PolicyHeader, resp.Header.Get(format.PolicyHeader))
		}
	}
}

func TestPackumentETagWouldRefuse(t *testing.T) {
	doc := &upstream.Document{}
	plain := packumentETag(doc, false, "https://h", map[string]bool{"1.0.0": true}, nil)
	if got := packumentETag(doc, false, "https://h", map[string]bool{"1.0.0": true}, map[string]bool{}); got != plain {
		t.Error("an empty would-refuse set changed the ETag")
	}
	would := packumentETag(doc, false, "https://h", map[string]bool{"1.0.0": true}, map[string]bool{"2.0.0": true})
	other := packumentETag(doc, false, "https://h", map[string]bool{"1.0.0": true}, map[string]bool{"3.0.0": true})
	if would == plain || would == other {
		t.Error("the would-refuse set does not change the ETag")
	}
}
