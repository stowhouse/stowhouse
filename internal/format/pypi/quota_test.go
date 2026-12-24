package pypi

import (
	"net/http"
	"strings"
	"testing"
)

// TestHostedQuota uploads to a repository with a 40-byte quota: a file
// that would take it over is refused with 403 and a plain-text message
// naming quota.max_bytes, and a full repository refuses before the form is
// read (ADR 0044).
func TestHostedQuota(t *testing.T) {
	e := newHostedEnv(t)
	sized := func(version string, n int) dist {
		d := wheel("acme", version)
		d.content = []byte(strings.Repeat("w", n))
		return d
	}
	expect(t, "upload 1.0", e.upload("quota", tokWriter, sized("1.0", 25).form()), http.StatusOK)
	rec := e.upload("quota", tokWriter, sized("2.0", 25).form())
	expect(t, "upload over the quota", rec, http.StatusForbidden)
	if want := "repository quota is over its storage quota (quota.max_bytes): 25 bytes used of 40; this publish adds 25 bytes"; !strings.Contains(rec.Body.String(), want) {
		t.Errorf("body = %q, want %q", rec.Body.String(), want)
	}
	expect(t, "upload to exactly the quota", e.upload("quota", tokWriter, sized("1.1", 15).form()), http.StatusOK)
	rec = e.upload("quota", tokWriter, sized("3.0", 1).form())
	expect(t, "upload to a full repository", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "40 bytes used of 40") {
		t.Errorf("body = %q", rec.Body.String())
	}
}
