//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestRefusedVersions has real npm refused a version, on Postgres: an
// install that resolves it from the listing leaves a listing in the view of
// refused versions, one from a lockfile a request. The waiver the view
// proposes, sent back with a reason and an expiry, lets the install through.
func TestRefusedVersions(t *testing.T) {
	t.Parallel()
	npm := testutil.LookClient(t, "npm")
	reg := fakeupstream.NewNPM(t)
	reg.Add(t, "e2e-refused", "1.0.0", nil, time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC))
	feed := fakeupstream.NewOSV(t)
	feed.Set(t, "npm", append(fakeupstream.RecordedOSV(t, "npm"),
		fakeupstream.VulnRecord(t, "GHSA-e2e0-0000-0001", "CVE-2099-0001", "HIGH", "npm", "e2e-refused", "1.1.0"))...)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, sum := newToken(t)
	admin, adminSum := newToken(t)
	n := bootAt(t, func(base string) string {
		return fmt.Sprintf(waiversConfig, base, reg.URL, feed.URL, sum, adminSum, idp.URL)
	}, 60*time.Second)

	project := func() string {
		t.Helper()
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "project", "version": "1.0.0", "private": true})
		return dir
	}
	type refused struct {
		ID, Requests, Listings int64
		Package, Rule          string
	}
	// rows reads the view until ok; the audit log is written asynchronously.
	rows := func(query string, ok func([]refused) bool) []refused {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			code, body, err := haDo(t, http.MethodGet, n.url+"/api/v1/refused?repo=npm"+query, admin, "")
			var page struct{ Versions []refused }
			if err != nil || code != http.StatusOK || json.Unmarshal([]byte(body), &page) != nil {
				t.Fatalf("refused%s = %d %s %v", query, code, body, err)
			}
			if ok(page.Versions) {
				return page.Versions
			}
			if time.Now().After(deadline) {
				t.Fatalf("refused%s = %s", query, body)
			}
		}
	}

	if out, err := npmRun(t, npm, project(), n.url+"/repository/npm", token, "install", "e2e-refused@1.0.0"); err == nil {
		t.Fatalf("npm installed the refused version:\n%s", out)
	}
	rows("&listings=true", func(vs []refused) bool { return len(vs) == 1 && vs[0].Listings > 0 && vs[0].Requests == 0 })
	rows("", func(vs []refused) bool { return len(vs) == 0 })

	// A lockfile from before the vulnerability was known.
	locked := project()
	if out, err := npmRun(t, npm, locked, reg.URL, token, "install", "e2e-refused@1.0.0"); err != nil {
		t.Fatalf("npm install from the upstream: %v\n%s", err, out)
	}
	lockfile := filepath.Join(locked, "package-lock.json")
	lock, err := os.ReadFile(lockfile) //nolint:gosec // Test path.
	if err != nil || !strings.Contains(string(lock), reg.URL) {
		t.Fatalf("lockfile = %s, %v", lock, err)
	}
	if err := os.WriteFile(lockfile, []byte(strings.ReplaceAll(string(lock), reg.URL, n.url+"/repository/npm")), 0o600); err != nil { //nolint:gosec // Test path.
		t.Fatal(err)
	}
	if out, err := npmRun(t, npm, locked, n.url+"/repository/npm", token, "ci"); err == nil {
		t.Fatalf("npm ci installed the refused version:\n%s", out)
	}
	row := rows("", func(vs []refused) bool { return len(vs) == 1 && vs[0].Requests > 0 })[0]

	code, body, err := haDo(t, http.MethodGet, fmt.Sprintf("%s/api/v1/refused/%d", n.url, row.ID), admin, "")
	var detail struct {
		Now       struct{ Outcome string }
		Proposals []map[string]any
	}
	if err != nil || code != http.StatusOK || json.Unmarshal([]byte(body), &detail) != nil || detail.Now.Outcome != "refused" ||
		len(detail.Proposals) != 2 || detail.Proposals[0]["kind"] != "waiver" || detail.Proposals[0]["advisory"] != "GHSA-e2e0-0000-0001" {
		t.Fatalf("refusal = %d %s %v", code, body, err)
	}
	p := detail.Proposals[0]
	delete(p, "kind")
	p["id"], p["reason"], p["expires_in"] = "e2e-389", "e2e: not called", "1h"
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if code, body, err := haDo(t, http.MethodPost, n.url+"/api/v1/approvals", admin, string(b)); err != nil || code != http.StatusCreated {
		t.Fatalf("waive %s = %d %s %v", b, code, body, err)
	}
	if out, err := npmRun(t, npm, locked, n.url+"/repository/npm", token, "ci"); err != nil {
		t.Errorf("npm ci with the waiver: %v\n%s", err, out)
	}
}
