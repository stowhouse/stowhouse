//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// scrubConfig is backupConfig with the background scrub on.
var scrubConfig = strings.Replace(backupConfig, "gc: {", "gc: {scrub: {enabled: true}, ", 1)

// TestBlobScrub damages blobs on the disk of a running node. The background
// scrub and `gc check -verify` both report them with the files they belong
// to, and change nothing; the plain `gc check` does not see it. Bringing the
// content back, from a copy or by publishing again, closes the findings.
func TestBlobScrub(t *testing.T) {
	t.Parallel()
	rw, rwDig := newToken(t)
	_, adminDig := newToken(t)
	in := newInstall(t, scrubConfig, rwDig, adminDig, "")
	const kept, flipped, short = "kept", "one bit of this flips", "this one is cut short"
	flippedDig, shortDig := ociSHA256([]byte(flipped)), ociSHA256([]byte(short))
	in.putFile(t, rw, "kept.txt", kept)
	in.putFile(t, rw, "flipped.txt", flipped)
	in.putFile(t, rw, "short.txt", short)
	in.mustCLI(t, "gc check -verify")

	damage := func(digest, content string) {
		t.Helper()
		if err := os.WriteFile(blobPath(in.blobs, digest), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copied := in.copyBlobs(t)
	damage(flippedDig, "one bit of this flipt")
	damage(shortDig, "this one")
	in.mustCLI(t, "gc check")

	// The node looks for work once a minute. A cycle may have run before the
	// damage, so the next one is made due.
	in.exec(t, `UPDATE blob_scrub SET last_started_at = NULL, last_completed_at = NULL`)
	const metric = `stowhouse_blob_scrub_findings{problem="mismatch"} 2`
	var metrics string
	for deadline := time.Now().Add(3 * time.Minute); !strings.Contains(metrics, metric); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the background scrub did not report the damage:\n%s", metrics)
		}
		_, metrics, _ = tokenGet(t, in.url+"/metrics", "")
	}
	var status struct {
		Last     *struct{ Blobs, Mismatched int64 }
		Findings []struct {
			Digest, Problem string
			UsedBy          []struct{ Repo, Name string } `json:"used_by"`
		}
	}
	if err := json.Unmarshal([]byte(in.mustCLI(t, "gc scrub-status")), &status); err != nil {
		t.Fatal(err)
	}
	if status.Last == nil || status.Last.Blobs != 3 || status.Last.Mismatched != 2 || len(status.Findings) != 2 {
		t.Errorf("scrub-status = %+v", status)
	}
	for _, f := range status.Findings {
		if f.Problem != "mismatch" || len(f.UsedBy) != 1 || f.UsedBy[0].Repo != "files" || !strings.HasSuffix(f.UsedBy[0].Name, ".txt") {
			t.Errorf("finding = %+v", f)
		}
	}

	code, out, stderr := in.cli(t, "gc check -verify")
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var p struct{ Digest, Problem string }
		if err := json.Unmarshal([]byte(l), &p); err != nil || p.Problem != "mismatch" {
			t.Fatalf("line %q: %v", l, err)
		}
		got = append(got, p.Digest)
	}
	want := []string{flippedDig, shortDig}
	slices.Sort(want)
	if code != 1 || !slices.Equal(got, want) || !strings.Contains(stderr, "2 do not match their digest") {
		t.Errorf("gc check -verify = exit %d %v, want exit 1 with %v\n%s", code, got, want, stderr)
	}
	if b, err := os.ReadFile(blobPath(in.blobs, shortDig)); err != nil || string(b) != "this one" {
		t.Errorf("the damaged blob was changed: %q, %v", b, err)
	}

	// One comes back from a copy, the other is published again.
	copyBlobDir(t, blobPath(copied, flippedDig), blobPath(in.blobs, flippedDig))
	in.deleteFile(t, rw, "short.txt")
	in.putFile(t, rw, "short.txt", short)
	in.mustCLI(t, "gc check -verify", flippedDig, shortDig)
	if out := in.mustCLI(t, "gc scrub-status"); !strings.Contains(out, `"findings": []`) {
		t.Errorf("findings left after the repair: %s", out)
	}
	in.readBack(t, rw, map[string]string{"/repository/files/files/flipped.txt": flippedDig, "/repository/files/files/short.txt": shortDig})
}
