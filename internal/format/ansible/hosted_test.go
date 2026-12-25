package ansible

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestHostedPublishAndInstall(t *testing.T) {
	e := newEnv(t)
	b := fakeupstream.AnsibleCollection(t, "corp", "tools", "1.0.0", map[string]any{"dependencies": map[string]any{"acme.web": ">=1.0.0"}, "requires_ansible": ">=2.16"})
	rec := e.publish("int", tokWriter, "corp-tools-1.0.0.tar.gz", b, hexSum(b))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	var answer struct{ Task string }
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	// The task is an absolute URL in the repository, and says the import
	// is done, with a finished_at, which is what the client waits for.
	p, ok := strings.CutPrefix(answer.Task, base+"int/")
	if !ok {
		t.Fatalf("task %q is not in the repository", answer.Task)
	}
	var task map[string]any
	e.get("int", p, &task)
	if task["state"] != "completed" || task["finished_at"] == "" || task["finished_at"] == nil || task["error"] != nil {
		t.Fatalf("task: %v", task)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "int", importsDir+"corp-tools-9.0.0/", tokReader, nil)

	e.push("int", "corp", "tools", "1.1.0", nil)
	e.push("int", "corp", "tools", "2.0.0-rc.1", nil)
	if got := e.versions("int", "corp", "tools"); got != "2.0.0-rc.1 1.1.0 1.0.0" {
		t.Fatalf("versions: %q", got)
	}
	var c collectionDoc
	e.get("int", collectionPath("corp", "tools"), &c)
	if c.HighestVersion.Version != "1.1.0" || c.CreatedAt == "" {
		t.Fatalf("collection: %+v", c)
	}
	d := e.detail("int", "corp", "tools", "1.0.0")
	if d.Metadata.Dependencies["acme.web"] != ">=1.0.0" || d.RequiresAnsible == nil || *d.RequiresAnsible != ">=2.16" ||
		!slices.Equal(d.Metadata.License, []string{"MIT"}) || d.Artifact.SHA256 != hexSum(b) || d.CreatedAt == "" {
		t.Fatalf("version: %+v", d)
	}
	if got := e.install("int", "corp", "tools", "1.0.0"); !bytes.Equal(got, b) {
		t.Fatal("the tarball is not what was published")
	}
	if e.audited(meta.ActionHostedPublish, "ansible:corp.tools@1.0.0", "") != 1 {
		t.Fatalf("the publish is not audited")
	}
	// The same version again is a conflict; in a repository that
	// redeploys it replaces.
	if rec := e.publish("int", tokWriter, "corp-tools-1.0.0.tar.gz", b, hexSum(b)); rec.Code != http.StatusConflict {
		t.Fatalf("second publish = %d %s", rec.Code, rec.Body)
	}
	e.push("free", "corp", "tools", "1.0.0", nil)
	e.push("free", "corp", "tools", "1.0.0", map[string]any{"description": "again"})
	if d := e.detail("free", "corp", "tools", "1.0.0"); d.Metadata.Description != "again" {
		t.Fatalf("redeployed: %+v", d.Metadata)
	}
	// A PUT at the tarball's path stores it too.
	b2 := fakeupstream.AnsibleCollection(t, "corp", "tools", "1.2.0", nil)
	e.want(http.StatusCreated, "corp.tools", http.MethodPut, "int", downloadPath("corp", "tools", "1.2.0"), tokWriter, b2)
	e.install("int", "corp", "tools", "1.2.0")
	// Delete.
	e.want(http.StatusForbidden, "", http.MethodDelete, "int", versionPath("corp", "tools", "1.2.0"), tokWriter, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", versionPath("corp", "tools", "1.2.0"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", downloadPath("corp", "tools", "1.2.0"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", versionPath("corp", "tools", "1.2.0"), tokDeleter, nil)
}

func TestHostedRefusals(t *testing.T) {
	e := newEnv(t)
	good := fakeupstream.AnsibleCollection(t, "corp", "tools", "1.0.0", nil)
	sum := hexSum(good)
	file := "corp-tools-1.0.0.tar.gz"
	for name, c := range map[string]struct {
		token, file string
		body        []byte
		sum         string
		status      int
		sub         string
	}{
		"anonymous":          {"", file, good, sum, http.StatusUnauthorized, ""},
		"reader":             {tokReader, file, good, sum, http.StatusForbidden, ""},
		"scoped elsewhere":   {tokScoped, "acme-tools-1.0.0.tar.gz", fakeupstream.AnsibleCollection(t, "acme", "tools", "1.0.0", nil), "", http.StatusForbidden, ""},
		"wrong digest":       {tokWriter, file, good, strings.Repeat("0", 64), http.StatusBadRequest, ""},
		"digest not hex":     {tokWriter, file, good, "zz", http.StatusBadRequest, "not a SHA-256"},
		"file name":          {tokWriter, "tools.tar.gz", good, sum, http.StatusBadRequest, "<namespace>-<name>-<version>.tar.gz"},
		"name mismatch":      {tokWriter, "corp-other-1.0.0.tar.gz", good, sum, http.StatusBadRequest, "says it is corp.tools 1.0.0"},
		"version mismatch":   {tokWriter, "corp-tools-1.0.1.tar.gz", good, sum, http.StatusBadRequest, "says it is corp.tools 1.0.0"},
		"not a tarball":      {tokWriter, file, []byte("PK\x03\x04 not gzip"), "", http.StatusBadRequest, "not a gzip-compressed tar"},
		"truncated":          {tokWriter, file, good[:len(good)/2], "", http.StatusBadRequest, "not a collection"},
		"refused by policy":  {tokWriter, "corp-tools-0.1.0.tar.gz", fakeupstream.AnsibleCollection(t, "corp", "tools", "0.1.0", nil), "", http.StatusForbidden, "too old"},
		"path in file name":  {tokWriter, "../../corp-pathy-1.0.0.tar.gz", fakeupstream.AnsibleCollection(t, "corp", "pathy", "1.0.0", nil), "", http.StatusAccepted, ""},
		"scoped in its path": {tokScoped, "corp-scoped-1.0.0.tar.gz", fakeupstream.AnsibleCollection(t, "corp", "scoped", "1.0.0", nil), "", http.StatusAccepted, ""},
	} {
		rec := e.publish("int", c.token, c.file, c.body, c.sum)
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.sub) {
			t.Errorf("%s: %d %s, want %d containing %q", name, rec.Code, rec.Body, c.status, c.sub)
		}
		if c.status >= 400 && c.token == tokWriter && !strings.Contains(rec.Body.String(), `"errors"`) {
			t.Errorf("%s: not a v3 error: %s", name, rec.Body)
		}
	}
	// A manifest that names something no repository can keep.
	for name, info := range map[string]map[string]any{
		"namespace": {"namespace": "Corp"}, "name": {"name": "to-ols"}, "version": {"version": "1.0"}, "build": {"version": "1.0.0+b1"},
		"dependency": {"dependencies": map[string]any{"../x": "*"}},
	} {
		b := fakeupstream.AnsibleCollection(t, "corp", "tools", "3.0.0", info)
		if rec := e.publish("int", tokWriter, "corp-tools-3.0.0.tar.gz", b, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("manifest with a bad %s: %d %s", name, rec.Code, rec.Body)
		}
	}
	// Not a form; a form without a file.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, format.MountPath("int")+publishPath, bytes.NewReader(good))
	req.Header.Set("Authorization", "Token "+tokWriter)
	req.Header.Set("Content-Type", "application/octet-stream")
	rec := httptest.NewRecorder()
	e.h["int"].ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("not a form: %d %s", rec.Code, rec.Body)
	}
	// Reads of what policy refuses: published to a repository without
	// the rule it would be listed.
	e.want(http.StatusBadRequest, "", http.MethodPut, "int", "api/v3/collections/corp/tools/", tokWriter, good)
	e.want(http.StatusBadRequest, "", http.MethodPut, "int", "download/corp-tools-1.0.0.tgz", tokWriter, good)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", versionsPath("corp", "nothing"), tokReader, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "int", versionsPath("acme", "web"), tokScoped, nil)
}

func TestHostedUploadLimits(t *testing.T) {
	e := newEnv(t)
	old := maxScanBytes
	maxScanBytes = 1024
	defer func() { maxScanBytes = old }()
	// A tarball that unpacks to more than is read is refused.
	big := fakeupstream.AnsibleCollection(t, "corp", "big", "1.0.0", map[string]any{"description": strings.Repeat("x", 4096)})
	if rec := e.publish("int", tokWriter, "corp-big-1.0.0.tar.gz", big, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized: %d %s", rec.Code, rec.Body)
	}
}

func TestTokenAuth(t *testing.T) {
	var got string
	h := TokenAuth(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") }))
	for in, want := range map[string]string{ //nolint:gosec // Shapes of a header, not credentials.
		"Token stw_abc":           "Bearer stw_abc",
		"token  stw_abc ":         "Bearer stw_abc",
		"Bearer stw_abc":          "Bearer stw_abc",
		"Basic dTpw":              "Basic dTpw",
		"Token":                   "Token",
		"Token a b":               "Token a b",
		"Token \x7f":              "Token \x7f",
		"":                        "",
		"Token stw_abc, Bearer x": "Token stw_abc, Bearer x",
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		if in != "" {
			req.Header.Set("Authorization", in)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got != want {
			t.Errorf("TokenAuth(%q) = %q, want %q", in, got, want)
		}
	}
	// Two headers are left for the authenticator to refuse.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header.Add("Authorization", "Token stw_abc")
	req.Header.Add("Authorization", "Token stw_def")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "Token stw_abc" {
		t.Errorf("two headers: %q", got)
	}
}
