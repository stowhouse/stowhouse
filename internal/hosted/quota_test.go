package hosted

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// brokenUsage fails every read.
type brokenUsage struct{ meta.Usage }

func (brokenUsage) GetUsage(context.Context, string) (meta.RepoUsage, error) {
	return meta.RepoUsage{}, errors.New("usage down")
}

func quotaRepo(t *testing.T, store *testutil.Store, usage meta.Usage, maxBytes int64, out, logs *bytes.Buffer) *Repo {
	t.Helper()
	rec, err := audit.New(audit.Options{Output: out})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	repo := repoConfig("", 0)
	if maxBytes > 0 {
		repo.Quota = &config.RepositoryQuota{MaxBytes: maxBytes}
	}
	h, err := New(repo, format.Deps{Hosted: store, Usage: usage, Blobs: &fakeBlobs{}, Policy: &policy.Engine{}, Audit: rec,
		Logger: slog.New(slog.NewTextHandler(logs, nil))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func quotaFile(t *testing.T, store *testutil.Store, path, content string) meta.HostedFile {
	d := blob.Sum([]byte(content))
	return meta.HostedFile{Path: path, Digest: d, Size: int64(len(content)), ContentType: "application/octet-stream",
		SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, store, d)}
}

func TestPublishOverQuota(t *testing.T) {
	ctx := t.Context()
	var out, logs bytes.Buffer
	store := testutil.NewStore()
	h := quotaRepo(t, store, store, 10, &out, &logs)
	if h.MaxBytes() != 10 {
		t.Fatalf("MaxBytes = %d", h.MaxBytes())
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/a", nil)
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "a"}
	if _, err := h.Publish(ctx, r, c, meta.HostedPublish{Name: "a", Files: []meta.HostedFile{quotaFile(t, store, "a", "12345678")}}); err != nil {
		t.Fatal(err)
	}
	_, err := h.Publish(ctx, r, c, meta.HostedPublish{Name: "b", Files: []meta.HostedFile{quotaFile(t, store, "b", "123")}})
	var he *Error
	var qe *meta.QuotaError
	if !errors.As(err, &he) || he.Status != http.StatusForbidden || he.Result != ResultOverQuota || !errors.As(err, &qe) {
		t.Fatalf("over-quota publish: %#v", err)
	}
	want := "repository h is over its storage quota (quota.max_bytes): 8 bytes used of 10; this publish adds 3 bytes"
	if he.Msg != want {
		t.Errorf("message = %q, want %q", he.Msg, want)
	}
	w := httptest.NewRecorder()
	h.FailUpload(w, r, c, err)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "quota.max_bytes") {
		t.Errorf("response %d %q", w.Code, w.Body.String())
	}
	if err := h.audit.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if log := out.String(); !strings.Contains(log, `"result":"over_quota"`) {
		t.Errorf("the refusal is not audited as over_quota:\n%s", log)
	}
}

func TestCheckQuota(t *testing.T) {
	ctx := t.Context()
	var out, logs bytes.Buffer
	store := testutil.NewStore()
	h := quotaRepo(t, store, store, 10, &out, &logs)
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/a", nil)
	if _, err := h.Publish(ctx, r, coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "a"},
		meta.HostedPublish{Name: "a", Files: []meta.HostedFile{quotaFile(t, store, "a", "1234567")}}); err != nil {
		t.Fatal(err)
	}
	if err := h.CheckQuota(ctx, 3); err != nil {
		t.Errorf("a publish that fits: %v", err)
	}
	var he *Error
	if err := h.CheckQuota(ctx, 4); !errors.As(err, &he) || he.Result != ResultOverQuota || he.Status != http.StatusForbidden {
		t.Errorf("a publish over: %v", err)
	}
	// Without a quota, or without a usage reader, nothing is checked
	// early.
	if err := quotaRepo(t, store, store, 0, &out, &logs).CheckQuota(ctx, 1<<40); err != nil {
		t.Errorf("no quota: %v", err)
	}
	if err := quotaRepo(t, store, nil, 10, &out, &logs).CheckQuota(ctx, 1<<40); err != nil {
		t.Errorf("no usage reader: %v", err)
	}
	// A failing read is logged and left to the transaction.
	if err := quotaRepo(t, store, brokenUsage{}, 10, &out, &logs).CheckQuota(ctx, 1<<40); err != nil {
		t.Errorf("failing usage read: %v", err)
	}
	if !strings.Contains(logs.String(), "usage down") {
		t.Errorf("the failing read is not logged: %s", logs.String())
	}
}

func (brokenUsage) GetNamespaceUsage(context.Context, string, string) (meta.NamespaceUsage, error) {
	return meta.NamespaceUsage{}, errors.New("namespace usage down")
}

// TestCheckQuotaIn: the early check holds a publish to its namespace's
// limit after the repository's, by the same rule.
func TestCheckQuotaIn(t *testing.T) {
	ctx := t.Context()
	var out, logs bytes.Buffer
	store := testutil.NewStore()
	rec, err := audit.New(audit.Options{Output: &out})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	newRepo := func(usage meta.Usage, maxBytes int64) *Repo {
		repo := repoConfig("", 0)
		repo.Quota = &config.RepositoryQuota{MaxBytes: maxBytes, Namespaces: map[string]int64{"dir": 10}}
		h, err := New(repo, format.Deps{Hosted: store, Usage: usage, Blobs: &fakeBlobs{}, Policy: &policy.Engine{}, Audit: rec,
			Logger: slog.New(slog.NewTextHandler(&logs, nil))}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := newRepo(store, 0)
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/dir/a", nil)
	if _, err := h.Publish(ctx, r, coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "dir/a"},
		meta.HostedPublish{Name: "dir/a", Files: []meta.HostedFile{quotaFile(t, store, "dir/a", "1234567")}}); err != nil {
		t.Fatal(err)
	}
	if err := h.CheckQuotaIn(ctx, "dir", 3); err != nil {
		t.Errorf("a publish that fits its namespace: %v", err)
	}
	var he *Error
	var qe *meta.QuotaError
	err = h.CheckQuotaIn(ctx, "dir", 4)
	if !errors.As(err, &he) || he.Result != ResultOverQuota || he.Status != http.StatusForbidden || !errors.As(err, &qe) || qe.Namespace != "dir" {
		t.Errorf("a publish over its namespace's limit: %v", err)
	}
	if want := "namespace dir of repository h is over its storage quota (quota.namespaces): 7 bytes used of 10; this publish adds 4 bytes"; he == nil || he.Msg != want {
		t.Errorf("message = %v, want %q", he, want)
	}
	// Of unknown size, only a full namespace refuses; one that adds
	// nothing never does.
	if err := h.CheckQuotaIn(ctx, "dir", meta.UnknownSize); err != nil {
		t.Errorf("a publish of unknown size into a namespace with room: %v", err)
	}
	if err := h.CheckQuotaIn(ctx, "dir", 0); err != nil {
		t.Errorf("a publish that adds nothing: %v", err)
	}
	// Another namespace, and none, have no limit.
	for _, ns := range []string{"other", ""} {
		if err := h.CheckQuotaIn(ctx, ns, 1<<40); err != nil {
			t.Errorf("namespace %q: %v", ns, err)
		}
	}
	// The repository's limit answers first.
	if err := newRepo(store, 8).CheckQuotaIn(ctx, "dir", 4); !errors.As(err, &qe) || qe.Namespace != "" {
		t.Errorf("over both limits: %v, want the repository's refusal", err)
	}
	// Without a usage reader nothing is checked early, and a failing
	// read is logged and left to the transaction.
	if err := newRepo(nil, 0).CheckQuotaIn(ctx, "dir", 1<<40); err != nil {
		t.Errorf("no usage reader: %v", err)
	}
	if err := newRepo(brokenUsage{}, 0).CheckQuotaIn(ctx, "dir", 1<<40); err != nil {
		t.Errorf("failing usage read: %v", err)
	}
	if !strings.Contains(logs.String(), "namespace usage down") {
		t.Errorf("the failing read is not logged: %s", logs.String())
	}
}
