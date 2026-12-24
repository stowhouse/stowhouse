package rpm

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	keyEnv    = "STOWHOUSE_TEST_RPM_SIGNING_KEY"
	tokWrite  = "stw_rpm_writer"  // read, write
	tokRead   = "stw_rpm_reader"  // read
	tokDelete = "stw_rpm_deleter" // read, delete
	tokScoped = "stw_rpm_scoped"  // read, write, paths: hello
	helloPath = "Packages/h/hello-2.10-3.el9.x86_64.rpm"
	helloFile = "hello-2.10-3.el9.x86_64.rpm"
)

// hostedEnv is a set of hosted rpm repositories behind the
// authentication middleware the server mounts them with.
type hostedEnv struct {
	t        *testing.T
	cfg      *config.Config
	store    *testutil.Store
	store2   meta.Hosted // replaces store as the handlers' Hosted when set
	blobs    blob.Store
	audit    *testutil.SyncBuffer
	authn    *auth.Authenticator
	key      *testutil.PGPKey
	handlers map[string]http.Handler
	raw      map[string]*HostedHandler
}

func newHostedEnv(t *testing.T) *hostedEnv {
	t.Helper()
	key := testutil.NewPGPKey(t)
	t.Setenv(keyEnv, string(key.SecretKey(t)))
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: rpms, format: rpm, type: hosted, rpm: {signing_key_env: %[1]s}}
  - {name: redeploy, format: rpm, type: hosted, hosted: {deployment: allow_redeploy}, rpm: {signing_key_env: %[1]s}}
  - {name: frozen, format: rpm, type: hosted, hosted: {deployment: read_only}, rpm: {signing_key_env: %[1]s}}
  - {name: small, format: rpm, type: hosted, hosted: {max_upload_bytes: 64}, rpm: {signing_key_env: %[1]s}}
  - {name: quota, format: rpm, type: hosted, quota: {max_bytes: 10}, rpm: {signing_key_env: %[1]s}}
auth:
  anonymous_read: false
  tokens:
    - {name: writer, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %[4]s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %[5]s, repositories: ["*"], scopes: [read, write], paths: [hello]}
`, keyEnv, auth.Hash(tokWrite), auth.Hash(tokRead), auth.Hash(tokDelete), auth.Hash(tokScoped))
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	e := &hostedEnv{t: t, cfg: cfg, store: testutil.NewStore(), audit: &testutil.SyncBuffer{}, key: key,
		handlers: map[string]http.Handler{}, raw: map[string]*HostedHandler{}}
	if e.blobs, err = blob.NewFS(t.Context(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	testutil.Pin(e.blobs.(blob.PinnerSetter), e.store)
	if e.authn, err = auth.New(auth.Options{Config: cfg}); err != nil {
		t.Fatal(err)
	}
	for _, repo := range cfg.Repositories {
		e.mount(repo.Name, nil, e.blobs)
	}
	return e
}

// mount builds the handler of repository name, with rules as its policy.
func (e *hostedEnv) mount(name string, rules []config.Rule, blobs blob.Store) {
	e.t.Helper()
	repo, _ := e.cfg.Repository(name)
	eng, err := policy.New(policy.Options{Repo: repo.Name, Rules: rules, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = rec.Close(context.Background()) })
	h, err := Format{}.NewHostedHandler(repo, format.Deps{
		Hosted: cmp.Or[meta.Hosted](e.store2, e.store), Blobs: blobs, Policy: eng, Audit: rec, Auth: e.authn, Usage: e.store,
		Metrics: metrics.New(metrics.NewRegistry()),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.raw[repo.Name] = h.(*HostedHandler)
	e.handlers[repo.Name] = e.authn.WritableMiddleware(repo.Name, h)
}

func (e *hostedEnv) do(method, repo, path, token string, body []byte, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.handlers[repo].ServeHTTP(rec, req)
	return rec
}

func (e *hostedEnv) put(repo, file string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodPut, repo, "upload/"+file, tokWrite, body)
}

func (e *hostedEnv) get(repo, path string) []byte {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, path, tokRead, nil)
	wantCode(e.t, "GET "+path, rec, http.StatusOK)
	return rec.Body.Bytes()
}

func wantCode(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %s", what, rec.Code, code, rec.Body.String())
	}
}

// metadata fetches repo's repomd.xml, verifies repomd.xml.asc with the
// public key the repository serves, checks every file it lists against
// what is served, and returns it with the decompressed primary.
func (e *hostedEnv) metadata(repo string) (*repomd, string) {
	e.t.Helper()
	kr, err := pgp.ParseKeyring(e.get(repo, PublicKeyFile))
	if err != nil {
		e.t.Fatal(err)
	}
	doc := e.get(repo, repomdFile)
	if _, err := kr.VerifyDetached(doc, e.get(repo, signatureFile), time.Now()); err != nil {
		e.t.Fatalf("repomd.xml.asc: %v", err)
	}
	m, err := parseRepomd(doc)
	if err != nil {
		e.t.Fatal(err)
	}
	var primary string
	for _, d := range m.data {
		gz := e.get(repo, d.href)
		if blob.Sum(gz) != d.digest || int64(len(gz)) != d.size {
			e.t.Errorf("%s does not match its repomd.xml entry", d.href)
		}
		if d.typ == "primary" {
			zr, err := gzip.NewReader(bytes.NewReader(gz))
			if err != nil {
				e.t.Fatal(err)
			}
			b, _ := io.ReadAll(zr)
			primary = string(b)
		}
	}
	return m, primary
}

func helloRPM(t *testing.T) []byte { return fakeupstream.BuildRPM(t, helloSpec()) }

// simple is version 1.0-1 of name, noarch, with epoch (negative: none).
func simple(t *testing.T, name string, epoch int) []byte {
	return fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: name, Version: "1.0", Release: "1", Arch: "noarch", Epoch: epoch, Summary: name})
}

func TestHostedUploadMetadataAndDownload(t *testing.T) {
	e := newHostedEnv(t)
	m, primary := e.metadata("rpms")
	if m.newest != 0 || !strings.Contains(primary, `packages="0"`) {
		t.Errorf("empty repository: revision %d, primary %s", m.newest, primary)
	}
	rpm := helloRPM(t)
	rec := e.put("rpms", helloFile, rpm)
	wantCode(t, "PUT", rec, http.StatusCreated)
	if loc := rec.Header().Get("Location"); loc != "/repository/rpms/"+helloPath {
		t.Errorf("Location = %s", loc)
	}
	if !strings.Contains(rec.Body.String(), `"version":"2:2.10-3.el9.x86_64"`) {
		t.Errorf("PUT answer = %s", rec.Body.String())
	}
	if v, err := e.store.GetHostedVersion(t.Context(), "rpms", "hello", "2:2.10-3.el9.x86_64"); err != nil {
		t.Errorf("version: %v", err)
	} else if lic := StoredLicences(v.Metadata); len(lic) != 1 || lic[0] != "MIT" {
		t.Errorf("stored licences = %q, want the header's MIT", lic)
	}
	for _, md := range []string{"", "{", `{"license":""}`, `{"summary":"x"}`} {
		if lic := StoredLicences([]byte(md)); lic != nil {
			t.Errorf("StoredLicences(%q) = %q, want none", md, lic)
		}
	}
	m, primary = e.metadata("rpms")
	f, _ := e.store.GetHostedFile(t.Context(), "rpms", helloPath)
	// The revision is the repository's marker: the store's clock at the
	// publish, never before the file it stored.
	if m.newest < f.CreatedAt.Unix() || m.newest > time.Now().Unix() || !strings.Contains(primary, `<location href="`+helloPath+`"/>`) ||
		!strings.Contains(primary, `<checksum type="sha256" pkgid="YES">`+f.Digest.Hex()) {
		t.Errorf("revision %d (file at %v), primary:\n%s", m.newest, f.CreatedAt, primary)
	}
	got := e.do(http.MethodGet, "rpms", helloPath, tokRead, nil)
	wantCode(t, "GET rpm", got, http.StatusOK)
	if !bytes.Equal(got.Body.Bytes(), rpm) || got.Header().Get("Content-Type") != rpmContentType {
		t.Error("the served rpm differs")
	}
	if log := e.audit.String(); !strings.Contains(log, `"coords":"rpm:hello@2:2.10-3.el9.x86_64"`) {
		t.Errorf("no audit with the coordinates:\n%s", log)
	}
}

func TestHostedUploadRefusals(t *testing.T) {
	e := newHostedEnv(t)
	good := helloRPM(t)
	noSrc := helloSpec()
	noSrc.Header = replace(tagSourceRPM, nil)
	for _, c := range []struct {
		name, repo, file, token string
		body                    []byte
		code                    int
		msg                     string
	}{
		{"bad name", "rpms", "hello.rpm", tokWrite, good, http.StatusBadRequest, "<name>-<version>-<release>.<arch>.rpm"},
		{"binary as .src.rpm", "rpms", "hello-2.10-3.el9.src.rpm", tokWrite, good, http.StatusBadRequest, "does not match the package's header"},
		{"anonymous", "rpms", helloFile, "", good, http.StatusUnauthorized, ""},
		{"reader", "rpms", helloFile, tokRead, good, http.StatusForbidden, ""},
		{"read-only", "frozen", helloFile, tokWrite, good, http.StatusMethodNotAllowed, "read-only"},
		{"not an rpm", "rpms", helloFile, tokWrite, []byte("PK zip"), http.StatusBadRequest, "not a usable rpm"},
		{"binary lead without SOURCERPM", "rpms", helloFile, tokWrite, fakeupstream.BuildRPM(t, noSrc), http.StatusBadRequest, "disagrees with the header's SOURCERPM"},
		{"source as .x86_64.rpm", "rpms", helloFile, tokWrite, helloSRPM(t, false), http.StatusBadRequest, "does not match the package's header (hello-2.10-3.el9.src.rpm)"},
		{"name mismatch", "rpms", "other-2.10-3.el9.x86_64.rpm", tokWrite, good, http.StatusBadRequest, "does not match the package's header (" + helloFile + ")"},
		{"release mismatch", "rpms", "hello-2.10-4.el9.x86_64.rpm", tokWrite, good, http.StatusBadRequest, "does not match"},
		{"too large", "small", helloFile, tokWrite, good, http.StatusRequestEntityTooLarge, "max_upload_bytes"},
		{"over quota", "quota", helloFile, tokWrite, good, http.StatusForbidden, "quota"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := e.do(http.MethodPut, c.repo, c.file, c.token, c.body)
			wantCode(t, "PUT", rec, c.code)
			if !strings.Contains(rec.Body.String(), c.msg) {
				t.Errorf("answer %q lacks %q", rec.Body.String(), c.msg)
			}
		})
	}
	if files, _ := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "rpms"}); len(files) != 0 {
		t.Errorf("refused uploads stored %+v", files)
	}
	if log := e.audit.String(); !strings.Contains(log, `"action":"hosted_refuse"`) {
		t.Errorf("no refusal audited:\n%s", log)
	}
}

func TestHostedPublishPolicy(t *testing.T) {
	e := newHostedEnv(t)
	e.mount("rpms", []config.Rule{testutil.PublishGateRule()}, e.blobs)
	rec := e.put("rpms", "blocked-1.0-1.noarch.rpm", simple(t, "blocked", -1))
	wantCode(t, "PUT blocked", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "refused by policy rule gate") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	if _, primary := e.metadata("rpms"); strings.Contains(primary, "blocked") {
		t.Error("a refused package is listed")
	}
	wantCode(t, "PUT allowed", e.put("rpms", "fine-1.0-1.noarch.rpm", simple(t, "fine", -1)), http.StatusCreated)
}

func TestHostedRedeployRules(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "first", e.put("rpms", "tool-1.0-1.noarch.rpm", simple(t, "tool", -1)), http.StatusCreated)
	rec := e.put("rpms", "tool-1.0-1.noarch.rpm", simple(t, "tool", 1))
	wantCode(t, "same file name, another epoch", rec, http.StatusConflict)

	wantCode(t, "redeploy first", e.put("redeploy", "tool-1.0-1.noarch.rpm", simple(t, "tool", -1)), http.StatusCreated)
	wantCode(t, "redeploy epoch", e.put("redeploy", "tool-1.0-1.noarch.rpm", simple(t, "tool", 1)), http.StatusOK)
	if _, err := e.store.GetHostedVersion(t.Context(), "redeploy", "tool", "1.0-1.noarch"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("emptied version 1.0-1.noarch: %v, want not found", err)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "redeploy", "tool", "1:1.0-1.noarch"); err != nil {
		t.Errorf("version 1:1.0-1.noarch: %v", err)
	}
	if _, primary := e.metadata("redeploy"); strings.Count(primary, "<name>tool</name>") != 1 || !strings.Contains(primary, `epoch="1"`) {
		t.Errorf("primary after the redeploy:\n%s", primary)
	}
}

func TestHostedDeleteAndRoutes(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT", e.put("rpms", helloFile, helloRPM(t)), http.StatusCreated)
	rec := e.do(http.MethodGet, "rpms", repomdFile, tokRead, nil)
	wantCode(t, "revalidate repomd", e.do(http.MethodGet, "rpms", repomdFile, tokRead, nil, "If-None-Match", rec.Header().Get("ETag")), http.StatusNotModified)
	if h := e.do(http.MethodHead, "rpms", helloPath, tokRead, nil); h.Code != http.StatusOK || h.Body.Len() != 0 {
		t.Errorf("HEAD rpm = %d with %d bytes", h.Code, h.Body.Len())
	}
	for _, c := range []struct {
		method, path, token string
		code                int
	}{
		{http.MethodGet, "repodata/primary.xml.gz", tokRead, http.StatusNotFound},
		{http.MethodGet, "Packages/H/" + helloFile, tokRead, http.StatusNotFound},
		{http.MethodGet, "other/" + helloFile, tokRead, http.StatusNotFound},
		{http.MethodGet, "../etc/passwd", tokRead, http.StatusNotFound},
		{http.MethodGet, "Packages%2Fh", tokRead, http.StatusNotFound},
		{http.MethodGet, repomdFile, "", http.StatusUnauthorized},
		{http.MethodGet, PublicKeyFile, "", http.StatusUnauthorized},
		{http.MethodGet, helloPath, "", http.StatusUnauthorized},
		{http.MethodPost, repomdFile, tokWrite, http.StatusMethodNotAllowed},
		{http.MethodDelete, helloPath, tokWrite, http.StatusForbidden},
		{http.MethodDelete, repomdFile, tokDelete, http.StatusNotFound},
		{http.MethodDelete, helloPath, tokDelete, http.StatusNoContent},
		{http.MethodDelete, helloPath, tokDelete, http.StatusNotFound},
		{http.MethodGet, helloPath, tokRead, http.StatusNotFound},
	} {
		wantCode(t, c.method+" "+c.path, e.do(c.method, "rpms", c.path, c.token, nil), c.code)
	}
	if _, primary := e.metadata("rpms"); strings.Contains(primary, "hello") {
		t.Error("a deleted package is still listed")
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "rpms", "hello", "2:2.10-3.el9.x86_64"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("version after its file was deleted: %v", err)
	}
}

// Two handlers (replicas) over the same store serve the same metadata
// bytes, and a client holding the previous repomd.xml still gets the
// files it lists after a rebuild.
func TestHostedMetadataDeterministic(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT hello", e.put("rpms", helloFile, helloRPM(t)), http.StatusCreated)
	old, _ := e.metadata("rpms")
	wantCode(t, "PUT a", e.put("rpms", "a-1.0-1.noarch.rpm", simple(t, "a", 0)), http.StatusCreated)
	first := e.get("rpms", repomdFile)
	for _, d := range old.data {
		e.get("rpms", d.href)
	}
	e.mount("rpms", nil, e.blobs)
	if again := e.get("rpms", repomdFile); !bytes.Equal(first, again) {
		t.Errorf("another replica serves another repomd.xml:\n%s\n---\n%s", first, again)
	}
	e.metadata("rpms")
}

// The build reuses its snapshot while the stored packages are the same,
// reads every page of the listing, and fails rather than caching a
// snapshot without a package whose blob cannot be read.
func TestHostedMetadataSnapshot(t *testing.T) {
	e := newHostedEnv(t)
	old := metadataListPage
	metadataListPage = 1
	t.Cleanup(func() { metadataListPage = old })
	wantCode(t, "PUT a", e.put("rpms", "a-1.0-1.noarch.rpm", simple(t, "a", -1)), http.StatusCreated)
	wantCode(t, "PUT b", e.put("rpms", "b-1.0-1.noarch.rpm", simple(t, "b", -1)), http.StatusCreated)
	h := e.raw["rpms"]
	s1, err := h.metadata(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if s2, err := h.metadata(t.Context()); err != nil || s1 != s2 {
		t.Fatalf("unchanged packages rebuilt the snapshot (%v)", err)
	}
	if _, primary := e.metadata("rpms"); !strings.Contains(primary, "<name>b</name>") {
		t.Error("the second page of packages is not listed")
	}
	f, err := e.store.GetHostedFile(t.Context(), "rpms", "Packages/b/b-1.0-1.noarch.rpm")
	if err != nil {
		t.Fatal(err)
	}
	mb := &missingBlob{Store: e.blobs, d: f.Digest, gone: true}
	e.mount("rpms", nil, mb)
	wantCode(t, "GET repomd with b's blob unreadable", e.do(http.MethodGet, "rpms", repomdFile, tokRead, nil), http.StatusInternalServerError)
	mb.gone = false
	if _, primary := e.metadata("rpms"); !strings.Contains(primary, "<name>b</name>") {
		t.Error("b is not listed once its blob reads again")
	}

	// A stored file that is not an rpm (an import, say) is left out.
	info, err := e.blobs.Put(t.Context(), bytes.NewReader([]byte("junk")), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: "z", Actor: "test", Time: time.Now(),
		Version: &meta.HostedVersion{Version: "1-1.noarch"},
		Files:   []meta.HostedFile{{Path: "Packages/z/z-1-1.noarch.rpm", Digest: info.Digest, Size: info.Size, SHA1: make([]byte, 20), Pin: info.Pin}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, primary := e.metadata("rpms"); strings.Contains(primary, "<name>z</name>") || !strings.Contains(primary, `packages="2"`) {
		t.Errorf("primary with an invalid stored file:\n%s", primary)
	}
}

// A bundle import or replication keeps the times its files were first
// uploaded at: one that replaces a package with an older one still moves
// the revision forward, with no audit event of the import stored (the
// audit log is best-effort), and so does a PUT dated before the deletion
// it follows.
func TestHostedPackageImportKeepsRevisionMonotonic(t *testing.T) {
	e := newHostedEnv(t)
	const path = "Packages/a/a-1.0-1.noarch.rpm"
	wantCode(t, "PUT a", e.put("rpms", "a-1.0-1.noarch.rpm", simple(t, "a", -1)), http.StatusCreated)
	before, _ := e.metadata("rpms")
	f, err := e.store.GetHostedFile(t.Context(), "rpms", path)
	if err != nil {
		t.Fatal(err)
	}
	nextSecond()
	older := simple(t, "a", 7)
	info, err := e.blobs.Put(t.Context(), bytes.NewReader(older), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f.Digest, f.Size, f.Pin, f.CreatedAt = info.Digest, info.Size, info.Pin, f.CreatedAt.Add(-48*time.Hour)
	put := func() {
		t.Helper()
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: f.Name,
			Version: &meta.HostedVersion{Version: f.Version}, Files: []meta.HostedFile{f},
			KeepFileTimes: true, Redeploy: true, Actor: "import", Time: f.CreatedAt}); err != nil {
			t.Fatal(err)
		}
	}
	put()
	imported, primary := e.metadata("rpms")
	if imported.newest <= before.newest || !strings.Contains(primary, info.Digest.Hex()) {
		t.Errorf("revision after an import of an older package = %d, not after %d; primary:\n%s", imported.newest, before.newest, primary)
	}
	nextSecond()
	if _, err := e.store.DeleteHostedFile(t.Context(), "rpms", path); err != nil {
		t.Fatal(err)
	}
	deleted, _ := e.metadata("rpms")
	if deleted.newest <= imported.newest {
		t.Errorf("revision after a deletion = %d, not after %d", deleted.newest, imported.newest)
	}
	nextSecond()
	put()
	if again, _ := e.metadata("rpms"); again.newest <= deleted.newest {
		t.Errorf("revision after an earlier-dated write following a deletion = %d, not after %d", again.newest, deleted.newest)
	}
	if evs, err := e.store.ListAudit(t.Context(), meta.AuditFilter{Repo: "rpms"}); err != nil {
		t.Fatal(err)
	} else {
		for _, ev := range evs {
			if ev.Action == meta.ActionImport || ev.Action == meta.ActionHostedDelete {
				t.Errorf("audit event %+v; the test means to store none of an import or a deletion", ev)
			}
		}
	}
}

// Deleting the newest package moves the revision forward, never back to
// the previous upload's, on any replica.
func TestHostedDeleteKeepsRevisionMonotonic(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT a", e.put("rpms", "a-1.0-1.noarch.rpm", simple(t, "a", -1)), http.StatusCreated)
	nextSecond()
	wantCode(t, "PUT b", e.put("rpms", "b-1.0-1.noarch.rpm", simple(t, "b", -1)), http.StatusCreated)
	before, _ := e.metadata("rpms")
	nextSecond()
	wantCode(t, "DELETE b", e.do(http.MethodDelete, "rpms", "Packages/b/b-1.0-1.noarch.rpm", tokDelete, nil), http.StatusNoContent)
	after, _ := e.metadata("rpms")
	if after.newest <= before.newest {
		t.Errorf("revision after deleting the newest package = %d, not after %d", after.newest, before.newest)
	}
	e.mount("rpms", nil, e.blobs)
	if again, _ := e.metadata("rpms"); again.newest != after.newest {
		t.Errorf("another replica's revision is %d, want %d", again.newest, after.newest)
	}
}

// failingList is a store whose file listing fails.
type failingList struct{ *testutil.Store }

func (failingList) ListHostedFiles(context.Context, meta.HostedFileFilter) ([]meta.HostedFile, error) {
	return nil, errors.New("database down")
}

func TestHostedMetadataStoreFailure(t *testing.T) {
	e := newHostedEnv(t)
	e.store2 = failingList{e.store}
	e.mount("rpms", nil, e.blobs)
	wantCode(t, "GET repomd", e.do(http.MethodGet, "rpms", repomdFile, tokRead, nil), http.StatusInternalServerError)
}

// missingBlob is a blob store that has lost d while gone is set.
type missingBlob struct {
	blob.Store
	d    blob.Digest
	gone bool
}

func (m *missingBlob) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	if m.gone && d == m.d {
		return nil, blob.Info{}, blob.ErrNotFound
	}
	return m.Store.Get(ctx, d)
}

func TestNewHostedErrors(t *testing.T) {
	e := newHostedEnv(t)
	repo, _ := e.cfg.Repository("rpms")
	deps := format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: &policy.Engine{}, Audit: &audit.Recorder{}, Auth: e.authn}
	t.Setenv(keyEnv, "")
	if _, err := NewHosted(repo, deps); err == nil || !strings.Contains(err.Error(), "holds no signing key") {
		t.Errorf("empty key env: %v", err)
	}
	const material = "not-a-key-but-secret-material"
	t.Setenv(keyEnv, material)
	if _, err := NewHosted(repo, deps); !errors.Is(err, pgp.ErrSigningKey) || strings.Contains(err.Error(), material) {
		t.Errorf("garbage key: %v", err)
	}
	t.Setenv(keyEnv, string(e.key.SecretKey(t)))
	if _, err := NewHosted(repo, format.Deps{}); err == nil {
		t.Error("missing deps accepted")
	}
	noBlock := repo
	noBlock.RPM = nil
	if _, err := NewHosted(noBlock, deps); err == nil {
		t.Error("a repository without an rpm block accepted")
	}
}

// A signing key that has expired since startup fails metadata requests
// instead of serving an unsigned repomd.xml.
func TestHostedSigningKeyExpired(t *testing.T) {
	e := newHostedEnv(t)
	k := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Lifetime: time.Hour})
	t.Setenv(keyEnv, string(k.SecretKey(t)))
	e.mount("rpms", nil, e.blobs)
	e.raw["rpms"].now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	wantCode(t, "GET repomd", e.do(http.MethodGet, "rpms", repomdFile, tokRead, nil), http.StatusInternalServerError)
}

// nextSecond waits until the clock's second changes: dates and revisions
// have second resolution.
func nextSecond() {
	now := time.Now()
	time.Sleep(now.Truncate(time.Second).Add(time.Second + 5*time.Millisecond).Sub(now))
}
