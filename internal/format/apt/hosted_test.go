package apt

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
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
	keyEnv    = "STOWHOUSE_TEST_APT_SIGNING_KEY"
	tokWrite  = "stw_apt_writer"  // read, write
	tokRead   = "stw_apt_reader"  // read
	tokDelete = "stw_apt_deleter" // read, delete
)

// hostedEnv is a set of hosted apt repositories behind the
// authentication middleware the server mounts them with.
type hostedEnv struct {
	t        *testing.T
	cfg      *config.Config
	store    *testutil.Store
	store2   meta.Hosted        // replaces store as the handlers' Hosted when set
	indexes  meta.HostedIndexes // the handlers' shared index store; nil shares nothing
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
	apt := "apt: {distributions: [stable], architectures: [amd64, arm64], signing_key_env: " + keyEnv + "}"
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: debs, format: apt, type: hosted, %[1]s}
  - {name: redeploy, format: apt, type: hosted, hosted: {deployment: allow_redeploy}, %[1]s}
  - {name: frozen, format: apt, type: hosted, hosted: {deployment: read_only}, %[1]s}
  - {name: small, format: apt, type: hosted, hosted: {max_upload_bytes: 64}, %[1]s}
  - {name: quota, format: apt, type: hosted, quota: {max_bytes: 10}, %[1]s}
  - {name: tools, format: apt, type: hosted, apt: {distributions: [internal], component: tools, signing_key_env: %[2]s}}
  - {name: extras, format: apt, type: hosted, apt: {distributions: [stable], architectures: [amd64], contents: true, valid_until: 2h, signing_key_env: %[2]s}}
  - {name: multi, format: apt, type: hosted, apt: {distributions: [bookworm, trixie], components: [main, contrib], architectures: [amd64, arm64], signing_key_env: %[2]s}}
auth:
  anonymous_read: false
  tokens:
    - {name: writer, sha256: %[3]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[4]s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %[5]s, repositories: ["*"], scopes: [read, delete]}
`, apt, keyEnv, auth.Hash(tokWrite), auth.Hash(tokRead), auth.Hash(tokDelete))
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
		e.mount(repo, nil, e.blobs)
	}
	return e
}

// mount builds repo's handler, with rules as its policy (nil: none).
func (e *hostedEnv) mount(repo config.Repository, rules []config.Rule, blobs blob.Store) {
	e.t.Helper()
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
		Hosted: cmp.Or[meta.Hosted](e.store2, e.store), HostedIndexes: e.indexes, Blobs: blobs, Policy: eng, Audit: rec, Auth: e.authn, Usage: e.store,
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
	return e.doOn(e.handlers[repo], method, repo, path, token, body, hdr...)
}

// doOn is do against h, one of several handlers ("replicas") of repo.
func (e *hostedEnv) doOn(h http.Handler, method, repo, path, token string, body []byte, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func (e *hostedEnv) put(repo, name string, deb []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodPut, repo, "upload/"+name, tokWrite, deb)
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

// release fetches, verifies (InRelease and Release.gpg, with the public
// key the repository serves) and parses repo's Release, and checks every
// file it lists against what the repository serves.
func (e *hostedEnv) release(repo, dist string) *release {
	e.t.Helper()
	kr, err := pgp.ParseKeyring(e.get(repo, PublicKeyFile))
	if err != nil {
		e.t.Fatal(err)
	}
	text, _, err := kr.VerifyClearsigned(e.get(repo, "dists/"+dist+"/InRelease"), time.Now())
	if err != nil {
		e.t.Fatalf("InRelease: %v", err)
	}
	plain := e.get(repo, "dists/"+dist+"/Release")
	if !bytes.Equal(text, plain) {
		e.t.Errorf("InRelease text differs from Release:\n%s\n---\n%s", text, plain)
	}
	if _, err := kr.VerifyDetached(plain, e.get(repo, "dists/"+dist+"/Release.gpg"), time.Now()); err != nil {
		e.t.Fatalf("Release.gpg: %v", err)
	}
	rel, err := parseRelease(plain)
	if err != nil {
		e.t.Fatal(err)
	}
	for p, ref := range rel.files {
		b := e.get(repo, "dists/"+dist+"/"+p)
		if sum := sha256.Sum256(b); blob.Digest(sum) != ref.digest || int64(len(b)) != ref.size {
			e.t.Errorf("%s does not match its Release entry", p)
		}
	}
	return rel
}

func gunzip(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestHostedUploadIndexesAndDownload(t *testing.T) {
	e := newHostedEnv(t)
	helloAMD := testDeb(t, testControl)
	helloARM := testDeb(t, strings.Replace(testControl, "amd64", "arm64", 1))
	docs := fakeupstream.MinimalDeb(t, "docs", "1.0-1", "all")

	rec := e.put("debs", "hello_2.10-3_amd64.deb", helloAMD)
	wantCode(t, "PUT hello amd64", rec, http.StatusCreated)
	if loc := rec.Header().Get("Location"); loc != "/repository/debs/pool/main/h/hello/hello_2.10-3_amd64.deb" {
		t.Errorf("Location = %s", loc)
	}
	if !strings.Contains(rec.Body.String(), `"version":"1:2.10-3"`) {
		t.Errorf("PUT answer = %s", rec.Body.String())
	}
	wantCode(t, "PUT hello arm64", e.put("debs", "hello_2.10-3_arm64.deb", helloARM), http.StatusCreated)
	wantCode(t, "PUT docs", e.do(http.MethodPut, "debs", "docs_1.0-1_all.deb", tokWrite, docs), http.StatusCreated)

	// One version with a file per architecture.
	files, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "debs", Name: "hello"})
	if err != nil || len(files) != 2 || files[0].Version != "1:2.10-3" {
		t.Fatalf("hello files = %+v, %v", files, err)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "debs", "hello", "1:2.10-3"); err != nil {
		t.Fatal(err)
	}

	rel := e.release("debs", "stable")
	if rel.suite != "stable" || rel.codename != "stable" || len(rel.files) != 8 {
		t.Errorf("release = %+v", rel)
	}
	amd := string(e.get("debs", "dists/stable/main/binary-amd64/Packages"))
	if gunzip(t, e.get("debs", "dists/stable/main/binary-amd64/Packages.gz")) != amd {
		t.Error("Packages.gz is not Packages compressed")
	}
	for _, want := range []string{
		"Package: docs\n", "Filename: pool/main/d/docs/docs_1.0-1_all.deb\n",
		"Package: hello\nVersion: 1:2.10-3\nArchitecture: amd64\n", "Description: greets\n a longer description\n .\n second paragraph\n",
		fmt.Sprintf("Filename: pool/main/h/hello/hello_2.10-3_amd64.deb\nSize: %d\nSHA256: %x\n", len(helloAMD), sha256.Sum256(helloAMD)),
	} {
		if !strings.Contains(amd, want) {
			t.Errorf("amd64 Packages lacks %q:\n%s", want, amd)
		}
	}
	if strings.Contains(amd, "arm64") {
		t.Errorf("amd64 Packages lists the arm64 package:\n%s", amd)
	}
	pkgs := map[string]int{}
	err = paragraphs(strings.NewReader(amd), func(string) bool { return true }, func(f map[string]string) error {
		pkgs[f["package"]]++
		return nil
	})
	if err != nil || pkgs["docs"] != 1 || pkgs["hello"] != 1 {
		t.Errorf("amd64 Packages paragraphs = %v, %v", pkgs, err)
	}
	arm := string(e.get("debs", "dists/stable/main/binary-arm64/Packages"))
	if !strings.Contains(arm, "hello_2.10-3_arm64.deb") || !strings.Contains(arm, "Package: docs") {
		t.Errorf("arm64 Packages:\n%s", arm)
	}

	if got := e.get("debs", "pool/main/h/hello/hello_2.10-3_amd64.deb"); !bytes.Equal(got, helloAMD) {
		t.Error("the downloaded .deb is not the uploaded one")
	}
	if log := e.audit.String(); !strings.Contains(log, `"action":"serve"`) || !strings.Contains(log, `"coords":"apt:hello@1:2.10-3"`) {
		t.Errorf("no serve audit for hello:\n%s", log)
	}
	// The generated Release is the same from another replica's handler.
	first := e.get("debs", "dists/stable/Release")
	e.mount(debsRepo(t, e.cfg), nil, e.blobs)
	if again := e.get("debs", "dists/stable/Release"); !bytes.Equal(first, again) {
		t.Errorf("Release differs between handlers:\n%s\n---\n%s", first, again)
	}
	// docs was published last.
	last, err := e.store.GetHostedFile(t.Context(), "debs", "pool/main/d/docs/docs_1.0-1_all.deb")
	if err != nil {
		t.Fatal(err)
	}
	// The Date is the repository's revision marker: the store's clock at
	// the last publish, never before the file it stored.
	if d := releaseDate(t, first); d.Before(last.CreatedAt.Truncate(time.Second)) || d.After(time.Now()) {
		t.Errorf("Release Date %v is not the last publish (%v):\n%s", d, last.CreatedAt, first)
	}
}

func debsRepo(t *testing.T, cfg *config.Config) config.Repository {
	t.Helper()
	r, ok := cfg.Repository("debs")
	if !ok {
		t.Fatal("no repository debs")
	}
	return r
}

func TestHostedComponentAndEmptyRepository(t *testing.T) {
	e := newHostedEnv(t)
	rel := e.release("tools", "internal")
	if len(rel.files) != 6 {
		t.Errorf("empty release lists %v", rel.files)
	}
	if b := e.get("tools", "dists/internal/tools/binary-amd64/Packages"); len(b) != 0 {
		t.Errorf("empty Packages = %q", b)
	}
	if !strings.Contains(string(e.get("tools", "dists/internal/Release")), "Date: Thu, 01 Jan 1970 00:00:00 UTC\n") {
		t.Error("an empty repository's Release is not dated at the epoch")
	}
	rec := e.put("tools", "tool_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "tool", "1.0", "amd64"))
	wantCode(t, "PUT tool", rec, http.StatusCreated)
	if !strings.Contains(rec.Body.String(), `"path":"pool/tools/t/tool/tool_1.0_amd64.deb"`) {
		t.Errorf("PUT answer = %s", rec.Body.String())
	}
	e.release("tools", "internal")
}

func TestHostedRedeployRules(t *testing.T) {
	e := newHostedEnv(t)
	v1 := fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")
	v1b := testDeb(t, "Package: hello\nVersion: 1.0\nArchitecture: amd64\nDescription: rebuilt\n")
	wantCode(t, "first", e.put("debs", "hello_1.0_amd64.deb", v1), http.StatusCreated)
	rec := e.put("debs", "hello_1.0_amd64.deb", v1b)
	wantCode(t, "re-upload", rec, http.StatusConflict)
	if !strings.Contains(rec.Body.String(), "does not allow redeploying") {
		t.Errorf("conflict = %s", rec.Body.String())
	}
	// The same version under another epoch has the same file name.
	wantCode(t, "epoch", e.put("debs", "hello_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "hello", "1:1.0", "amd64")), http.StatusConflict)
	wantCode(t, "next version", e.put("debs", "hello_1.1_amd64.deb", fakeupstream.MinimalDeb(t, "hello", "1.1", "amd64")), http.StatusCreated)

	wantCode(t, "redeploy first", e.put("redeploy", "hello_1.0_amd64.deb", v1), http.StatusCreated)
	before := e.get("redeploy", "dists/stable/main/binary-amd64/Packages")
	wantCode(t, "redeploy", e.put("redeploy", "hello_1.0_amd64.deb", v1b), http.StatusOK)
	after := string(e.get("redeploy", "dists/stable/main/binary-amd64/Packages"))
	if bytes.Equal(before, []byte(after)) || !strings.Contains(after, "Description: rebuilt") {
		t.Errorf("the index does not list the redeployed package:\n%s", after)
	}
	if strings.Count(after, "Package: hello") != 1 {
		t.Errorf("the index lists the package twice:\n%s", after)
	}
}

func TestHostedUploadRefusals(t *testing.T) {
	e := newHostedEnv(t)
	good := fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")
	hugeDict := xzOf(t, tarOf(t, "./control", testControl))
	hugeDict[12+bytes.Index(hugeDict[12:], []byte{0x21, 0x01})+2] = 40
	xz := arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.xz", hugeDict}, arMember{"data.tar.xz", nil})
	for _, c := range []struct {
		name, repo, file, token string
		body                    []byte
		code                    int
		msg                     string
	}{
		{"bad name", "debs", "hello.deb", tokWrite, good, http.StatusBadRequest, "<package>_<version"},
		{"udeb", "debs", "hello_1.0_amd64.udeb", tokWrite, good, http.StatusBadRequest, "<package>_<version"},
		{"anonymous", "debs", "hello_1.0_amd64.deb", "", good, http.StatusUnauthorized, ""},
		{"reader", "debs", "hello_1.0_amd64.deb", tokRead, good, http.StatusForbidden, ""},
		{"read-only", "frozen", "hello_1.0_amd64.deb", tokWrite, good, http.StatusMethodNotAllowed, "read-only"},
		{"architecture", "debs", "hello_1.0_riscv64.deb", tokWrite, fakeupstream.MinimalDeb(t, "hello", "1.0", "riscv64"), http.StatusBadRequest, "not one of this repository's"},
		{"not a deb", "debs", "hello_1.0_amd64.deb", tokWrite, []byte("PK zip"), http.StatusBadRequest, "not an ar archive"},
		{"xz dictionary", "debs", "hello_2.10-3_amd64.deb", tokWrite, xz, http.StatusBadRequest, "LZMA2 dictionary larger than 64 MiB"},
		{"name mismatch", "debs", "other_1.0_amd64.deb", tokWrite, good, http.StatusBadRequest, "does not match the package's control file (hello_1.0_amd64.deb)"},
		{"version mismatch", "debs", "hello_2.0_amd64.deb", tokWrite, good, http.StatusBadRequest, "does not match"},
		{"too large", "small", "hello_1.0_amd64.deb", tokWrite, good, http.StatusRequestEntityTooLarge, "max_upload_bytes"},
		{"over quota", "quota", "hello_1.0_amd64.deb", tokWrite, good, http.StatusForbidden, "quota"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := e.do(http.MethodPut, c.repo, c.file, c.token, c.body)
			wantCode(t, "PUT", rec, c.code)
			if !strings.Contains(rec.Body.String(), c.msg) {
				t.Errorf("answer %q lacks %q", rec.Body.String(), c.msg)
			}
		})
	}
	if files, _ := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "debs"}); len(files) != 0 {
		t.Errorf("refused uploads stored %+v", files)
	}
	if log := e.audit.String(); !strings.Contains(log, `"action":"hosted_refuse"`) {
		t.Errorf("no refusal audited:\n%s", log)
	}
}

func TestHostedUploadCompressedControl(t *testing.T) {
	tr := tarOf(t, "./control", testControl)
	for c, body := range map[string][]byte{"xz": xzOf(t, tr), "zst": zstOf(t, tr)} {
		e := newHostedEnv(t)
		deb := arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar." + c, body}, arMember{"data.tar." + c, nil})
		wantCode(t, "PUT "+c, e.put("debs", "hello_2.10-3_amd64.deb", deb), http.StatusCreated)
		if amd := string(e.get("debs", "dists/stable/main/binary-amd64/Packages")); !strings.Contains(amd, "Package: hello\n") {
			t.Errorf("%s: Packages lacks the package:\n%s", c, amd)
		}
	}
}

func TestHostedPublishPolicy(t *testing.T) {
	e := newHostedEnv(t)
	e.mount(debsRepo(t, e.cfg), []config.Rule{testutil.PublishGateRule()}, e.blobs)
	rec := e.put("debs", "blocked_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "blocked", "1.0", "amd64"))
	wantCode(t, "PUT blocked", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "refused by policy rule gate") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	if strings.Contains(string(e.get("debs", "dists/stable/main/binary-amd64/Packages")), "blocked") {
		t.Error("a refused package is indexed")
	}
	wantCode(t, "PUT allowed", e.put("debs", "fine_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "fine", "1.0", "amd64")), http.StatusCreated)
}

func TestHostedDelete(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT", e.put("debs", "hello_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")), http.StatusCreated)
	const p = "pool/main/h/hello/hello_1.0_amd64.deb"
	if !strings.Contains(string(e.get("debs", "dists/stable/main/binary-amd64/Packages")), p) {
		t.Fatal("not indexed")
	}
	wantCode(t, "DELETE as writer", e.do(http.MethodDelete, "debs", p, tokWrite, nil), http.StatusForbidden)
	wantCode(t, "DELETE frozen", e.do(http.MethodDelete, "frozen", p, tokDelete, nil), http.StatusMethodNotAllowed)
	wantCode(t, "DELETE", e.do(http.MethodDelete, "debs", p, tokDelete, nil), http.StatusNoContent)
	wantCode(t, "DELETE again", e.do(http.MethodDelete, "debs", p, tokDelete, nil), http.StatusNotFound)
	wantCode(t, "DELETE an index", e.do(http.MethodDelete, "debs", "dists/stable/Release", tokDelete, nil), http.StatusNotFound)
	wantCode(t, "GET deleted", e.do(http.MethodGet, "debs", p, tokRead, nil), http.StatusNotFound)
	if strings.Contains(string(e.get("debs", "dists/stable/main/binary-amd64/Packages")), p) {
		t.Error("a deleted package is still indexed")
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "debs", "hello", "1.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("version after its last file was deleted: %v", err)
	}
}

func TestHostedRoutes(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT", e.put("debs", "hello_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")), http.StatusCreated)
	rec := e.do(http.MethodGet, "debs", "dists/stable/InRelease", tokRead, nil)
	tag := rec.Header().Get("ETag")
	wantCode(t, "revalidate InRelease", e.do(http.MethodGet, "debs", "dists/stable/InRelease", tokRead, nil, "If-None-Match", tag), http.StatusNotModified)
	head := e.do(http.MethodHead, "debs", "dists/stable/Release", tokRead, nil)
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "0" {
		t.Errorf("HEAD Release = %d, %d bytes, length %s", head.Code, head.Body.Len(), head.Header().Get("Content-Length"))
	}
	const p = "pool/main/h/hello/hello_1.0_amd64.deb"
	deb := e.do(http.MethodGet, "debs", p, tokRead, nil)
	wantCode(t, "revalidate deb", e.do(http.MethodGet, "debs", p, tokRead, nil, "If-None-Match", deb.Header().Get("ETag")), http.StatusNotModified)
	if h := e.do(http.MethodHead, "debs", p, tokRead, nil); h.Code != http.StatusOK || h.Body.Len() != 0 {
		t.Errorf("HEAD deb = %d with %d bytes", h.Code, h.Body.Len())
	}
	for _, c := range []struct {
		method, path, token string
		code                int
	}{
		{http.MethodGet, "dists/stable/main/binary-amd64/Packages.xz", tokRead, http.StatusNotFound},
		{http.MethodGet, "dists/other/InRelease", tokRead, http.StatusNotFound},
		{http.MethodGet, "pool/other/h/hello/" + "hello_1.0_amd64.deb", tokRead, http.StatusNotFound},
		{http.MethodGet, "../etc/passwd", tokRead, http.StatusNotFound},
		{http.MethodGet, "", tokRead, http.StatusNotFound},
		{http.MethodGet, "dists/stable/InRelease", "", http.StatusUnauthorized},
		{http.MethodGet, PublicKeyFile, "", http.StatusUnauthorized},
		{http.MethodGet, p, "", http.StatusUnauthorized},
		{http.MethodPost, "dists/stable/InRelease", tokWrite, http.StatusMethodNotAllowed},
	} {
		wantCode(t, c.method+" "+c.path, e.do(c.method, "debs", c.path, c.token, nil), c.code)
	}
	if rec := e.do(http.MethodGet, "debs", "pool%2Fmain", tokRead, nil); rec.Code != http.StatusNotFound {
		t.Errorf("escaped slash = %d", rec.Code)
	}
}

// The index build reuses its snapshot while the stored packages are the
// same, and leaves out a package whose blob is gone.
func TestHostedIndexSnapshot(t *testing.T) {
	e := newHostedEnv(t)
	old := indexListPage
	indexListPage = 1
	t.Cleanup(func() { indexListPage = old })
	wantCode(t, "PUT a", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	wantCode(t, "PUT b", e.put("debs", "bb_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "bb", "1.0", "amd64")), http.StatusCreated)
	h := e.raw["debs"]
	s1, err := h.indexes(t.Context(), "stable")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := h.indexes(t.Context(), "stable")
	if err != nil || s1 != s2 {
		t.Fatalf("unchanged packages rebuilt the snapshot (%v)", err)
	}
	if !strings.Contains(string(s1.files["main/binary-amd64/Packages"]), "Package: bb") {
		t.Error("the second page of packages is not indexed")
	}

	// A fresh handler that cannot read bb's blob fails the indexes rather
	// than caching a snapshot without bb; once the blob reads again, bb
	// is indexed.
	f, err := e.store.GetHostedFile(t.Context(), "debs", "pool/main/b/bb/bb_1.0_amd64.deb")
	if err != nil {
		t.Fatal(err)
	}
	mb := &missingBlob{Store: e.blobs, d: f.Digest, gone: true}
	e.mount(debsRepo(t, e.cfg), nil, mb)
	wantCode(t, "GET Packages with bb's blob unreadable", e.do(http.MethodGet, "debs", "dists/stable/main/binary-amd64/Packages", tokRead, nil), http.StatusInternalServerError)
	wantCode(t, "GET a .deb whose blob is gone", e.do(http.MethodGet, "debs", f.Path, tokRead, nil), http.StatusInternalServerError)
	mb.gone = false
	if pk := string(e.get("debs", "dists/stable/main/binary-amd64/Packages")); !strings.Contains(pk, "Package: bb") || !strings.Contains(pk, "Package: aa") {
		t.Errorf("Packages once bb's blob reads again:\n%s", pk)
	}
}

// A stored file that is not a valid .deb (an import, say) is left out of
// the indexes, which are still served.
func TestHostedIndexSkipsInvalidPackage(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	junk := []byte("not a deb")
	info, err := e.blobs.Put(t.Context(), bytes.NewReader(junk), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	sha1 := make([]byte, 20)
	_, err = e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "debs", Name: "zz", Actor: "test", Time: time.Now(),
		Version: &meta.HostedVersion{Version: "1.0"},
		Files:   []meta.HostedFile{{Path: "pool/main/z/zz/zz_1.0_amd64.deb", Digest: info.Digest, Size: info.Size, SHA1: sha1, Pin: info.Pin}}})
	if err != nil {
		t.Fatal(err)
	}
	if pk := string(e.get("debs", "dists/stable/main/binary-amd64/Packages")); strings.Contains(pk, "zz") || !strings.Contains(pk, "Package: aa") {
		t.Errorf("Packages with an invalid stored file:\n%s", pk)
	}
}

// Deleting the newest package dates the Release at the deletion, never
// back at the previous upload, on any replica.
func TestHostedDeleteKeepsDateMonotonic(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT aa", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	nextSecond()
	wantCode(t, "PUT bb", e.put("debs", "bb_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "bb", "1.0", "amd64")), http.StatusCreated)
	before := releaseDate(t, e.get("debs", "dists/stable/Release"))
	nextSecond()
	wantCode(t, "DELETE bb", e.do(http.MethodDelete, "debs", "pool/main/b/bb/bb_1.0_amd64.deb", tokDelete, nil), http.StatusNoContent)
	after := releaseDate(t, e.get("debs", "dists/stable/Release"))
	if !after.After(before) {
		t.Errorf("Date after deleting the newest package = %v, not after %v", after, before)
	}
	e.mount(debsRepo(t, e.cfg), nil, e.blobs)
	if again := releaseDate(t, e.get("debs", "dists/stable/Release")); !again.Equal(after) {
		t.Errorf("another replica dates %v, want %v", again, after)
	}
}

// A redeploy that moves a file to the same version under another epoch
// removes the version it emptied.
// A bundle import or replication keeps the times its files were first
// uploaded at: one that adds a package uploaded long ago, or replaces a
// package with an older one, still moves the Date forward, with no audit
// event of the import stored (the audit log is best-effort).
func TestHostedImportKeepsDateMonotonic(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT aa", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	before := releaseDate(t, e.get("debs", "dists/stable/Release"))
	a, err := e.store.GetHostedFile(t.Context(), "debs", "pool/main/a/aa/aa_1.0_amd64.deb")
	if err != nil {
		t.Fatal(err)
	}
	imported := func(what string, f meta.HostedFile, deb []byte, redeploy bool) {
		t.Helper()
		nextSecond()
		info, err := e.blobs.Put(t.Context(), bytes.NewReader(deb), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		f.Digest, f.Size, f.Pin, f.CreatedAt = info.Digest, info.Size, info.Pin, a.CreatedAt.Add(-48*time.Hour)
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "debs", Name: f.Name,
			Version: &meta.HostedVersion{Version: f.Version}, Files: []meta.HostedFile{f},
			KeepFileTimes: true, Redeploy: redeploy, Actor: "import", Time: f.CreatedAt}); err != nil {
			t.Fatal(err)
		}
		after := releaseDate(t, e.get("debs", "dists/stable/Release"))
		if !after.After(before) {
			t.Errorf("%s: Date %v, not after %v", what, after, before)
		}
		before = after
	}
	b := a
	b.Path, b.Name = "pool/main/b/bb/bb_1.0_amd64.deb", "bb"
	imported("an import adding an older package", b, fakeupstream.MinimalDeb(t, "bb", "1.0", "amd64"), false)
	if !strings.Contains(string(e.get("debs", "dists/stable/main/binary-amd64/Packages")), "Package: bb\n") {
		t.Error("the imported package is not indexed")
	}
	imported("an import replacing a package with an older one", a,
		testDeb(t, "Package: aa\nVersion: 1.0\nArchitecture: amd64\nDescription: older\n"), true)
	if !strings.Contains(string(e.get("debs", "dists/stable/main/binary-amd64/Packages")), "Description: older\n") {
		t.Error("the replacing package is not indexed")
	}
	if evs, err := e.store.ListAudit(t.Context(), meta.AuditFilter{Repo: "debs", Action: meta.ActionImport}); err != nil || len(evs) != 0 {
		t.Errorf("import audit events = %v, %v; the test means to store none", evs, err)
	}
}

func TestHostedRedeployEpochDropsEmptyVersion(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT 1.0", e.put("redeploy", "hello_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")), http.StatusCreated)
	wantCode(t, "PUT 1.0 arm64", e.put("redeploy", "hello_1.0_arm64.deb", fakeupstream.MinimalDeb(t, "hello", "1.0", "arm64")), http.StatusCreated)
	wantCode(t, "PUT 1:1.0", e.put("redeploy", "hello_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "hello", "1:1.0", "amd64")), http.StatusOK)
	// 1.0 still holds its arm64 file.
	if _, err := e.store.GetHostedVersion(t.Context(), "redeploy", "hello", "1.0"); err != nil {
		t.Fatalf("1.0 with a file left: %v", err)
	}
	wantCode(t, "PUT 1:1.0 arm64", e.put("redeploy", "hello_1.0_arm64.deb", fakeupstream.MinimalDeb(t, "hello", "1:1.0", "arm64")), http.StatusOK)
	if _, err := e.store.GetHostedVersion(t.Context(), "redeploy", "hello", "1.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("emptied version 1.0: %v, want not found", err)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "redeploy", "hello", "1:1.0"); err != nil {
		t.Errorf("version 1:1.0: %v", err)
	}
}

func releaseDate(t *testing.T, release []byte) time.Time {
	t.Helper()
	rel, err := parseRelease(release)
	if err != nil {
		t.Fatal(err)
	}
	return rel.date
}

// failingList is a store whose file listing fails.
type failingList struct{ *testutil.Store }

func (failingList) ListHostedFiles(context.Context, meta.HostedFileFilter) ([]meta.HostedFile, error) {
	return nil, errors.New("database down")
}

func TestHostedIndexStoreFailure(t *testing.T) {
	e := newHostedEnv(t)
	e.store2 = failingList{e.store}
	e.mount(debsRepo(t, e.cfg), nil, e.blobs)
	wantCode(t, "GET InRelease", e.do(http.MethodGet, "debs", "dists/stable/InRelease", tokRead, nil), http.StatusInternalServerError)
}

// missingBlob is a blob store that has lost d.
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
	repo := debsRepo(t, e.cfg)
	deps := format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: &policy.Engine{}, Audit: &audit.Recorder{}, Auth: e.authn}

	t.Setenv(keyEnv, "")
	if _, err := NewHosted(repo, deps); err == nil || !strings.Contains(err.Error(), "holds no signing key") {
		t.Errorf("empty key env: %v", err)
	}
	const material = "not-a-key-but-secret-material"
	t.Setenv(keyEnv, material)
	_, err := NewHosted(repo, deps)
	if !errors.Is(err, pgp.ErrSigningKey) || strings.Contains(err.Error(), material) {
		t.Errorf("garbage key: %v", err)
	}
	t.Setenv(keyEnv, string(e.key.ArmoredPublicKey(t)))
	if _, err := NewHosted(repo, deps); !errors.Is(err, pgp.ErrSigningKey) {
		t.Errorf("public key: %v", err)
	}
	t.Setenv(keyEnv, string(e.key.SecretKey(t)))
	if _, err := NewHosted(repo, format.Deps{}); err == nil {
		t.Error("missing deps accepted")
	}
	proxy := repo
	proxy.Apt = nil
	if _, err := NewHosted(proxy, deps); err == nil {
		t.Error("a repository without an apt block accepted")
	}
}

// A signing key that has expired since startup fails index requests
// instead of serving unsigned or stale releases.
func TestHostedSigningKeyExpired(t *testing.T) {
	e := newHostedEnv(t)
	k := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Lifetime: time.Hour})
	t.Setenv(keyEnv, string(k.SecretKey(t)))
	e.mount(debsRepo(t, e.cfg), nil, e.blobs)
	e.raw["debs"].now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	wantCode(t, "GET InRelease", e.do(http.MethodGet, "debs", "dists/stable/InRelease", tokRead, nil), http.StatusInternalServerError)
}

// byHashGet fetches from debs the index rel lists at p, by its SHA-256.
func (e *hostedEnv) byHashGet(rel *release, p string) *httptest.ResponseRecorder {
	e.t.Helper()
	ref, ok := rel.files[p]
	if !ok {
		e.t.Fatalf("the Release does not list %s", p)
	}
	return e.do(http.MethodGet, "debs", "dists/stable/"+path.Dir(p)+"/by-hash/SHA256/"+ref.digest.Hex(), tokRead, nil)
}

// The Release announces Acquire-By-Hash and every index it lists is
// served by its SHA-256. An index a publish superseded stays served by
// hash for byHashWindow, so a client that read the earlier InRelease
// still gets the bytes it lists.
func TestHostedByHash(t *testing.T) {
	e := newHostedEnv(t)
	h := e.raw["debs"]
	now := time.Now()
	h.now = func() time.Time { return now }
	// built is the Release of the indexes built now. Once the handler's
	// clock is ahead of the real one its signatures are from the future,
	// so e.release (which verifies them) is used only before that.
	built := func() *release {
		t.Helper()
		s, err := h.indexes(t.Context(), "stable")
		if err != nil {
			t.Fatal(err)
		}
		rel, err := parseRelease(s.files[releaseFile])
		if err != nil {
			t.Fatal(err)
		}
		return rel
	}
	wantCode(t, "PUT a", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	rel1 := e.release("debs", "stable")
	if !rel1.byHash {
		t.Fatal("the Release does not say Acquire-By-Hash: yes")
	}
	const pk, gz = "main/binary-amd64/Packages", "main/binary-amd64/Packages.gz"
	for _, p := range []string{pk, gz, "main/binary-arm64/Packages"} {
		rec := e.byHashGet(rel1, p)
		wantCode(t, "GET by-hash "+p, rec, http.StatusOK)
		if !bytes.Equal(rec.Body.Bytes(), e.get("debs", "dists/stable/"+p)) {
			t.Errorf("by-hash %s differs from the file at its path", p)
		}
	}
	if ct := e.byHashGet(rel1, gz).Header().Get("Content-Type"); ct != "application/gzip" {
		t.Errorf("by-hash Packages.gz Content-Type = %s", ct)
	}
	old := e.byHashGet(rel1, pk).Body.String()

	// A publish between a client's InRelease and its index request.
	wantCode(t, "PUT b", e.put("debs", "bb_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "bb", "1.0", "amd64")), http.StatusCreated)
	rel2 := e.release("debs", "stable")
	if rel2.files[pk].digest == rel1.files[pk].digest {
		t.Fatal("the publish did not change Packages")
	}
	rec := e.byHashGet(rel1, pk)
	wantCode(t, "GET superseded by-hash", rec, http.StatusOK)
	if rec.Body.String() != old || strings.Contains(old, "Package: bb") {
		t.Error("the superseded index is not the one the earlier Release listed")
	}
	wantCode(t, "GET current by-hash", e.byHashGet(rel2, pk), http.StatusOK)

	// A second publish inside the window keeps the first generation.
	now = now.Add(byHashWindow / 2)
	wantCode(t, "PUT c", e.put("debs", "cc_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "cc", "1.0", "amd64")), http.StatusCreated)
	built()
	wantCode(t, "GET first generation mid-window", e.byHashGet(rel1, pk), http.StatusOK)
	wantCode(t, "GET second generation mid-window", e.byHashGet(rel2, pk), http.StatusOK)

	// Past the first generation's window it is gone, without a rebuild;
	// the second, superseded later, is still served.
	now = now.Add(byHashWindow/2 + time.Second)
	wantCode(t, "GET first generation past its window", e.byHashGet(rel1, pk), http.StatusNotFound)
	wantCode(t, "GET second generation inside its window", e.byHashGet(rel2, pk), http.StatusOK)
	wantCode(t, "PUT d", e.put("debs", "dd_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "dd", "1.0", "amd64")), http.StatusCreated)
	s, err := h.indexes(t.Context(), "stable")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.byHash[path.Dir(pk)+"/by-hash/SHA256/"+rel1.files[pk].digest.Hex()]; ok {
		t.Error("an expired index was carried into the next snapshot")
	}

	for _, c := range []struct {
		path, token string
		code        int
	}{
		{"dists/stable/main/binary-amd64/by-hash/SHA256/" + strings.Repeat("0", 64), tokRead, http.StatusNotFound},
		{"dists/stable/main/binary-amd64/by-hash/SHA512/" + rel2.files[pk].digest.Hex(), tokRead, http.StatusNotFound},
		{"dists/stable/main/binary-arm64/by-hash/SHA256/" + rel2.files[pk].digest.Hex(), tokRead, http.StatusNotFound},
		{"dists/stable/main/binary-amd64/by-hash/SHA256/" + rel2.files[pk].digest.Hex(), "", http.StatusUnauthorized},
	} {
		wantCode(t, "GET "+c.path, e.do(http.MethodGet, "debs", c.path, c.token, nil), c.code)
	}
}

// Superseded indexes over the byte cap are dropped, those expiring first.
func TestKeepSupersededCap(t *testing.T) {
	old := byHashKeepBytes
	byHashKeepBytes = 10
	t.Cleanup(func() { byHashKeepBytes = old })
	now := time.Now()
	cur := map[string]hashedIndex{"cur": {b: []byte("12345678")}}
	prev := map[string]hashedIndex{
		"cur":     {b: []byte("12345678")},
		"listed":  {b: []byte("123456")},
		"older":   {b: []byte("123456"), until: now.Add(time.Minute)},
		"expired": {b: []byte("1"), until: now},
	}
	keepSuperseded(cur, prev, now)
	if len(cur) != 2 || !cur["cur"].until.IsZero() || !cur["listed"].until.Equal(now.Add(byHashWindow)) {
		t.Errorf("kept = %+v", cur)
	}
}

// A superseded index that alone is over the cap is dropped without
// evicting those that fit, and an index counts for the array it retains,
// not its length.
func TestKeepSupersededOversizedAndCapacity(t *testing.T) {
	old := byHashKeepBytes
	byHashKeepBytes = 10
	t.Cleanup(func() { byHashKeepBytes = old })
	now := time.Now()
	cur := map[string]hashedIndex{}
	keepSuperseded(cur, map[string]hashedIndex{
		"small": {b: []byte("1234"), until: now.Add(time.Minute)},
		"huge":  {b: []byte("12345678901234567890"), until: now.Add(2 * time.Minute)},
	}, now)
	if _, ok := cur["small"]; !ok || len(cur) != 1 {
		t.Errorf("an index over the whole cap evicted one that fits: kept %d", len(cur))
	}

	cur = map[string]hashedIndex{}
	keepSuperseded(cur, map[string]hashedIndex{
		"first":  {b: make([]byte, 4, 8), until: now.Add(time.Minute)},
		"second": {b: make([]byte, 4, 8), until: now.Add(2 * time.Minute)},
	}, now)
	if _, ok := cur["second"]; !ok || len(cur) != 1 {
		t.Errorf("two indexes retaining 16 bytes under a cap of 10: kept %d", len(cur))
	}
}

// A by-hash path is served when the index's own path fits the request
// path bound, however long the configured component is.
func TestHostedByHashLongComponent(t *testing.T) {
	e := newHostedEnv(t)
	repo := debsRepo(t, e.cfg)
	repo.Apt.Component = strings.Repeat("c", maxPathBytes-len("/dists/stable//binary-amd64/Packages.gz"))
	e.mount(repo, nil, e.blobs)
	dir := repo.Apt.Component + "/binary-amd64/"
	s, err := e.raw["debs"].indexes(t.Context(), "stable")
	if err != nil {
		t.Fatal(err)
	}
	gz := s.files[dir+"Packages.gz"]
	if rec := e.do(http.MethodGet, "debs", "dists/stable/"+dir+"Packages.gz", tokRead, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET Packages.gz at the path bound = %d", rec.Code)
	}
	p := fmt.Sprintf("dists/stable/%sby-hash/SHA256/%x", dir, sha256.Sum256(gz))
	rec := e.do(http.MethodGet, "debs", p, tokRead, nil)
	wantCode(t, "GET by-hash of an index at the path bound", rec, http.StatusOK)
	if !bytes.Equal(rec.Body.Bytes(), gz) {
		t.Error("by-hash bytes differ")
	}
	wantCode(t, "GET an over-long path that is not by-hash", e.do(http.MethodGet, "debs", "dists/stable/"+dir+"Packages.gz"+strings.Repeat("x", 30), tokRead, nil), http.StatusNotFound)
	wantCode(t, "GET a by-hash path over its own bound", e.do(http.MethodGet, "debs", p+strings.Repeat("0", 30), tokRead, nil), http.StatusNotFound)
}

// nextSecond waits until the clock's second changes: dates and revisions
// have second resolution.
func nextSecond() {
	now := time.Now()
	time.Sleep(now.Truncate(time.Second).Add(time.Second + 5*time.Millisecond).Sub(now))
}
