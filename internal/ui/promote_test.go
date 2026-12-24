package ui_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"crypto/sha512"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// failingPromotions is the test store with promotions that fail.
type failingPromotions struct{ *testutil.Store }

func (failingPromotions) PromoteHosted(context.Context, meta.HostedPromotion) (meta.HostedPromoteResult, error) {
	return meta.HostedPromoteResult{}, errors.New("store down")
}

func publishNPM(t *testing.T, s meta.Hosted, repo, name, version string) {
	t.Helper()
	path := name + "/-/" + name + "-" + version + ".tgz"
	sum := sha1.Sum([]byte(path)) //nolint:gosec // See the import.
	s512 := sha512.Sum512([]byte(path))
	if _, err := s.PutHosted(t.Context(), meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: time.Now(),
		Version: &meta.HostedVersion{Version: version},
		Files: []meta.HostedFile{{Path: path, Digest: blob.Sum([]byte(path)), Size: int64(len(path)), SHA1: sum[:], SHA512: s512[:],
			Pin: testutil.PinBlob(t, s.(testutil.Pinner), blob.Sum([]byte(path)))}}}); err != nil {
		t.Fatal(err)
	}
}

func createHosted(t *testing.T, e *env, name, format string, mod func(*config.Repository)) {
	t.Helper()
	h := config.DefaultHosted()
	r := config.Repository{Name: name, Format: format, Type: config.TypeHosted, Hosted: &h}
	if mod != nil {
		mod(&r)
	}
	if _, err := e.srv.Admin().Create(t.Context(), "alice", r); err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
}

// TestPromoteForm checks the promote form of a hosted repository's page:
// shown to admins with the other hosted repositories of its format as
// targets, never to viewers, and its outcomes (promoted, moved, refused,
// dry-run findings, a store failure) shown as a message page.
func TestPromoteForm(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	createHosted(t, e, "stage", config.FormatNPM, nil)
	createHosted(t, e, "live", config.FormatNPM, nil)
	createHosted(t, e, "trial", config.FormatNPM, func(r *config.Repository) {
		dry := true
		r.DryRun, r.Policy = &dry, []string{"cooldown"}
	})
	createHosted(t, e, "wheels", config.FormatPyPI, nil)
	createHosted(t, e, "files", config.FormatGeneric, nil)
	publishNPM(t, e.store, "stage", "lib", "1.0.0")
	publishNPM(t, e.store, "stage", "lib", "2.0.0")

	r := e.get(t, "/ui/repositories/stage", admin)
	expect(t, "admin page", r, http.StatusOK, "Promote a version", `action="/ui/repositories/stage/promote"`, "<option>live</option>", "<option>trial</option>")
	if strings.Contains(r.body, "<option>wheels</option>") || strings.Contains(r.body, "<option>stage</option>") {
		t.Errorf("targets include another format or the repository itself")
	}
	r = e.get(t, "/ui/repositories/stage?package=lib&version=2.0.0", admin)
	expect(t, "pre-filled form", r, http.StatusOK, `name="package" value="lib"`, `name="version" value="2.0.0"`)
	if r := e.get(t, "/ui/repositories/stage", viewer); strings.Contains(r.body, "Promote a version") {
		t.Error("a viewer sees the promote form")
	}
	if r := e.get(t, "/ui/repositories/files", admin); strings.Contains(r.body, "Promote a version") {
		t.Error("a generic repository offers promotion")
	}
	if r := e.get(t, "/ui/repositories/npm", admin); strings.Contains(r.body, "Promote a version") {
		t.Error("a proxy offers promotion")
	}

	form := func(to, version string, move bool, token string) url.Values {
		v := url.Values{"csrf": {token}, "package": {" lib "}, "version": {version}, "to": {to}}
		if move {
			v.Set("move", "on")
		}
		return v
	}
	r = e.post(t, "/ui/repositories/stage/promote", form("live", "1.0.0", false, csrf), admin)
	expect(t, "promote", r, http.StatusOK, "Promoted npm:lib@1.0.0 from stage to live.", `href="/ui/repositories/live"`)
	if _, err := e.store.GetHostedVersion(t.Context(), "live", "lib", "1.0.0"); err != nil {
		t.Errorf("not promoted: %v", err)
	}
	r = e.post(t, "/ui/repositories/stage/promote", form("live", "1.0.0", false, csrf), admin)
	expect(t, "again", r, http.StatusConflict, "Not promoted", "already holds lib 1.0.0", `href="/ui/repositories/stage"`)
	r = e.post(t, "/ui/repositories/stage/promote", form("trial", "2.0.0", true, csrf), admin)
	expect(t, "move with findings", r, http.StatusOK, "Moved npm:lib@2.0.0 from stage to trial.", "Dry-run rules would have refused it: cooldown")
	if _, err := e.store.GetHostedVersion(t.Context(), "stage", "lib", "2.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("moved version still in stage: %v", err)
	}
	r = e.post(t, "/ui/repositories/stage/promote", form("live", "9.9.9", false, csrf), admin)
	expect(t, "missing version", r, http.StatusNotFound, "no version 9.9.9 of lib")
	r = e.post(t, "/ui/repositories/stage/promote", form("live", "1.0.0", false, viewerCSRF), viewer)
	expect(t, "viewer", r, http.StatusForbidden, "may only look")
	if l := e.audit.String(); !strings.Contains(l, `"action":"promote"`) || !strings.Contains(l, `"principal":"alice"`) {
		t.Errorf("promotion not audited: %s", l)
	}
}

func TestPromoteFormStoreFailure(t *testing.T) {
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store { return failingPromotions{s} })
	admin, csrf := e.signIn(t, "alice", "admins")
	createHosted(t, e, "stage", config.FormatNPM, nil)
	createHosted(t, e, "live", config.FormatNPM, nil)
	publishNPM(t, e.store, "stage", "lib", "1.0.0")
	r := e.post(t, "/ui/repositories/stage/promote", url.Values{"csrf": {csrf}, "package": {"lib"}, "version": {"1.0.0"}, "to": {"live"}}, admin)
	expect(t, "store failure", r, http.StatusInternalServerError)
	if strings.Contains(r.body, "store down") || !strings.Contains(e.logs.String(), "store down") {
		t.Errorf("body %s; logs %s", r.body, e.logs.String())
	}
}

// TestPromoteFormFaults checks the promote form's failures: a form body
// that cannot be read is 400, and a repository page whose target list
// cannot be read is a generic 500.
func TestPromoteFormFaults(t *testing.T) {
	e, fs := newFaultEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	createHosted(t, e, "stage", config.FormatNPM, nil)
	createHosted(t, e, "live", config.FormatNPM, nil)

	// The token in the header leaves the body to the handler.
	r := e.send(t, http.MethodPost, "/ui/repositories/stage/promote", url.Values{}, map[string]string{"X-CSRF-Token": csrf}, admin)
	expect(t, "empty form", r, http.StatusBadRequest)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/ui/repositories/stage/promote", strings.NewReader("to=%zz"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.url)
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(admin)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unreadable form = %d", resp.StatusCode)
	}

	// The page reads the runtime state for its rules, then for the
	// promotion targets: the second read failing fails the page.
	fs.failAfter("RuntimeSnapshot", 1)
	expectInternal(t, "promotion targets", e.get(t, "/ui/repositories/stage", admin))
	fs.set(false, "RuntimeSnapshot")
	if !strings.Contains(e.logs.String(), "list repositories") {
		t.Errorf("the target list failure was not the one logged: %s", e.logs.String())
	}
}

// TestPromoteFormOCI: an OCI repository's promote form asks for an image
// and a tag or digest and offers no move, which OCI promotion refuses;
// the other formats keep theirs.
func TestPromoteFormOCI(t *testing.T) {
	e := newEnv(t, true)
	admin, _ := e.signIn(t, "alice", "admins")
	createHosted(t, e, "images", config.FormatOCI, nil)
	createHosted(t, e, "images-prod", config.FormatOCI, nil)
	createHosted(t, e, "stage", config.FormatNPM, nil)
	createHosted(t, e, "live", config.FormatNPM, nil)
	r := e.get(t, "/ui/repositories/images", admin)
	expect(t, "oci page", r, http.StatusOK, `action="/ui/repositories/images/promote"`, "<option>images-prod</option>",
		`<label for="promote-package">Image</label>`, `<label for="promote-version">Tag or digest</label>`, "Promote image")
	if strings.Contains(r.body, `name="move"`) {
		t.Error("an OCI repository's promote form offers a move, which OCI promotion refuses")
	}
	r = e.get(t, "/ui/repositories/stage", admin)
	expect(t, "npm page", r, http.StatusOK, `name="move"`, `<label for="promote-version">Version</label>`, "Promote version")
}

func publishFile(t *testing.T, s *testutil.Store, repo, path, content string) {
	t.Helper()
	sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	d := blob.Sum([]byte(content))
	if _, err := s.PutHosted(t.Context(), meta.HostedPublish{Repo: repo, Name: path, Claim: true, Actor: "ci", Time: time.Now(),
		Files: []meta.HostedFile{{Path: path, Digest: d, Size: int64(len(content)), SHA1: sum[:], Pin: testutil.PinBlob(t, s, d)}}}); err != nil {
		t.Fatal(err)
	}
}

// TestPromoteFilesForm: a generic repository's form promotes a file or a
// folder, and the pages of both lead to it.
func TestPromoteFilesForm(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	createHosted(t, e, "rc", config.FormatGeneric, nil)
	createHosted(t, e, "live", config.FormatGeneric, nil)
	createHosted(t, e, "npms", config.FormatNPM, nil)
	for _, p := range []string{"app/1/a", "app/1/b", "app/<2>"} {
		publishFile(t, e.store, "rc", p, p)
	}
	r := e.get(t, "/ui/repositories/rc?path=app%2F1%2F", admin)
	expect(t, "form", r, http.StatusOK, "Promote files", `name="path" value="app/1/"`, "<option>live</option>", `name="to_path"`, `name="move"`)
	if strings.Contains(r.body, "<option>npms</option>") || strings.Contains(r.body, "promote-version") {
		t.Error("the form offers another format or asks for a version")
	}
	if r := e.get(t, "/ui/repositories/rc", viewer); strings.Contains(r.body, "Promote files") {
		t.Error("a viewer sees the form")
	}
	expect(t, "folder page", e.get(t, "/ui/hosted/rc/files?dir=app%2F1%2F", admin), http.StatusOK, `href="/ui/repositories/rc?path=app%2F1%2F#promote">Promote files`)
	expect(t, "file page", e.get(t, "/ui/hosted/rc/packages/app%2F1%2Fa", admin), http.StatusOK, `href="/ui/repositories/rc?path=app%2F1%2Fa#promote"`, "Promote file</a>")

	post := func(path, toPath, move string) reply {
		return e.post(t, "/ui/repositories/rc/promote", url.Values{"csrf": {csrf}, "to": {"live"}, "path": {path}, "to_path": {toPath}, "move": {move}}, admin)
	}
	expect(t, "a file", post("app/1/a", "v1/a", ""), http.StatusOK, "Promoted app/1/a from rc to v1/a in live.", `href="/ui/hosted/live/files?dir=v1%2F"`)
	expect(t, "again", post("app/1/a", "v1/a", ""), http.StatusOK, "live holds the same bytes already")
	expect(t, "a folder", post("app/1/", "", "on"), http.StatusOK, "Moved 2 files below app/1/ from rc to live.")
	expect(t, "gone from the source", post("app/1/", "", "on"), http.StatusNotFound, "Not promoted", "no files below app/1/")
	for _, p := range []string{"x/a", "x/b", "x/<c>"} {
		publishFile(t, e.store, "rc", p, p)
		publishFile(t, e.store, "live", p, "other")
	}
	expect(t, "conflicts", post("x/", "", ""), http.StatusConflict, "Not promoted", "Nothing was promoted, because of these files:", "<li>x/a: ", "<li>x/&lt;c&gt;: ")
	expect(t, "log", e.get(t, "/ui/promotions?package=v1/a", admin), http.StatusOK, "from app/1/a,", `<span class="muted">none</span>`)
}
