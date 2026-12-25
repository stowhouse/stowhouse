package ui_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// trashEnv has the trash on and hosted repositories npm-int and files
// with a version and two files.
func trashEnv(t *testing.T) *env {
	t.Helper()
	e := newEnvConfig(t, true, nil, func(c *config.Config) { c.Trash.Enabled = true })
	createHosted(t, e, "npm-int", config.FormatNPM, nil)
	createHosted(t, e, "files", config.FormatGeneric, nil)
	for _, p := range []meta.HostedPublish{
		{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0"},
			Files: []meta.HostedFile{hpFile("@acme/widget/-/widget-1.0.0.tgz", "a")}, DistTags: map[string]string{"latest": "1.0.0"}},
		{Repo: "files", Name: "dist/a.txt", Files: []meta.HostedFile{hpFile("dist/a.txt", "1")}},
		{Repo: "files", Name: "dist/<b>.txt", Files: []meta.HostedFile{hpFile("dist/<b>.txt", "22")}},
	} {
		p.Actor, p.Time = "ci", time.Now()
		testutil.PinFiles(t, e.store, p.Files)
		if _, err := e.store.PutHosted(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) trashEntries(t *testing.T, repo string) []meta.TrashEntry {
	t.Helper()
	es, err := e.store.ListTrash(t.Context(), meta.TrashFilter{Repo: repo})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// TestTrashPage: the delete pages say where a delete goes, the trash page
// lists it, and restore, purge and empty work from there.
func TestTrashPage(t *testing.T) {
	e := trashEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	form := url.Values{"csrf": {csrf}}

	expect(t, "empty trash", e.get(t, "/ui/trash", admin), http.StatusOK, `aria-current="page">Trash`, "The trash is empty.", "are kept for 14 days")
	const version = "/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0/delete"
	expect(t, "version confirm", e.get(t, version, admin), http.StatusOK, "It goes to the trash of npm-int and can be restored from there for 14 days.")
	expect(t, "file confirm", e.get(t, "/ui/hosted/files/files/delete/dist/a.txt", admin), http.StatusOK, "It goes to the trash of files")
	expect(t, "content page", e.get(t, "/ui/hosted/files", admin), http.StatusOK, `href="/ui/trash?repo=files">Trash</a>`)
	hpRedirect(t, "delete version", e.post(t, version, form, admin), "/ui/hosted/npm-int?done=version-deleted")
	for _, path := range []string{"dist/a.txt", "dist/%3Cb%3E.txt"} {
		if r := e.post(t, "/ui/hosted/files/files/delete/"+path, form, admin); r.code != http.StatusSeeOther {
			t.Fatalf("delete %s = %d: %s", path, r.code, r.body)
		}
	}

	r := e.get(t, "/ui/trash", admin)
	expect(t, "trash", r, http.StatusOK, "@acme/widget", "1.0.0", "dist/a.txt", "dist/&lt;b&gt;.txt", `<a href="/ui/trash?repo=npm-int">npm-int</a>`, "alice",
		`<span class="reason">admin</span>`, "3 entries, ", " in the trash: ", `<a href="/ui/trash?repo=files">files</a> 3 B, `)
	if strings.Contains(r.body, "<b>") || strings.Contains(r.body, "Empty the trash of") {
		t.Errorf("the page of every repository holds a raw name or the empty button:\n%s", r.body)
	}
	expect(t, "trash of files", e.get(t, "/ui/trash?repo=files", admin), http.StatusOK, "<h1>Trash of files</h1>", "dist/a.txt",
		`action="/ui/trash/files/empty"`, "Deletes in this repository are kept for 14 days")
	if r := e.get(t, "/ui/trash?repo=files", admin); strings.Contains(r.body, "@acme/widget") {
		t.Errorf("the trash of files lists another repository's entry:\n%s", r.body)
	}
	expect(t, "filtered to nothing", e.get(t, "/ui/trash?deleted_by=nobody", admin), http.StatusOK, "Nothing in the trash matches.")
	expect(t, "bad date", e.get(t, "/ui/trash?since=yesterday", admin), http.StatusBadRequest)

	// Restore the version.
	npm := e.trashEntries(t, "npm-int")
	if len(npm) != 1 {
		t.Fatalf("trash of npm-int = %+v", npm)
	}
	restore := fmt.Sprintf("/ui/trash/npm-int/%d/restore", npm[0].ID)
	hpRedirect(t, "restore", e.post(t, restore, form, admin), "/ui/trash?done=restored&repo=npm-int")
	expect(t, "restored notice", e.get(t, "/ui/trash?done=restored&repo=npm-int", admin), http.StatusOK, `role="status">Restored.`, "The trash of npm-int is empty.")
	if _, err := e.store.GetHostedVersion(t.Context(), "npm-int", "@acme/widget", "1.0.0"); err != nil {
		t.Errorf("the version is not back: %v", err)
	}
	expect(t, "restore again", e.post(t, restore, form, admin), http.StatusNotFound)
	expect(t, "restore, no number", e.post(t, "/ui/trash/npm-int/x/restore", form, admin), http.StatusNotFound, "There is no such trash entry.")

	// A restore over a file that is there again says so and changes nothing.
	files := e.trashEntries(t, "files")
	if len(files) != 2 {
		t.Fatalf("trash of files = %+v", files)
	}
	var a meta.TrashEntry
	for _, en := range files {
		if en.Name == "dist/a.txt" {
			a = en
		}
	}
	again := meta.HostedPublish{Repo: "files", Name: "dist/a.txt", Files: []meta.HostedFile{hpFile("dist/a.txt", "new")}, Actor: "ci", Time: time.Now()}
	testutil.PinFiles(t, e.store, again.Files)
	if _, err := e.store.PutHosted(t.Context(), again); err != nil {
		t.Fatal(err)
	}
	expect(t, "restore over a file", e.post(t, fmt.Sprintf("/ui/trash/files/%d/restore", a.ID), form, admin), http.StatusConflict, "Not restored", "already exists",
		`<a href="/ui/trash?repo=files">Trash of files</a>`)
	if f, err := e.store.GetHostedFile(t.Context(), "files", "dist/a.txt"); err != nil || f.Size != 3 {
		t.Errorf("the file in the way = %+v, %v", f, err)
	}

	// Purge asks first, then deletes for good.
	purge := fmt.Sprintf("/ui/trash/files/%d/purge", a.ID)
	expect(t, "purge asks", e.post(t, purge, form, admin), http.StatusOK, "Purge dist/a.txt?", "cannot be restored", `name="confirm" value="yes"`, `action="`+purge+`"`)
	if len(e.trashEntries(t, "files")) != 2 {
		t.Fatal("the entry went before the purge was confirmed")
	}
	yes := url.Values{"csrf": {csrf}, "confirm": {"yes"}}
	hpRedirect(t, "purge", e.post(t, purge, yes, admin), "/ui/trash?done=purged&repo=files")
	expect(t, "purge again", e.post(t, purge, yes, admin), http.StatusNotFound)

	// Empty asks first too.
	expect(t, "empty asks", e.post(t, "/ui/trash/files/empty", form, admin), http.StatusOK, "Empty the trash of files?", "1 entry, 2 B")
	if len(e.trashEntries(t, "files")) != 1 {
		t.Fatal("the trash was emptied before it was confirmed")
	}
	hpRedirect(t, "empty", e.post(t, "/ui/trash/files/empty", yes, admin), "/ui/trash?done=emptied&repo=files")
	if n := len(e.trashEntries(t, "")); n != 0 {
		t.Errorf("%d entries after the empty", n)
	}
	l := e.audit.String()
	for _, action := range []string{meta.ActionTrashMove, meta.ActionTrashRestore, meta.ActionTrashPurge} {
		if !strings.Contains(l, `"action":"`+action+`"`) {
			t.Errorf("no %s event:\n%s", action, l)
		}
	}
}

// TestTrashPageRefusals: a viewer has no part in the trash, and nothing
// runs without the session's token.
func TestTrashPageRefusals(t *testing.T) {
	e := trashEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	if r := e.post(t, "/ui/hosted/files/files/delete/dist/a.txt", url.Values{"csrf": {csrf}}, admin); r.code != http.StatusSeeOther {
		t.Fatalf("delete = %d", r.code)
	}
	id := e.trashEntries(t, "files")[0].ID
	yes := url.Values{"csrf": {viewerCSRF}, "confirm": {"yes"}}
	expect(t, "page, viewer", e.get(t, "/ui/trash", viewer), http.StatusForbidden)
	expect(t, "page of a repository, viewer", e.get(t, "/ui/trash?repo=files", viewer), http.StatusForbidden)
	expect(t, "restore, viewer", e.post(t, fmt.Sprintf("/ui/trash/files/%d/restore", id), yes, viewer), http.StatusForbidden)
	expect(t, "purge, viewer", e.post(t, fmt.Sprintf("/ui/trash/files/%d/purge", id), yes, viewer), http.StatusForbidden)
	expect(t, "empty, viewer", e.post(t, "/ui/trash/files/empty", yes, viewer), http.StatusForbidden)
	if r := e.get(t, "/ui/hosted/files", viewer); strings.Contains(r.body, "/ui/trash") && strings.Contains(r.body, ">Trash</a>") &&
		strings.Contains(r.body, `class="button secondary" href="/ui/trash`) {
		t.Errorf("a viewer is offered the trash of files:\n%s", r.body)
	}
	for _, path := range []string{fmt.Sprintf("/ui/trash/files/%d/restore", id), fmt.Sprintf("/ui/trash/files/%d/purge", id), "/ui/trash/files/empty"} {
		expect(t, path+", no token", e.post(t, path, url.Values{"confirm": {"yes"}}, admin), http.StatusForbidden, "Request refused")
		expect(t, path+", other origin", e.send(t, http.MethodPost, path, url.Values{"csrf": {csrf}, "confirm": {"yes"}}, map[string]string{"Origin": "https://evil.example"}, admin),
			http.StatusForbidden, "Request refused")
	}
	if es := e.trashEntries(t, "files"); len(es) != 1 {
		t.Fatalf("refused requests changed the trash: %+v", es)
	}
	if _, err := e.store.GetHostedFile(t.Context(), "files", "dist/a.txt"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a refused restore put the file back: %v", err)
	}
}

// TestTrashOffPages: with the trash off the delete pages promise nothing
// and the trash page says a delete is final.
func TestTrashOffPages(t *testing.T) {
	e, _ := hpEnv(t)
	admin, _ := e.signIn(t, "alice", "admins")
	if r := e.get(t, "/ui/hosted/npm-int/packages/@acme%2Fwidget/versions/1.0.0/delete", admin); r.code != http.StatusOK || strings.Contains(r.body, "goes to the trash") {
		t.Errorf("the delete page speaks of the trash while it is off: %d\n%s", r.code, r.body)
	}
	expect(t, "trash page", e.get(t, "/ui/trash", admin), http.StatusOK, "The trash is off unless a repository turns it on for itself", "a delete is final")
}
