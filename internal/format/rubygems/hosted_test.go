package rubygems

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const hostedRepos = `
  - {name: int, format: rubygems, type: hosted}
  - {name: again, format: rubygems, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: frozen, format: rubygems, type: hosted, hosted: {deployment: read_only}}
  - {name: tiny, format: rubygems, type: hosted, hosted: {max_upload_bytes: 1024}}
  - {name: free, format: rubygems, type: hosted, policy: [licences]}
  - {name: strict, format: rubygems, type: hosted, policy: [deny-old]}`

func TestHosted(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.want(http.StatusOK, "---\n", http.MethodGet, "int", "versions", tokReader, nil)
	e.get("int", "", tokReader)
	web := e.push("int", gem("web", "1.0", "rack >= 2", "json ~> 2.0"))
	e.push("int", gem("web", "1.1.0.rc1"))
	e.push("int", gem("web", "1.0-x86_64-linux-gnu"))
	e.push("int", gem("acme-app", "0.1"))
	e.wantVersions("int", tokReader, "acme-app 0.1; web 1.0,1.1.0.rc1,1.0-x86_64-linux-gnu")
	x, err := parseInfo(e.get("int", "info/web", tokReader).Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if l := x.find("1.0"); l == nil || !strings.HasPrefix(l.raw, "1.0 json:~> 2.0,rack:>= 2|checksum:") || time.Since(l.created) > time.Minute || l.created.IsZero() {
		t.Errorf("web 1.0 = %+v", l)
	}
	if got := e.get("int", "names", tokReader).Body.String(); got != "---\nacme-app\nweb\n" {
		t.Errorf("names = %q", got)
	}
	if got := strings.Join(readSpecs(t, e.get("int", "prerelease_specs.4.8.gz", tokReader).Body.Bytes()), ", "); got != "web 1.1.0.rc1 ruby" {
		t.Errorf("prerelease specs = %s", got)
	}
	if err := checkQuick(e.get("int", quickDir+"web-1.0-x86_64-linux-gnu.gemspec.rz", tokReader).Body.Bytes(), gemRef{"web", "1.0-x86_64-linux-gnu"}); err != nil {
		t.Error(err)
	}
	if !bytes.Equal(e.get("int", "gems/web-1.0.gem", tokReader).Body.Bytes(), web) {
		t.Error("the gem is not the one that was pushed")
	}
	if e.audited(meta.ActionHostedPublish, "rubygems:web@1.0", "") != 1 || e.audited(meta.ActionServe, "rubygems:web@1.0", "") != 1 {
		t.Error("the publish or the download is not audited")
	}
	if c, err := e.store.GetHostedClaim(t.Context(), "int", "web"); err != nil || c.Name != "web" {
		t.Errorf("claim = %+v, %v", c, err)
	}

	push := func(status int, sub, repo, token string, b []byte) {
		t.Helper()
		e.want(status, sub, http.MethodPost, repo, "api/v1/gems", token, b)
	}
	push(http.StatusConflict, "already exists", "int", tokWriter, web)
	push(http.StatusConflict, "takes for the same", "int", tokWriter, fakeupstream.GemFile(t, gem("web", "1.0.0")))
	push(http.StatusForbidden, "", "int", tokReader, fakeupstream.GemFile(t, gem("web", "3")))
	push(http.StatusUnauthorized, "", "int", "", fakeupstream.GemFile(t, gem("web", "3")))
	push(http.StatusForbidden, "", "int", tokScoped, fakeupstream.GemFile(t, gem("web", "3")))
	push(http.StatusOK, "acme-x (3)", "int", tokScoped, fakeupstream.GemFile(t, gem("acme-x", "3")))
	push(http.StatusBadRequest, "tar", "int", tokWriter, []byte("nonsense"))
	push(http.StatusBadRequest, "PUT it to", "int", tokWriter, fakeupstream.GemTar(t, "data.tar.gz", []byte("x")))
	push(http.StatusBadRequest, "no data.tar.gz", "int", tokWriter, fakeupstream.GemTar(t, "metadata.gz", gzipOf(t, string(gem("web", "4").Gemspec()))))
	push(http.StatusBadRequest, "the name", "int", tokWriter, fakeupstream.GemFile(t, gem("-web", "4")))
	push(http.StatusMethodNotAllowed, "read-only", "frozen", tokWriter, web)
	push(http.StatusRequestEntityTooLarge, "", "tiny", tokWriter, web)
	// The gem of another name with the same file.
	e.push("again", gem("a", "1-x-2"))
	push(http.StatusConflict, "is stored as version 1-x-2 of the gem a", "again", tokWriter, fakeupstream.GemFile(t, gem("a-1-x", "2")))
	push(http.StatusForbidden, "licences", "free", tokWriter, fakeupstream.GemFile(t, fakeupstream.Gem{Name: "gpl", Version: "1", Licences: []string{"GPL-3.0-only"}}))

	// A reader of some gems lists those.
	e.wantVersions("int", tokScoped, "acme-app 0.1; acme-x 3")
	if got := e.get("int", "names", tokScoped).Body.String(); got != "---\nacme-app\nacme-x\n" {
		t.Errorf("names = %q", got)
	}
	e.want(http.StatusForbidden, "", http.MethodGet, "int", "info/web", tokScoped, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "int", "gems/web-1.0.gem", tokScoped, nil)

	e.push("again", gem("web", "1.0"))
	other := gem("web", "1.0", "rack >= 3")
	e.push("again", other)
	if got := e.get("again", "info/web", tokReader).Body.String(); !strings.Contains(got, "1.0 rack:>= 3|") || strings.Count(got, "\n") != 2 {
		t.Errorf("after a redeploy: %q", got)
	}
}

// TestHostedCatalogClientGone: a request that waits for another's build ends
// when its client goes, however long that build waits for its slot.
func TestHostedCatalogClientGone(t *testing.T) {
	e := newEnv(t, hostedRepos)
	h := e.raw["int"].(*HostedHandler)
	h.turn <- struct{}{} // Another request's build.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan error, 1)
	go func() {
		_, err := h.catalog(ctx, audit.Request{})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the request whose client has gone: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the request whose client has gone still waits")
	}
	<-h.turn
}

// TestHostedDoesNotQueueBehindProxies: a hosted index is built while the
// process reads as many large public ones as it may at a time.
func TestHostedDoesNotQueueBehindProxies(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("int", gem("web", "1.0"))
	for range cap(builds) {
		builds <- struct{}{}
	}
	defer func() {
		for range cap(builds) {
			<-builds
		}
	}()
	done := make(chan error, 1)
	go func() {
		_, err := e.raw["int"].(*HostedHandler).catalog(t.Context(), audit.Request{})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the hosted index waits for those of proxies")
	}
}

func TestYank(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("int", gem("web", "1.0"))
	e.push("int", gem("web", "1.0-java"))
	e.push("int", gem("web", "2.0"))
	yank := func(status int, sub, token, form string) {
		t.Helper()
		e.want(status, sub, http.MethodDelete, "int", "api/v1/gems/yank", token, []byte(form))
	}
	yank(http.StatusForbidden, "", tokWriter, "gem_name=web&version=1.0")
	yank(http.StatusOK, "Successfully deleted gem: web (1.0-java)", tokDeleter, "gem_name=web&version=1.0&platform=java")
	e.wantVersions("int", tokReader, "web 1.0,2.0")
	yank(http.StatusOK, "Successfully deleted gem: web (1.0)", tokDeleter, "gem_name=web&version=1.0&platform=ruby")
	yank(http.StatusNotFound, "web (1.0)", tokDeleter, "gem_name=web&version=1.0")
	for _, form := range []string{"", "gem_name=web", "gem_name=../web&version=1", "gem_name=web&version=1/2", "%", "x=" + strings.Repeat("a", maxYankForm)} {
		yank(http.StatusBadRequest, "", tokDeleter, form)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "gems/web-1.0.gem", tokReader, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", "gems/web-2.0.gem", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodDelete, "int", "gems/web-2.0.gem", tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "int", "info/web", tokReader, nil)
	e.wantVersions("int", tokReader, "")
	if e.audited(meta.ActionHostedDelete, "rubygems:web@1.0-java", "") != 1 {
		t.Error("the deletion is not audited")
	}
}

func TestPut(t *testing.T) {
	e := newEnv(t, hostedRepos)
	b := fakeupstream.GemFile(t, gem("acme-2", "1.0"))
	put := func(status int, sub, p, token string, b []byte) {
		t.Helper()
		e.want(status, sub, http.MethodPut, "int", p, token, b)
	}
	put(http.StatusCreated, "acme-2 (1.0)", "gems/acme-2-1.0.gem", tokScoped, b)
	put(http.StatusConflict, "", "gems/acme-2-1.0.gem", tokScoped, b)
	put(http.StatusBadRequest, "the file is named", "gems/acme-2-1.1.gem", tokWriter, b)
	put(http.StatusBadRequest, "gem push", "acme-2-1.0.gem", tokWriter, b)
	// The file's name could be of a gem the token may write; it is not.
	put(http.StatusForbidden, "", "gems/web-1.0.gem", tokScoped, fakeupstream.GemFile(t, gem("web", "1.0")))
	// An old gem, whose gemspec is not its first file.
	g := gem("old", "0.1")
	old := fakeupstream.GemTar(t, "data.tar.gz", []byte("x"), "metadata.gz", gzipOf(t, string(g.Gemspec())))
	put(http.StatusCreated, "", "gems/old-0.1.gem", tokWriter, old)
	e.want(http.StatusMethodNotAllowed, "", http.MethodPatch, "int", "versions", tokWriter, nil)
	e.want(http.StatusMethodNotAllowed, "", http.MethodGet, "int", "api/v1/gems", tokWriter, nil)
}

// TestHostedPolicy: policy is asked for what is stored too.
func TestHostedPolicy(t *testing.T) {
	e := newEnv(t, hostedRepos)
	// Stored before the rule was there: by the store itself.
	for i, g := range []fakeupstream.Gem{gem("web", "1.0"), gem("web", "2.0"), gem("banned", "1.0")} {
		e.push("int", g)
		f, err := e.store.GetHostedFile(t.Context(), "int", "gems/"+g.Full()+".gem")
		if err != nil {
			t.Fatal(err)
		}
		spec, err := readGem(bytes.NewReader(fakeupstream.GemFile(t, g)))
		if err != nil {
			t.Fatal(err)
		}
		md, err := spec.marshal()
		if err != nil {
			t.Fatal(err)
		}
		ref := spec.ref()
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "strict", Name: ref.name, Actor: "test", Time: time.Now().Add(time.Duration(i) * time.Second),
			Version: &meta.HostedVersion{Version: ref.token, Metadata: md}, Claim: true,
			Files: []meta.HostedFile{f}}); err != nil {
			t.Fatal(err)
		}
	}
	e.wantVersions("strict", tokReader, "web 2.0")
	e.wantInfo("strict", "web", "2.0")
	e.wantInfo("strict", "banned", "")
	for _, p := range []string{"gems/web-1.0.gem", quickDir + "web-1.0.gemspec.rz"} {
		e.want(http.StatusForbidden, "deny-old", http.MethodGet, "strict", p, tokReader, nil)
	}
	// Both are requests for the version, unlike the listings before them.
	var asked int
	for deadline := time.Now().Add(10 * time.Second); asked != 2 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		es, err := e.store.ListAudit(t.Context(), meta.AuditFilter{Repo: "strict", Name: "web", Version: "1.0", Decision: "deny"})
		if err != nil {
			t.Fatal(err)
		}
		asked = 0
		for _, ev := range es {
			if ev.Asked == meta.AskedVersion {
				asked++
			}
		}
	}
	if asked != 2 {
		t.Errorf("%d refusals are recorded as requests for the version, want 2", asked)
	}
	e.want(http.StatusForbidden, "deny-old", http.MethodPost, "strict", "api/v1/gems", tokWriter, fakeupstream.GemFile(t, gem("web", "1.5")))
}

func TestReadStored(t *testing.T) {
	e := newEnv(t, hostedRepos)
	e.push("int", gem("web", "1.0-java"))
	f, err := e.store.GetHostedFile(t.Context(), "int", "gems/web-1.0-java.gem")
	if err != nil {
		t.Fatal(err)
	}
	blobs := e.raw["int"].(*HostedHandler).deps.Blobs
	s, err := ReadStored(t.Context(), blobs, f.Digest, f.Path)
	if err != nil || s.Name != "web" || s.Version != "1.0-java" || s.Path != f.Path || s.Description != "The web gem" || !HostedFilePath(s.Name, s.Version, s.Path) {
		t.Errorf("ReadStored = %+v, %v", s, err)
	}
	for _, p := range []string{"gems/web-1.0.gem", "web-1.0-java.gem", "gems/x"} {
		if _, err := ReadStored(t.Context(), blobs, f.Digest, p); err == nil {
			t.Errorf("read as %s", p)
		}
	}
	if p, ok := PathOf("/some/where/web-1.0.gem"); p != "gems/web-1.0.gem" || !ok {
		t.Errorf("PathOf = %q, %v", p, ok)
	}
	if p, ct, ok := FileOf("web", "1.0-java"); p != f.Path || ct != ContentType || !ok {
		t.Errorf("FileOf = %q, %v", p, ok)
	}
	if HostedFilePath("web", "1.0", "gems/web-1.0-java.gem") || HostedFilePath("web", "../1", "gems/web-../1.gem") {
		t.Error("another file is taken for the gem's")
	}
}
