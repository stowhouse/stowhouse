package rpm

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

var (
	hello   = fakeupstream.RPMPath("hello", "2.12", "1.fc40", "x86_64")
	openssl = fakeupstream.RPMPath("openssl", "3.2.2", "3.fc40", "x86_64")
	evil    = fakeupstream.RPMPath("evil", "1.0", "1", "x86_64")
)

func TestFilteredRepository(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}, repo: fakeupstream.RPMOptions{Variants: true}})
	primary, m := e.servedPrimary(t)
	for _, want := range []string{"<name>hello</name>", "<name>openssl</name>", "<name>hello-doc</name>", `packages="3"`, "<rpm:license>GPL-3.0-or-later</rpm:license>"} {
		if !strings.Contains(primary, want) {
			t.Errorf("filtered primary lacks %q:\n%s", want, primary)
		}
	}
	if strings.Contains(primary, "evil") {
		t.Errorf("filtered primary still lists the refused version:\n%s", primary)
	}
	for _, d := range m.data {
		if droppedWhenFiltered(d.typ) {
			t.Errorf("filtered repomd.xml lists %s", d.typ)
		}
	}
	if !auditHas(t, e, "decision", "rpm:evil@1.0-1.x86_64", "age") {
		t.Error("the refusal while filtering is not audited")
	}
	filelists := e.up.DataHref("filelists")
	if !bytes.Equal(e.mustGet(t, "/"+filelists), e.up.File(filelists)) {
		t.Error("filelists is not upstream's bytes")
	}
	flTag := http.Header{"If-None-Match": {`"` + blob.Sum(e.up.File(filelists)).Hex() + `"`}}
	if resp, _ := e.do(t, http.MethodGet, "/"+filelists, flTag); resp.StatusCode != http.StatusNotModified {
		t.Errorf("conditional filelists = %d, want 304", resp.StatusCode)
	}
	if resp, body := e.do(t, http.MethodHead, "/"+filelists, nil); resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Errorf("HEAD filelists = %d", resp.StatusCode)
	}
	e.expect(t, "/"+e.up.DataHref("primary"), http.StatusNotFound, "not listed")
	e.expect(t, "/"+e.up.DataHref("primary_db"), http.StatusNotFound, "not listed")
	e.expect(t, "/"+signatureFile, http.StatusNotFound, "repo_gpgcheck=0")

	if !bytes.Equal(e.mustGet(t, "/"+hello), e.up.File(hello)) {
		t.Error("hello is not upstream's bytes")
	}
	if !auditHas(t, e, "serve", "rpm:hello@2.12-1.fc40.x86_64", "") {
		t.Error("no serve audit event for hello")
	}
	e.mustGet(t, "/"+openssl)
	if !auditHas(t, e, "serve", "rpm:openssl@1:3.2.2-3.fc40.x86_64", "") {
		t.Error("no serve audit event for openssl with its epoch")
	}
	recorded := e.store.RecordedLicences(testRepo)
	for k, l := range recorded {
		switch {
		case strings.HasPrefix(k, "hello@") && slices.Equal(l, []string{"GPL-3.0-or-later"}), strings.HasPrefix(k, "openssl@") && l != nil && len(l) == 0:
			delete(recorded, k)
		case strings.HasPrefix(k, "repodata/") && l == nil:
			delete(recorded, k)
		}
	}
	if len(recorded) != 0 {
		t.Errorf("recorded licences: %#v", recorded)
	}
	e.expect(t, "/"+evil, http.StatusForbidden, "refused by stowhouse policy rule age")
	if !auditHas(t, e, "decision", "rpm:evil@1.0-1.x86_64", "age") {
		t.Error("no refusal audit event for evil")
	}
	if resp, body := e.do(t, http.MethodHead, "/"+hello, nil); resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Content-Type") != "application/x-rpm" {
		t.Errorf("HEAD hello = %d %v", resp.StatusCode, resp.Header)
	}
	ref, _ := m.primary()
	tag := http.Header{"If-None-Match": {`"` + ref.digest.Hex() + `"`}}
	if resp, _ := e.do(t, http.MethodGet, "/"+ref.href, tag); resp.StatusCode != http.StatusNotModified {
		t.Errorf("conditional filtered primary = %d, want 304", resp.StatusCode)
	}
	if resp, body := e.do(t, http.MethodHead, "/"+ref.href, nil); resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Errorf("HEAD filtered primary = %d", resp.StatusCode)
	}
	repomdTag := http.Header{"If-None-Match": {e.mustHeader(t, "/"+repomdFile, "ETag")}}
	if resp, _ := e.do(t, http.MethodGet, "/"+repomdFile, repomdTag); resp.StatusCode != http.StatusNotModified {
		t.Errorf("conditional repomd.xml = %d, want 304", resp.StatusCode)
	}
}

func (e *env) mustHeader(t *testing.T, p, name string) string {
	t.Helper()
	resp, body := e.get(t, p)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", p, resp.StatusCode, body)
	}
	return resp.Header.Get(name)
}

func TestFilteredPrimaryAfterUpdate(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}, revalidate: true})
	_, m := e.servedPrimary(t)
	old, _ := m.primary()
	// The repository publishes a new version: a client that read the
	// earlier repomd.xml still gets the primary it lists.
	e.up.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.13", Release: "1.fc40", Arch: "x86_64"})
	e.up.Publish(t)
	primary, m2 := e.servedPrimary(t)
	if !strings.Contains(primary, `ver="2.13"`) {
		t.Error("the new version is not listed")
	}
	if ref, _ := m2.primary(); ref.digest == old.digest {
		t.Error("the filtered primary did not change")
	}
	if gz := e.mustGet(t, "/"+old.href); blob.Sum(gz) != old.digest {
		t.Error("the earlier filtered primary is not served as listed")
	}
	e.expect(t, "/repodata/"+strings.Repeat("0", 64)+"-primary.xml.gz", http.StatusNotFound, "not listed")
}

func TestSpoolEvicted(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}})
	_, m := e.servedPrimary(t)
	ref, _ := m.primary()
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		if _, err := e.handler.site("").spools.get(t.Context(), k, func() (*spooled, error) { return &spooled{path: filepath.Join(t.TempDir(), k)}, nil }); err != nil {
			t.Fatal(err)
		}
	}
	if gz := e.mustGet(t, "/"+ref.href); blob.Sum(gz) != ref.digest {
		t.Error("the evicted filtered primary was not spooled again as listed")
	}
	f, _ := e.handler.site("").filters.find(func(f *filtered) bool { return f.href() == ref.href })
	g := *f
	g.digest = blob.Sum([]byte("other"))
	g.key = "changed"
	if _, err := e.handler.site("").spool(t.Context(), &g); !errors.Is(err, errMalformed) {
		t.Errorf("a respool that differs from the listed digest: %v", err)
	}
}

func TestPassthrough(t *testing.T) {
	e := newEnv(t, envOptions{passthrough: true, rules: []config.Rule{minAge()}})
	if !bytes.Equal(e.mustGet(t, "/"+repomdFile), e.up.File(repomdFile)) {
		t.Error("repomd.xml is not upstream's bytes")
	}
	if !bytes.Equal(e.mustGet(t, "/"+signatureFile), e.up.File(signatureFile)) {
		t.Error("repomd.xml.asc is not upstream's bytes")
	}
	primary := e.up.DataHref("primary")
	if !bytes.Equal(e.mustGet(t, "/"+primary), e.up.File(primary)) {
		t.Error("primary is not upstream's bytes")
	}
	e.mustGet(t, "/"+hello)
	e.expect(t, "/"+evil, http.StatusForbidden, "under the minimum age")
}

func TestSignatureVerification(t *testing.T) {
	e := newEnv(t, envOptions{otherKey: true})
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "failed verification")
	e.expect(t, "/"+hello, http.StatusBadGateway, "failed verification")
	if !strings.HasSuffix(e.metric("stowhouse_integrity_failures_total"), " 2") {
		t.Errorf("integrity failures metric = %q", e.metric("stowhouse_integrity_failures_total"))
	}

	e = newEnv(t, envOptions{repo: fakeupstream.RPMOptions{Unsigned: true}})
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "has no repodata/repomd.xml.asc")

	e = newEnv(t, envOptions{passthrough: true})
	e.up.Tamper(repomdFile, bytes.Replace(e.up.File(repomdFile), []byte("<revision>"), []byte("<revision>9"), 1))
	e.expect(t, "/"+signatureFile, http.StatusBadGateway, "signature does not verify")

	e = newEnv(t, envOptions{noKeyring: true, passthrough: true, repo: fakeupstream.RPMOptions{Unsigned: true}})
	e.mustGet(t, "/"+repomdFile)
	e.mustGet(t, "/"+hello)
	e.expect(t, "/"+signatureFile, http.StatusNotFound, "no keyring")
	if e.handler.keyring != nil {
		t.Error("verify_repomd: false loaded a keyring")
	}
}

func TestReplayedRepomd(t *testing.T) {
	e := newEnv(t, envOptions{passthrough: true, revalidate: true})
	oldBody, oldSig := e.up.File(repomdFile), e.up.File(signatureFile)
	e.up.Publish(t)
	if !bytes.Equal(e.mustGet(t, "/"+repomdFile), e.up.File(repomdFile)) {
		t.Fatal("the newer repomd.xml is not served")
	}
	e.up.Tamper(repomdFile, oldBody)
	e.up.Tamper(signatureFile, oldSig)
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "replayed or rolled-back")
}

func TestTamperedContent(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.up.Tamper(hello, []byte("not the package primary lists"))
	e.expect(t, "/"+hello, http.StatusBadGateway, "does not match the SHA-256")
	if !auditHas(t, e, "decision", "rpm:hello@2.12-1.fc40.x86_64", IntegrityRule) {
		t.Error("the tampered rpm is not audited under rpm-checksum")
	}
	e.up.Tamper(openssl, bytes.Repeat([]byte("x"), 4096))
	e.expect(t, "/"+openssl, http.StatusBadGateway, "does not match the SHA-256")
	if !auditHas(t, e, "decision", "rpm:openssl@1:3.2.2-3.fc40.x86_64", IntegrityRule) {
		t.Error("the oversized rpm is not audited under rpm-checksum")
	}
	filelists := e.up.DataHref("filelists")
	e.up.Tamper(filelists, []byte("tampered"))
	e.expect(t, "/"+filelists, http.StatusBadGateway, "does not match")

	e = newEnv(t, envOptions{})
	e.up.Tamper(e.up.DataHref("primary"), []byte("tampered"))
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "does not match")
}

func TestCompressions(t *testing.T) {
	for _, c := range []string{"xz", "zst", "xml"} {
		t.Run(c, func(t *testing.T) {
			e := newEnv(t, envOptions{rules: []config.Rule{minAge()}, repo: fakeupstream.RPMOptions{Compression: c}})
			if primary, _ := e.servedPrimary(t); strings.Contains(primary, "evil") || !strings.Contains(primary, "hello") {
				t.Errorf("filtered primary from %s:\n%s", c, primary)
			}
			e.mustGet(t, "/"+hello)
		})
	}
	e := newEnv(t, envOptions{repo: fakeupstream.RPMOptions{Compression: "xz", XZDictProp: 40}})
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "LZMA2 dictionary larger than 64 MiB")
	e = newEnv(t, envOptions{passthrough: true, repo: fakeupstream.RPMOptions{Compression: "zst"}})
	e.mustGet(t, "/"+repomdFile)
	e.mustGet(t, "/"+e.up.DataHref("primary"))
	e.mustGet(t, "/"+hello)
}

func TestDryRun(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}, dryRun: true})
	resp, _ := e.get(t, "/"+repomdFile)
	if resp.Header.Get(format.PolicyHeader) == "" {
		t.Error("dry-run repomd.xml has no policy header")
	}
	if primary, _ := e.servedPrimary(t); !strings.Contains(primary, "evil") {
		t.Error("dry run filtered evil out")
	}
	resp, _ = e.get(t, "/"+evil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(format.PolicyHeader) == "" {
		t.Errorf("dry-run evil = %d %v", resp.StatusCode, resp.Header)
	}
}

func TestRouting(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.expect(t, "/Packages/n/nothere-1-1.x86_64.rpm", http.StatusNotFound, "not listed in the verified primary")
	e.expect(t, "/README", http.StatusNotFound, "not listed in the verified repomd.xml")
	e.expect(t, "/../etc/passwd", http.StatusNotFound, "not found")
	e.expect(t, "/Packages%2fx.rpm", http.StatusNotFound, "not found")
	e.expect(t, "", http.StatusNotFound, "not found")
	if resp, _ := e.do(t, http.MethodPost, "/"+repomdFile, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d", resp.StatusCode)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/elsewhere", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("path outside the mount = %d", rec.Code)
	}
}

func TestUpstreamFailures(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.up.Remove(repomdFile)
	e.expect(t, "/"+repomdFile, http.StatusNotFound, "repomd.xml")

	e = newEnv(t, envOptions{})
	e.up.Remove(hello)
	e.expect(t, "/"+hello, http.StatusNotFound, hello)

	e = newEnv(t, envOptions{})
	e.up.Tamper(repomdFile, []byte("<html>not metadata</html>"))
	e.up.Tamper(signatureFile, e.up.Key.DetachSign(t, []byte("<html>not metadata</html>"), true))
	e.expect(t, "/"+repomdFile, http.StatusBadGateway, "cannot be used")
}

func TestDuplicateLocation(t *testing.T) {
	e := newEnv(t, envOptions{populate: func(f *fakeupstream.RPM) {
		f.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "x86_64"})
		f.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "x86_64", Body: []byte("other")})
	}})
	e.expect(t, "/"+hello, http.StatusBadGateway, "twice")
}

func TestNew(t *testing.T) {
	up := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	bad := filepath.Join(t.TempDir(), "bad.gpg")
	if err := os.WriteFile(bad, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	expired := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: time.Now().Add(-48 * time.Hour), Lifetime: time.Hour})
	deps := depsFor(t)
	good := config.Repository{Name: "x", Format: config.FormatRPM, Type: config.TypeProxy,
		RPM: &config.RPMSettings{Keys: []string{string(up.Key.ArmoredPublicKey(t))}, VerifyRepomd: true}}
	if _, err := New(good, deps); err != nil {
		t.Fatalf("inline keys: %v", err)
	}
	for name, mutate := range map[string]func(*config.Repository){
		"wrong format":    func(r *config.Repository) { r.Format = config.FormatApt },
		"no rpm block":    func(r *config.Repository) { r.RPM = nil },
		"missing keyring": func(r *config.Repository) { r.RPM.KeyringFiles = []string{"/nonexistent/k.gpg"} },
		"bad keyring":     func(r *config.Repository) { r.RPM.KeyringFiles = []string{bad} },
		"bad inline key":  func(r *config.Repository) { r.RPM.Keys = []string{"junk"} },
		"expired key":     func(r *config.Repository) { r.RPM.Keys = []string{string(expired.ArmoredPublicKey(t))} },
		"no keys":         func(r *config.Repository) { r.RPM.Keys = nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := good.Clone()
			mutate(&r)
			if _, err := New(r, deps); err == nil {
				t.Error("New succeeded")
			}
		})
	}
	if _, err := New(good, format.Deps{}); err == nil {
		t.Error("New with no deps succeeded")
	}
	if (Format{}).Name() != "rpm" {
		t.Error("Format name")
	}
	if _, err := (Format{}).NewHandler(good, deps); err != nil {
		t.Error(err)
	}
}

func depsFor(t *testing.T) format.Deps {
	t.Helper()
	e := newEnv(t, envOptions{})
	return e.handler.deps
}

// A proxy serves upstream's updateinfo and comps (ADR 0047: every file
// the verified repomd.xml lists) once their bytes match it, filtering or
// not; the sqlite and zchunk variants only when it does not filter.
func TestUpdateinfoAndComps(t *testing.T) {
	extra := map[string][]byte{
		"updateinfo": []byte(`<updates><update type="security"><id>UP-1</id></update></updates>`),
		"group":      []byte(`<comps><group><id>tools</id></group></comps>`),
	}
	for _, passthrough := range []bool{false, true} {
		e := newEnv(t, envOptions{passthrough: passthrough, rules: []config.Rule{minAge()}, repo: fakeupstream.RPMOptions{Variants: true, Extra: extra}})
		m, err := parseRepomd(e.mustGet(t, "/"+repomdFile))
		if err != nil {
			t.Fatal(err)
		}
		for _, typ := range []string{"updateinfo", "group"} {
			href := e.up.DataHref(typ)
			if _, ok := m.lookup(href); !ok {
				t.Errorf("passthrough %v: the served repomd.xml does not list %s", passthrough, typ)
			}
			if !bytes.Equal(e.mustGet(t, "/"+href), e.up.File(href)) {
				t.Errorf("passthrough %v: %s is not upstream's bytes", passthrough, typ)
			}
		}
		// Upstream wrote them, and the group file is XML as it stands:
		// a browser must not run it on this origin.
		for _, p := range []string{repomdFile, e.up.DataHref("group"), e.up.DataHref("updateinfo")} {
			resp, _ := e.get(t, "/"+p)
			if hdr := resp.Header; hdr.Get("Content-Security-Policy") != "sandbox; default-src 'none'" || hdr.Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("passthrough %v: %s is served without the sandbox headers: %v", passthrough, p, hdr)
			}
			// A revalidation carries them too: a browser applies a
			// 304's headers to the response it cached, which may
			// predate them.
			not, _ := e.do(t, http.MethodGet, "/"+p, http.Header{"If-None-Match": {resp.Header.Get("ETag")}})
			if hdr := not.Header; not.StatusCode != http.StatusNotModified || hdr.Get("Content-Security-Policy") != "sandbox; default-src 'none'" || hdr.Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("passthrough %v: revalidating %s = %d without the sandbox headers: %v", passthrough, p, not.StatusCode, hdr)
			}
		}
		db := e.up.DataHref("primary_db")
		if passthrough {
			if !bytes.Equal(e.mustGet(t, "/"+db), e.up.File(db)) {
				t.Error("an unfiltered proxy does not pass primary_db through")
			}
		} else {
			e.expect(t, "/"+db, http.StatusNotFound, "not listed")
		}
		// Bytes that do not match the verified repomd.xml are not served.
		e2 := newEnv(t, envOptions{passthrough: passthrough, repo: fakeupstream.RPMOptions{Extra: extra}})
		e2.up.Tamper(e2.up.DataHref("updateinfo"), []byte("tampered"))
		if resp, body := e2.get(t, "/"+e2.up.DataHref("updateinfo")); resp.StatusCode == http.StatusOK {
			t.Errorf("passthrough %v: a tampered updateinfo was served: %s", passthrough, body)
		}
	}
}
