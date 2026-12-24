package rpm

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// helloSRPM is hello's source package: a source lead, no SOURCERPM tag,
// and a build architecture in the header that is neither src nor nosrc.
// With nosrc it also carries the NOSOURCE tag.
func helloSRPM(t *testing.T, nosrc bool) []byte {
	t.Helper()
	s := helloSpec()
	s.Header = func(es []fakeupstream.RPMEntry) []fakeupstream.RPMEntry {
		es = replace(tagSourceRPM, nil)(es)
		if nosrc {
			es = append(es, *entryOf(fakeupstream.RPMInt32s(tagNoSource, 1)))
		}
		return es
	}
	b := fakeupstream.BuildRPM(t, s)
	b[7] = 1 // the lead's type: source
	return b
}

func TestReadSourceRPM(t *testing.T) {
	for _, c := range []struct {
		nosrc bool
		arch  string
	}{{false, "src"}, {true, "nosrc"}} {
		p, err := readRPM(bytes.NewReader(helloSRPM(t, c.nosrc)))
		if err != nil {
			t.Fatal(err)
		}
		if !p.source || p.arch != c.arch || p.srcRPM != "" || p.name != "hello" {
			t.Errorf("nosrc=%v: package = %+v", c.nosrc, p)
		}
	}
	// A source lead on a header that names a source rpm is inconsistent.
	b := helloRPM(t)
	b[7] = 1
	if _, err := readRPM(bytes.NewReader(b)); err == nil || !strings.Contains(err.Error(), "disagrees") {
		t.Errorf("a source lead with SOURCERPM: %v", err)
	}
}

func TestHostedSourcePackages(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT binary", e.put("rpms", helloFile, helloRPM(t)), http.StatusCreated)
	const src, nosrc = "hello-2.10-3.el9.src.rpm", "hello-2.10-3.el9.nosrc.rpm"
	rec := e.put("rpms", src, helloSRPM(t, false))
	wantCode(t, "PUT .src.rpm", rec, http.StatusCreated)
	if !strings.Contains(rec.Body.String(), `"version":"2:2.10-3.el9.src"`) {
		t.Errorf("version of a source package: %s", rec.Body)
	}
	wantCode(t, "PUT .nosrc.rpm", e.put("rpms", nosrc, helloSRPM(t, true)), http.StatusCreated)
	wantCode(t, "PUT .src.rpm again", e.put("rpms", src, helloSRPM(t, false)), http.StatusConflict)
	// A nosrc header under a .src.rpm name, and the reverse, do not match.
	wantCode(t, "nosrc as .src.rpm", e.put("rpms", "hello-2.10-4.el9.src.rpm", helloSRPM(t, true)), http.StatusBadRequest)

	if got := e.get("rpms", "Packages/h/"+src); !bytes.Equal(got, helloSRPM(t, false)) {
		t.Error("the stored source package is not served back")
	}
	m, primary := e.metadata("rpms")
	if len(m.data) != 3 {
		t.Fatalf("repomd.xml lists %d files", len(m.data))
	}
	for _, want := range []string{
		`packages="3"`, "<arch>src</arch>", "<arch>nosrc</arch>", "<arch>x86_64</arch>",
		`<location href="Packages/h/` + src + `"/>`, `<location href="Packages/h/` + nosrc + `"/>`,
		"<rpm:sourcerpm>hello-2.10-3.el9.src.rpm</rpm:sourcerpm>", // the binary's
	} {
		if !strings.Contains(primary, want) {
			t.Errorf("primary lacks %s", want)
		}
	}
	if log := e.audit.String(); !strings.Contains(log, `"coords":"rpm:hello@2:2.10-3.el9.src"`) {
		t.Errorf("no audit with the source package's coordinates:\n%s", log)
	}
	// What stowhouse generates, its own rpm proxy reads, source packages
	// included.
	idx, err := parsePrimary(strings.NewReader(primary))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idx.byHref["Packages/h/"+src]; !ok || len(idx.entries) != 3 || !idx.ok[idx.byHref["Packages/h/"+src]] {
		t.Errorf("the proxy's parser reads %d packages, and not the source package", len(idx.entries))
	}
	wantCode(t, "DELETE .src.rpm", e.do(http.MethodDelete, "rpms", "Packages/h/"+src, tokDelete, nil), http.StatusNoContent)
	if _, primary := e.metadata("rpms"); strings.Contains(primary, "<arch>src</arch>") {
		t.Error("a deleted source package is still listed")
	}
}
