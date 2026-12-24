package conda

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
)

// inquire asks repo about a package as the evaluation API does.
func (e *env) inquire(repo, p string, o inquiry.Options) (int, []inquiry.Event) {
	e.t.Helper()
	ctx, q := inquiry.With(e.t.Context(), o)
	req := httptest.NewRequestWithContext(ctx, http.MethodHead, format.MountPath(repo)+p, http.NoBody)
	req.SetBasicAuth("token", tokReader)
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec.Code, q.Events()
}

// TestInquiry: a group answers an inquiry by the member that has the
// package, also one that keeps it out, and clients are served afterwards
// what they would have been without it.
func TestInquiry(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	e.up.Add(t, pkg("web-2.0-0"))
	e.up.Add(t, pkg("api-1.0-0"))
	e.up.Add(t, pkg("web-extra-1.0-0"))
	e.up.Add(t, pkgFor("shared-1.0-0", "noarch"))
	e.up2.Add(t, pkg("web-9.0-0"))
	e.up2.Add(t, pkg("api-9.0-0"))
	e.up2.Add(t, pkg("extra-1.0-0"))
	e.up2.Add(t, pkg("shared-9.0-0"))
	e.push("int", pkg("app-1.0-0"))
	e.up2.Add(t, pkg("app-9.0-0"))

	all := []string{"refusing", "patterned", "all"}
	for _, repo := range all {
		code, events := e.inquire(repo, "linux-64/web-2.0-0.conda", inquiry.Options{})
		if code == http.StatusOK || len(events) == 0 || events[len(events)-1].Kind != inquiry.Missed {
			t.Errorf("%s with nothing cached = %d %+v, want a miss", repo, code, events)
		}
	}
	for _, tc := range []struct {
		repo, stem string
		want       int
	}{
		{"refusing", "web-2.0-0", 200},
		{"refusing", "web-1.0-0", 403}, // By the first member's policy.
		{"refusing", "web-9.0-0", 404}, // The second is not asked.
		{"refusing", "extra-1.0-0", 200},
		{"refusing", "shared-9.0-0", 404}, // The first has it for noarch.
		{"patterned", "api-1.0-0", 403},
		{"patterned", "api-9.0-0", 403},
		{"all", "app-1.0-0", 200},
		{"all", "app-9.0-0", 404}, // Claimed by the hosted member.
	} {
		for _, o := range []inquiry.Options{{Fetch: true}, {Fetch: true, Listing: true}, {}} {
			if code, events := e.inquire(tc.repo, "linux-64/"+tc.stem+".conda", o); code != tc.want {
				t.Errorf("%s: %s, %+v = %d %+v, want %d", tc.repo, tc.stem, o, code, events, tc.want)
			}
		}
		if code := e.do(http.MethodGet, tc.repo, "linux-64/"+tc.stem+".conda", tokReader, nil).Code; code != tc.want {
			t.Errorf("%s: download of %s = %d, want %d", tc.repo, tc.stem, code, tc.want)
		}
	}
	// No index was made of an inquiry.
	e.wantFiles("strict", "linux-64", tokReader, "api-1.0-0.conda web-2.0-0.conda web-extra-1.0-0.conda")
	e.wantFiles("refusing", "linux-64", tokReader, "api-1.0-0.conda app-9.0-0.conda extra-1.0-0.conda web-2.0-0.conda web-extra-1.0-0.conda")
	for _, repo := range []string{"strict", "int", "refusing"} {
		if code, _ := e.inquire(repo, "linux-64/repodata.json", inquiry.Options{Fetch: true, Listing: true}); code != http.StatusInternalServerError {
			t.Errorf("an inquiry read the index of %s: %d", repo, code)
		}
	}
}

// TestInquiryWithoutZst: the form that is cached is asked for when the
// channel is known to have only that.
func TestInquiryWithoutZst(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.NoZst = true
	e.up.Add(t, pkg("web-1.0-0"))
	e.want(http.StatusOK, "", http.MethodGet, "one", "linux-64/web-1.0-0.conda", tokReader, nil)
	if code, events := e.inquire("one", "linux-64/web-1.0-0.conda", inquiry.Options{}); code != http.StatusOK {
		t.Errorf("= %d %+v, want 200 from the cache", code, events)
	}
}
