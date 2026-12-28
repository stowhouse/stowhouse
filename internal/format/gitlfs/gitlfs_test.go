package gitlfs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	oid := strings.Repeat("ab", 32)
	for in, want := range map[string]ref{
		"/acme/app/objects/batch":              {project: "acme/app", op: opBatch},
		"/acme/app.git/info/lfs/objects/batch": {project: "acme/app", op: opBatch},
		"/app/objects/" + oid:                  {project: "app", op: opObject, oid: oid},
		"/a/b/c/objects/" + oid + "/verify":    {project: "a/b/c", op: opVerify, oid: oid},
		"/acme/app/locks":                      {project: "acme/app", op: opLocks},
		"/acme/app/locks/verify":               {project: "acme/app", op: opLocksVerify},
		"/acme/app/locks/12/unlock":            {project: "acme/app", op: opUnlock, lock: "12"},
		"/acme/my%2Dapp/info/lfs/locks":        {project: "acme/my-app", op: opLocks},
	} {
		if got, ok := parseRef(in); !ok || got != want {
			t.Errorf("parseRef(%q) = %+v, %v; want %+v", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "/", "/objects/batch", "/locks", "/acme/app", "/acme/app/objects", "/acme/app/objects/batch/x",
		"/acme/app/objects/" + oid[:10], "/acme/app/objects/" + strings.ToUpper(oid), "/acme/app/objects/" + oid + "/other",
		"/acme/../objects/batch", "/acme/./objects/batch", "/acme/a..b/objects/batch", "/a..b/objects/batch", "/acme//app/objects/batch", "/acme/a%2Fb/objects/batch",
		"/acme/a b/objects/batch", "/acme/%00/objects/batch", "/acme/app/locks/1/2/unlock", "/acme/app/locks/1/release",
		"/acme/%zz/objects/batch", "/info/lfs/objects/batch", "/.git/objects/batch",
		"/" + strings.Repeat("a/", 9) + "objects/batch", "/" + strings.Repeat("a", 201) + "/objects/batch",
	} {
		if got, ok := parseRef(in); ok {
			t.Errorf("parseRef(%q) = %+v, want it refused", in, got)
		}
	}
}

func FuzzParseRef(f *testing.F) {
	f.Add("/acme/app.git/info/lfs/objects/batch")
	f.Add("/acme/app/locks/12/unlock")
	f.Add("00000..000000000000/objects/batch")
	f.Fuzz(func(t *testing.T, in string) {
		rf, ok := parseRef(in)
		if !ok {
			return
		}
		if p, valid := Project(rf.project); !valid || p != rf.project || strings.Contains(rf.project, "..") {
			t.Errorf("parseRef(%q) names the project %q", in, rf.project)
		}
		if rf.oid != "" && !ValidOID(rf.oid) {
			t.Errorf("parseRef(%q) names the object %q", in, rf.oid)
		}
	})
}

func TestIsBatch(t *testing.T) {
	for _, c := range []struct {
		method, rest string
		want         bool
	}{
		{http.MethodPost, "/acme/app/objects/batch", true},
		{http.MethodPost, "/acme/app.git/info/lfs/objects/batch", true},
		{http.MethodPut, "/acme/app/objects/batch", false},
		{http.MethodPost, "/acme/app/locks", false},
		{http.MethodPost, "/acme/app/locks/verify", false},
		{http.MethodPost, "/acme/app/objects/" + strings.Repeat("ab", 32) + "/verify", false},
		{http.MethodPost, "/objects/batch", false},
	} {
		if got := IsBatch(httptest.NewRequestWithContext(t.Context(), c.method, "/", nil), c.rest); got != c.want {
			t.Errorf("IsBatch(%s %s) = %v", c.method, c.rest, got)
		}
	}
}
