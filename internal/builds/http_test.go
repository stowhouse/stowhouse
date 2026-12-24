package builds

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestParseList reads the parameters of a list, and of several wrong ones
// always names the same.
func TestParseList(t *testing.T) {
	parse := func(query string) (ListFilter, error) {
		return ParseList(httptest.NewRequestWithContext(t.Context(), "GET", Path+"?"+query, nil))
	}
	if f, err := parse("name=web&repository=r&package=p&version=1&before=7&limit=3"); err != nil || f.Name != "web" || f.Before != 7 || f.Limit != 3 ||
		f.Artifact == nil || *f.Artifact != (DocumentArtifact{Repository: "r", Package: "p", Version: "1"}) {
		t.Errorf("filter = %+v, %v", f, err)
	}
	if f, err := parse(""); err != nil || f.Artifact != nil || f.Limit != DefaultListLimit {
		t.Errorf("no parameters = %+v, %v", f, err)
	}
	for _, q := range []string{"limit=0", "limit=51", "before=-1", "before=x", "repo=web", "name=a&name=b"} {
		if _, err := parse(q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v", q, err)
		}
	}
	for range 50 {
		if _, err := parse("zzz=1&name=a&name=b&limit=0"); err == nil || !strings.Contains(err.Error(), "limit one from") {
			t.Fatalf("the error of several wrong parameters = %v", err)
		}
	}
}
