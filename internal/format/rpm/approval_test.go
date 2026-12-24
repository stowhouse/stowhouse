package rpm

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// swapApprovals is an approval source a test replaces while the handler
// runs, as the runtime store does.
type swapApprovals struct {
	p atomic.Pointer[[]policy.Approval]
}

func (s *swapApprovals) Approvals() []policy.Approval {
	if as := s.p.Load(); as != nil {
		return *as
	}
	return nil
}

func (s *swapApprovals) set(as ...policy.Approval) { s.p.Store(&as) }

// The filtered primary follows an approval at once, in both directions,
// although one evaluation of the index is otherwise reused for filterTTL.
func TestFilteredPrimaryFollowsApprovals(t *testing.T) {
	src := &swapApprovals{}
	e := newEnv(t, envOptions{rules: []config.Rule{minAge()}, approvals: src})
	lists := func(what string, want bool) {
		t.Helper()
		primary, _ := e.servedPrimary(t)
		if got := strings.Contains(primary, "<name>evil</name>"); got != want {
			t.Fatalf("%s: the young package is listed = %v, want %v:\n%s", what, got, want, primary)
		}
	}
	lists("unapproved", false)

	a := policy.Approval{ID: "apr-1", Repo: testRepo, Ecosystem: "rpm", Package: "evil", Rules: []string{"age"},
		Reason: "our own rebuild", Expires: time.Now().Add(time.Hour)}
	src.set(a)
	lists("approved", true)
	e.expect(t, "/"+evil, 200, "")

	src.set()
	lists("revoked", false)

	a.Expires = time.Now().Add(300 * time.Millisecond)
	src.set(a)
	lists("approved again", true)
	time.Sleep(400 * time.Millisecond)
	lists("expired", false)
}
