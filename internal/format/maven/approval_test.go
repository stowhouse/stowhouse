package maven

import (
	"net/http"
	"slices"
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

// The rendered listing follows an approval at once, in both directions,
// although a rendering is otherwise reused for listingTTL.
func TestMetadataFollowsApprovals(t *testing.T) {
	src := &swapApprovals{}
	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}, approvals: src})
	e.add(t, "1.0", old)
	e.add(t, "1.2", time.Now()) // under the minimum age

	listed := func(what string, want ...string) {
		t.Helper()
		resp, body := e.get(t, metaPath)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d: %s", what, resp.StatusCode, body)
		}
		if m := versionsOf(t, body); !slices.Equal(m.versions, want) {
			t.Fatalf("%s: versions %v, want %v", what, m.versions, want)
		}
		// The checksum is of the listing just served.
		if r, sum := e.get(t, metaPath+".sha256"); r.StatusCode != http.StatusOK || string(sum) != hexSum("sha256", body) {
			t.Fatalf("%s: checksum %d %q, want %q", what, r.StatusCode, sum, hexSum("sha256", body))
		}
	}
	listed("unapproved", "1.0")

	a := policy.Approval{ID: "apr-1", Repo: testRepo, Package: group + ":" + artifact, Versions: []string{"1.2"},
		Rules: []string{"min-age"}, Reason: "pinned by a build", Expires: time.Now().Add(time.Hour)}
	src.set(a)
	listed("approved", "1.0", "1.2")

	// An approval of another artifact does not touch this listing's key.
	other := a
	other.ID, other.Package = "apr-2", "org.example:other"
	src.set(a, other)
	listed("another artifact approved", "1.0", "1.2")

	src.set()
	listed("revoked", "1.0")

	// Expired: as revoked, without a change of the source.
	a.Expires = time.Now().Add(300 * time.Millisecond)
	src.set(a)
	listed("approved again", "1.0", "1.2")
	time.Sleep(400 * time.Millisecond)
	listed("expired", "1.0")
}
