package api_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	adminpkg "github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
)

// TestStatusMemberInUse checks that deleting a repository a group names is
// a 409 naming the groups, not the 412 of a stale version.
func TestStatusMemberInUse(t *testing.T) {
	err := fmt.Errorf("api: %w", &adminpkg.MemberInUseError{Repository: "files", Groups: []string{"all", "web"}})
	p := api.Status(err)
	if p.Status != http.StatusConflict || !strings.Contains(p.Message, `"all", "web"`) || strings.HasPrefix(p.Message, "admin:") {
		t.Errorf("Status = %+v", p)
	}
}

// TestStatusMemberMismatch checks that updating a group member to a format
// or type its groups cannot serve is a 409, not the 412 of a stale version.
func TestStatusMemberMismatch(t *testing.T) {
	err := fmt.Errorf("api: %w", &adminpkg.MemberMismatchError{Repository: "files", Groups: []string{"all"}})
	p := api.Status(err)
	if p.Status != http.StatusConflict || !strings.Contains(p.Message, `"all"`) || strings.HasPrefix(p.Message, "admin:") {
		t.Errorf("Status = %+v", p)
	}
}
