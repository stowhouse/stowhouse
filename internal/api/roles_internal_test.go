package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// TestAuthorizeRefusesRoleNone: Authorize is about the registry as a whole,
// so role none may do nothing through it, whatever its bindings (ADR 0063
// section 6): an endpoint that has not learned of bindings answers 403.
func TestAuthorizeRefusesRoleNone(t *testing.T) {
	id := session.Identity{Principal: "bob", Role: oidc.RoleNone, Via: session.ViaSession, UserID: 1,
		RepositoryRoles: map[string]meta.RepositoryRole{"npm": meta.RepositoryMaintainer}}
	n := 0
	for a := ActionRead; !strings.HasPrefix(a.String(), "action "); a++ {
		n++
		if err := Authorize(id, a); !errors.Is(err, ErrForbidden) {
			t.Errorf("role none may %s: %v", a, err)
		}
	}
	if n < int(ActionRoleBindings)+1 {
		t.Errorf("%d actions checked, want all", n)
	}
	// Bindings do not raise a viewer here either.
	id.Role = oidc.RoleViewer
	if err := Authorize(id, ActionDeleteContent); !errors.Is(err, ErrForbidden) {
		t.Errorf("a viewer with a maintainer binding deletes content registry-wide: %v", err)
	}
}

// TestAuthorizeRepository is the table of ADR 0063 section 1: what each role
// on a repository adds to each global role, there and nowhere else.
func TestAuthorizeRepository(t *testing.T) {
	const (
		ok, no, missing = "ok", "forbidden", "not found"
	)
	roles := map[string]meta.RepositoryRole{"r": meta.RepositoryReader, "p": meta.RepositoryPublisher, "m": meta.RepositoryMaintainer}
	for _, tt := range []struct {
		global oidc.Role
		repo   string
		// read, promote, delete, audit, write
		want [5]string
	}{
		{oidc.RoleAdmin, "other", [5]string{ok, ok, ok, ok, ok}},
		{oidc.RoleViewer, "other", [5]string{ok, no, no, ok, no}},
		{oidc.RoleViewer, "r", [5]string{ok, no, no, ok, no}},
		{oidc.RoleViewer, "p", [5]string{ok, ok, no, ok, no}},
		{oidc.RoleViewer, "m", [5]string{ok, ok, ok, ok, no}},
		{oidc.RoleNone, "other", [5]string{missing, missing, missing, missing, missing}},
		{oidc.RoleNone, "", [5]string{missing, missing, missing, missing, missing}},
		{oidc.RoleNone, "r", [5]string{ok, no, no, no, no}},
		{oidc.RoleNone, "p", [5]string{ok, ok, no, no, no}},
		{oidc.RoleNone, "m", [5]string{ok, ok, ok, ok, no}},
		{oidc.Role("owner"), "m", [5]string{no, no, no, no, no}},
	} {
		id := session.Identity{Principal: "bob", Role: tt.global, Via: session.ViaSession, UserID: 1, RepositoryRoles: roles}
		for i, a := range []Action{ActionRead, ActionPromote, ActionDeleteContent, ActionAudit, ActionWrite} {
			got := ok
			switch err := AuthorizeRepository(id, a, tt.repo); {
			case errors.Is(err, ErrForbidden):
				got = no
			case errors.Is(err, admin.ErrNotFound):
				got = missing
			case err != nil:
				got = err.Error()
			}
			if got != tt.want[i] {
				t.Errorf("%s, %s on %q: %s, want %s", tt.global, a, tt.repo, got, tt.want[i])
			}
		}
	}
	// Without roles (the key off, a token) role none has nothing to look up.
	if err := AuthorizeRepository(session.Identity{Principal: "bob", Role: oidc.RoleNone}, ActionRead, "m"); !errors.Is(err, ErrForbidden) {
		t.Errorf("role none without roles: %v", err)
	}
	if err := AuthorizeRepository(session.Identity{Role: oidc.RoleViewer, RepositoryRoles: roles}, ActionDeleteContent, "m"); !errors.Is(err, ErrForbidden) {
		t.Errorf("nobody deletes: %v", err)
	}
}

// TestRedactReason runs what the policy engine and the promotion service
// write of other repositories through what a limited caller is shown.
func TestRedactReason(t *testing.T) {
	limited := session.Identity{Principal: "bob", Role: oidc.RoleNone, RepositoryRoles: map[string]meta.RepositoryRole{"lib": meta.RepositoryReader}}
	for in, want := range map[string]string{
		"published 2h ago, less than 7d":                                                                                               "published 2h ago, less than 7d",
		`npm "x" is claimed by hosted repository a: a public package`:                                                                  `npm "x" is claimed by a hosted repository: a public package`,
		`npm "x" is claimed by hosted repositories a, b: a public package`:                                                             `npm "x" is claimed by a hosted repository: a public package`,
		`one edit from internal name "acme \"tool" (claimed by hosted a, b), a possible typosquat: held until an operator approves it`: `one edit from an internal name, a possible typosquat: held until an operator approves it`,
		"approved by alice in the held names queue":                                                                                    "approved in the held names queue",
		"rule week could not decide, denied (fail-closed): upstream: http://10.0.0.1/x: 503; b: c":                                     "rule week could not decide, denied (fail-closed)",
		"allowed; dry-run rule a would deny: rule a could not decide, allowed (fail-open): dial tcp 10.0.0.1:443":                      "allowed; dry-run rule a would deny: rule a could not decide, allowed (fail-open)",
		"approved by ap-1 (for team x (y) until friday) until 2027-01-01T00:00:00Z; rule a would deny: too young":                      "approved until 2027-01-01T00:00:00Z; rule a would deny: too young",
		`name "acme-x" matches internal name pattern "acme-*": a public package under an internal name is refused`:                     `name "acme-x" matches an internal name pattern: a public package under an internal name is refused`,
		`one edit from internal name "acme" (listed in internal_names), a possible typosquat: refused`:                                 `one edit from an internal name, a possible typosquat: refused`,
		`fetched "https://user@up.example/x?y=1" late`:                                                                                 `fetched "(a URL)" late`,
	} {
		if got := RedactReason(limited, in); got != want {
			t.Errorf("RedactReason(%q) = %q, want %q", in, got, want)
		}
		if got := RedactReason(session.Identity{Principal: "v", Role: oidc.RoleViewer}, in); got != in {
			t.Errorf("a viewer is shown %q for %q", got, in)
		}
	}
	for in, want := range map[string]string{
		"promoted npm:x@1 from hidden": "promoted npm:x@1 from a repository you cannot read",
		"promoted npm:x@1 from lib":    "promoted npm:x@1 from lib",
		"":                             "",
	} {
		if got := redactPromotion(limited, in); got != want {
			t.Errorf("redactPromotion(%q) = %q, want %q", in, got, want)
		}
	}
	// A refusal by the repository's own rules is shown; any other is not.
	own := meta.AuditEvent{Repo: "lib", Action: meta.ActionPromoteRefuse, Rule: "week", Reason: "promote: repository lib refuses npm:x@1: week: too young"}
	if got := visibleEvent(limited, own); got.Rule != "week" || got.Reason != own.Reason {
		t.Errorf("own refusal = %+v", got)
	}
	own.Reason = "promote: repository secret refuses npm:x@1: week: too young"
	if got := visibleEvent(limited, own); got.Rule != "" || got.Reason != "promotion refused" {
		t.Errorf("the source's refusal = %+v", got)
	}
}
