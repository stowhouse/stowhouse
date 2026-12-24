package auth

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const tokOwned = "stw_robot_token_owned_by_ada"

// TestRobotTokenOwner: a robot token a user owns authenticates as its own
// name, as any token does, and carries its owner to Identify, Identity
// and the audit events of the request; a service token carries none
// (ADR 0062, threat model row 12).
func TestRobotTokenOwner(t *testing.T) {
	store := testutil.NewStore()
	ada, err := store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: "ada", PasswordHash: "x",
		Role: meta.UserRoleAdmin, CreatedAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	owned := robot("ada-laptop", tokOwned, []string{"npm"}, []string{"read"})
	owned.OwnerUserID = ada.ID
	for _, tok := range []meta.RobotToken{owned, robot("ci-bot", tokRobot, []string{"npm"}, []string{"read"})} {
		if _, err := store.CreateRobotToken(t.Context(), tok); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New(Options{Config: testConfig(t, false, ""), RobotTokens: store, Now: func() time.Time { return t0 },
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	rec, err := audit.New(audit.Options{Output: &out, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	h := a.Middleware("npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := IdentityFrom(r.Context())
		_ = rec.Serve(r.Context(), audit.Request{Repo: "npm", Principal: Principal(r.Context())}, audit.Serve{})
		_, _ = w.Write([]byte(id.Name() + "/" + strings.Repeat("o", int(id.OwnerUserID()))))
	}))
	for _, tc := range []struct{ tok, want, line string }{
		{tokOwned, "ada-laptop/o", `"principal":"ada-laptop","owner":1,`},
		{tokRobot, "ci-bot/", `"principal":"ci-bot","size"`},
	} {
		out.Reset()
		if r := do(t, h, "", "Bearer "+tc.tok); r.Code != http.StatusOK || r.Body.String() != tc.want {
			t.Errorf("%s: %d %q, want %q", tc.want, r.Code, r.Body.String(), tc.want)
		}
		if !strings.Contains(out.String(), tc.line) {
			t.Errorf("%s: audit line %s, want %s", tc.want, out.String(), tc.line)
		}
	}

	for tok, want := range map[string]int64{tokOwned: ada.ID, tokRobot: 0} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		if id, err := a.Identify(req); err != nil || id.OwnerUserID != want || !id.Robot {
			t.Errorf("Identify = %+v, %v; want owner %d", id, err, want)
		}
	}
}
