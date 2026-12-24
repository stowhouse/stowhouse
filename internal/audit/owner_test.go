package audit

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// record writes one event of each kind for principal under ctx and
// returns the log output and the store rows.
func record(ctx context.Context, t *testing.T, principal string) (string, []meta.AuditEvent) {
	t.Helper()
	store := &fakeStore{}
	r, out := newRecorder(t, store, nil, 0)
	req := Request{Repo: "npm", ClientIP: "10.0.0.1", Principal: principal}
	if err := r.Decision(ctx, req, policy.Result{Coordinates: evil, Verdict: policy.Allow}); err != nil {
		t.Fatal(err)
	}
	if err := r.Serve(ctx, req, Serve{Coordinates: evil, Size: 3}); err != nil {
		t.Fatal(err)
	}
	if err := r.Activity(ctx, req, Activity{Action: meta.ActionTokenCreate, Coordinates: evil, Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	return out.b.String(), store.list()
}

// TestOwnerAttribute: an event of a principal whose token has an owner
// carries "owner" right after "principal", which stays the token's name;
// its store row has the same owner and is otherwise the plain one. Events of
// any other principal, or with no or a zero owner, are byte for byte what
// they were, and so are their rows (threat model row 12).
func TestOwnerAttribute(t *testing.T) {
	plain, plainRows := record(t.Context(), t, "ada-laptop")
	for _, line := range strings.Split(strings.TrimSpace(plain), "\n") {
		if strings.Contains(line, `"owner"`) {
			t.Errorf("an event without an owner has one: %s", line)
		}
	}

	owned, ownedRows := record(WithOwner(t.Context(), "ada-laptop", 7), t, "ada-laptop")
	lines := strings.Split(strings.TrimSpace(owned), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, line := range lines {
		if !strings.Contains(line, `"principal":"ada-laptop","owner":7`) {
			t.Errorf("owned event: %s", line)
		}
	}
	// Remove the attribute and the line is the plain one.
	if got := strings.ReplaceAll(owned, `,"owner":7`, ""); got != plain {
		t.Errorf("the owner attribute changed more than itself:\n%s\nwant\n%s", got, plain)
	}
	if len(ownedRows) != len(plainRows) {
		t.Fatalf("rows %d, want %d", len(ownedRows), len(plainRows))
	}
	for i, want := range plainRows {
		if want.OwnerUserID != 0 {
			t.Errorf("row %d of an event without an owner has one: %+v", i, want)
		}
		want.OwnerUserID = 7
		if ownedRows[i] != want {
			t.Errorf("row %d = %+v, want %+v", i, ownedRows[i], want)
		}
	}

	for name, ctx := range map[string]context.Context{
		"another principal": WithOwner(t.Context(), "someone-else", 7),
		"owner zero":        WithOwner(t.Context(), "ada-laptop", 0),
	} {
		got, rows := record(ctx, t, "ada-laptop")
		if !bytes.Equal([]byte(got), []byte(plain)) {
			t.Errorf("%s: line changed:\n%s\nwant\n%s", name, got, plain)
		}
		if !slices.Equal(rows, plainRows) {
			t.Errorf("%s: rows changed: %+v, want %+v", name, rows, plainRows)
		}
	}
}
