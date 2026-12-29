package agentrun

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestCallerSeesAndRevokes: whose runs a caller sees and revokes. A token
// has those made with it, which takes its name and its owner: a token
// deleted and made again under the name is another's.
func TestCallerSeesAndRevokes(t *testing.T) {
	t.Parallel()
	run := meta.AgentRun{ID: 1, Principal: "ci", OwnerUserID: 7}
	unowned := meta.AgentRun{ID: 2, Principal: "static"}
	for _, tc := range []struct {
		name          string
		c             Caller
		run           meta.AgentRun
		sees, revokes bool
	}{
		{"nobody in particular", Caller{Principal: "ci"}, run, false, false},
		{"the token that made it", Caller{Principal: "ci", Token: true, OwnerUserID: 7}, run, true, true},
		{"a session of the same name is no token", Caller{Principal: "ci", OwnerUserID: 7}, run, false, false},
		{"another token of the owner", Caller{Principal: "other", Token: true, OwnerUserID: 7}, run, false, false},
		{"a token of the name with another owner", Caller{Principal: "ci", Token: true, OwnerUserID: 8}, run, false, false},
		{"a token of the name with no owner", Caller{Principal: "ci", Token: true}, run, false, false},
		{"a token of the configuration and its run", Caller{Principal: "static", Token: true}, unowned, true, true},
		{"another token of the configuration", Caller{Principal: "other", Token: true}, unowned, false, false},

		{"who sees all", Caller{Principal: "auditor", SeesAll: true}, run, true, false},
		{"who revokes all", Caller{Principal: "admin", RevokesAll: true}, run, false, true},
		{"an admin", Caller{Principal: "admin", SeesAll: true, RevokesAll: true}, unowned, true, true},

		{"the owner", Caller{Principal: "alice", SeesOwner: 7, RevokesOwner: 7}, run, true, true},
		{"the owner, who may only look", Caller{Principal: "alice", SeesOwner: 7}, run, true, false},
		{"another user", Caller{Principal: "bob", SeesOwner: 8, RevokesOwner: 8}, run, false, false},
		// No owner is not the owner 0: a caller without one has not the
		// runs of the tokens that have none.
		{"a run without an owner and a caller without one", Caller{Principal: "x"}, unowned, false, false},
		{"a run without an owner and a user", Caller{Principal: "alice", SeesOwner: 7, RevokesOwner: 7}, unowned, false, false},
	} {
		if got := tc.c.sees(tc.run); got != tc.sees {
			t.Errorf("%s: sees = %t, want %t", tc.name, got, tc.sees)
		}
		if got := tc.c.Revokes(tc.run); got != tc.revokes {
			t.Errorf("%s: Revokes = %t, want %t", tc.name, got, tc.revokes)
		}
	}
}

func TestParseList(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	def := meta.AgentRunFilter{Limit: DefaultListLimit}
	with := func(set func(*meta.AgentRunFilter)) meta.AgentRunFilter {
		f := def
		set(&f)
		return f
	}
	for _, tc := range []struct {
		query string
		want  meta.AgentRunFilter
	}{
		{"", def},
		{"agent_name=claude&run_id=build/42", with(func(f *meta.AgentRunFilter) { f.AgentName, f.RunID = "claude", "build/42" })},
		{"agent_name=", def},
		{"run_id=" + strings.Repeat("r", meta.MaxAgentRunID), with(func(f *meta.AgentRunFilter) { f.RunID = strings.Repeat("r", meta.MaxAgentRunID) })},
		{"active=true", with(func(f *meta.AgentRunFilter) { f.ActiveAt = now })},
		{"active=1", with(func(f *meta.AgentRunFilter) { f.ActiveAt = now })},
		{"active=false", def},
		{"limit=1", with(func(f *meta.AgentRunFilter) { f.Limit = 1 })},
		{fmt.Sprintf("limit=%d", MaxListLimit), with(func(f *meta.AgentRunFilter) { f.Limit = MaxListLimit })},
		{"before=1", with(func(f *meta.AgentRunFilter) { f.BeforeID = 1 })},
		{"before=9223372036854775807", with(func(f *meta.AgentRunFilter) { f.BeforeID = 1<<63 - 1 })},
		{"before=17&limit=5&active=true&agent_name=a", with(func(f *meta.AgentRunFilter) { f.BeforeID, f.Limit, f.ActiveAt, f.AgentName = 17, 5, now, "a" })},
	} {
		q, err := url.ParseQuery(tc.query)
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseList(q, now)
		if err != nil || got != tc.want {
			t.Errorf("parseList(%q) = %+v, %v; want %+v", tc.query, got, err, tc.want)
		}
		// Whose runs are listed is the caller's, never the query's.
		if got.Principal != "" || got.OwnerUserID != 0 {
			t.Errorf("parseList(%q) chose whose runs: %+v", tc.query, got)
		}
	}
	for _, tc := range []struct{ query, field string }{
		{"limit=0", "limit"},
		{"limit=-1", "limit"},
		{fmt.Sprintf("limit=%d", MaxListLimit+1), "limit"},
		{"limit=ten", "limit"},
		{"limit=", "limit"},
		{"limit=1.5", "limit"},
		{"before=0", "before"},
		{"before=-5", "before"},
		{"before=9223372036854775808", "before"},
		{"before=", "before"},
		{"active=yes", "active"},
		{"active=", "active"},
		{"agent_name=-claude", "agent_name"},
		{"agent_name=a%20b", "agent_name"},
		{"agent_name=" + strings.Repeat("a", meta.MaxAgentName+1), "agent_name"},
		{"agent_name=%3Dcmd()", "agent_name"},
		{"run_id=a%0Ab", "run_id"},
		{"run_id=" + strings.Repeat("r", meta.MaxAgentRunID+1), "run_id"},
		{"limit=1&limit=2", "limit"},
		{"agent_name=a&agent_name=a", "agent_name"},
		// What the caller may not choose, and what nobody knows.
		{"principal=admin", ""},
		{"owner_user_id=1", ""},
		{"Limit=5", ""},
		{"limit=5&offset=10", ""},
	} {
		q, err := url.ParseQuery(tc.query)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parseList(q, now)
		var e *Error
		if !errors.As(err, &e) || e.Status != http.StatusBadRequest || e.Field != tc.field || e.Msg == "" {
			t.Errorf("parseList(%q) = %+v, %v; want a 400 about %q", tc.query, f, err, tc.field)
		}
	}
}

func TestFieldErrors(t *testing.T) {
	t.Parallel()
	a, b, c := &config.FieldError{Path: "repositories[0]", Msg: "a"}, &config.FieldError{Path: "paths[1]", Msg: "b"}, &config.FieldError{Path: "scopes", Msg: "c"}
	for _, tc := range []struct {
		name string
		err  error
		want []*config.FieldError
	}{
		{"nil", nil, nil},
		{"another error", errors.New("down"), nil},
		{"one", a, []*config.FieldError{a}},
		{"one, wrapped", fmt.Errorf("token: %w", a), []*config.FieldError{a}},
		{"joined, in order", errors.Join(a, b), []*config.FieldError{a, b}},
		{"joined in a join", errors.Join(a, errors.Join(b, c)), []*config.FieldError{a, b, c}},
		{"joined with another error", errors.Join(errors.New("down"), b), []*config.FieldError{b}},
	} {
		if got := fieldErrors(tc.err); !slices.Equal(got, tc.want) {
			t.Errorf("%s: fieldErrors = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	var e *Error
	if err := invalid("expires_in", "must be at least %s", "1m"); !errors.As(err, &e) || e.Status != http.StatusBadRequest || e.Field != "expires_in" || e.Msg != "must be at least 1m" {
		t.Errorf("invalid = %+v", e)
	}
	if err := forbidden("your token does not allow %s", "write on lib"); !errors.As(err, &e) || e.Status != http.StatusForbidden || e.Field != "" || e.Msg != "your token does not allow write on lib" {
		t.Errorf("forbidden = %+v", e)
	}
	if errNotFound.Status != http.StatusNotFound || !strings.Contains(errNotFound.Error(), errNotFound.Msg) {
		t.Errorf("errNotFound = %+v", errNotFound)
	}
}
