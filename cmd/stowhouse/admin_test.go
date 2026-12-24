package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/users"
)

func runAdmin(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(append([]string{"admin"}, args...), strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestAdminUnlock(t *testing.T) {
	t.Setenv("USER", "op")
	cfg, store := gcConfig(t)
	ctx := t.Context()
	now := time.Now()
	add := func(name string) meta.User {
		t.Helper()
		u, err := store.CreateLocalUser(ctx, meta.User{Kind: meta.UserLocal, Username: name, PasswordHash: "h", Role: meta.UserRoleAdmin, CreatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		if u, err = store.RecordSignInFailure(ctx, u.ID, now, func(int) time.Duration { return time.Hour }); err != nil || !u.Locked(now) {
			t.Fatalf("lock %s: %+v, %v", name, u, err)
		}
		return u
	}
	root, gone := add("Root"), add("gone")
	if _, err := store.DisableUser(ctx, gone.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertSSOUser(ctx, meta.User{Issuer: "https://idp", Subject: "sub-1", Email: "Dee@example.com", Role: meta.UserRoleAdmin}, now); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"no command", nil, 2, "", "usage:"},
		{"unknown command", []string{"bogus"}, 2, "", `unknown admin command "bogus"`},
		{"bad flag", []string{"unlock", "-nope"}, 2, "", "flag provided but not defined"},
		{"no config", []string{"unlock", "root"}, 2, "", "usage:"},
		{"no username", []string{"unlock", "-config", cfg}, 2, "", "usage:"},
		{"two usernames", []string{"unlock", "-config", cfg, "root", "gone"}, 2, "", "usage:"},
		{"missing config", []string{"unlock", "-config", "/nonexistent.yaml", "root"}, 1, "", "no such file"},
		{"unknown user", []string{"unlock", "-config", cfg, "nobody"}, 1, "", `no local user named "nobody"`},
		{"sso subject", []string{"unlock", "-config", cfg, "sub-1"}, 1, "", "single sign-on user"},
		{"sso email", []string{"unlock", "-config", cfg, "dee@example.com"}, 1, "", "single sign-on user"},
	} {
		if code, out, errOut := runAdmin(tc.args...); code != tc.code || out != tc.stdout || !strings.Contains(errOut, tc.stderr) {
			t.Errorf("%s: exit %d (want %d)\nstdout %s\nstderr %s", tc.name, code, tc.code, out, errOut)
		}
	}
	if evs, _ := store.ListAudit(ctx, meta.AuditFilter{}); len(evs) != 0 {
		t.Fatalf("a refused unlock was audited: %+v", evs)
	}
	if u, _ := store.GetUser(ctx, root.ID); !u.Locked(now) {
		t.Fatal("a refused unlock changed a user")
	}

	code, out, errOut := runAdmin("unlock", "-config", cfg, "root")
	if code != 0 || !strings.Contains(out, "unlocked local:Root (was: 1 failed attempts, locked until ") {
		t.Fatalf("unlock: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if u, _ := store.GetUser(ctx, root.ID); u.FailedAttempts != 0 || !u.LockedUntil.IsZero() || !u.LastSignInAt.IsZero() {
		t.Errorf("after unlock: %+v", u)
	}
	if u, _ := store.GetUser(ctx, gone.ID); !u.Locked(now) {
		t.Error("unlock touched another user")
	}

	// The principal form, on a disabled user: unlocked, still disabled.
	code, out, errOut = runAdmin("unlock", "-config", cfg, "local:gone")
	if code != 0 || !strings.Contains(out, "unlocked local:gone") || !strings.Contains(errOut, "stays disabled") {
		t.Errorf("unlock of a disabled user: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if u, _ := store.GetUser(ctx, gone.ID); !u.Disabled() || !u.LockedUntil.IsZero() {
		t.Errorf("disabled user after unlock: %+v", u)
	}

	evs, err := store.ListAudit(ctx, meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range evs {
		got = append(got, ev.Action+"/"+ev.Principal+"/"+ev.Coordinates.Ecosystem+"/"+ev.Coordinates.Name)
	}
	if want := "user_unlock/cli:op/user/local:Root user_unlock/cli:op/user/local:gone"; strings.Join(got, " ") != want {
		t.Errorf("audited %v, want %s", got, want)
	}

	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return nil, errors.New("db down") }
	if code, _, errOut := runAdmin("unlock", "-config", cfg, "root"); code != 1 || !strings.Contains(errOut, "db down") {
		t.Errorf("store down: exit %d: %s", code, errOut)
	}
}

// TestAdminUsers manages users end to end from the command line: the
// password comes from stdin or a file and is printed nowhere, and the rules
// are the admin API's.
func TestAdminUsers(t *testing.T) {
	t.Setenv("USER", "op")
	cfg, store := gcConfig(t)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, cfg, string(b)+"\nui: {enabled: true, local_users: {enabled: true}}\n")
	const pw = "one time passphrase"
	var all strings.Builder
	do := func(what string, want int, stdin, contains string, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		args = append([]string{"admin", args[0], "-config", cfg}, args[1:]...)
		code := run(args, strings.NewReader(stdin), &out, &errOut)
		all.WriteString(out.String() + errOut.String())
		if code != want || !strings.Contains(out.String()+errOut.String(), contains) {
			t.Fatalf("%s: exit %d, want %d and %q\nstdout %s\nstderr %s", what, code, want, contains, &out, &errOut)
		}
		return out.String()
	}
	do("create", 0, pw+"\n", "created local:Root with role admin", "create", "-role", "admin", "-password-file", "-", "Root")
	root, err := store.GetLocalUser(t.Context(), "root")
	if err != nil || root.Role != meta.UserRoleAdmin || !root.MustChangePassword {
		t.Fatalf("root = %+v, %v", root, err)
	}
	h, err := users.NewHasher(users.DefaultParams(), 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := h.Verify(t.Context(), pw, root.PasswordHash); err != nil || !ok {
		t.Errorf("the password from stdin does not match: %t, %v (is the newline part of it?)", ok, err)
	}
	do("no password file", 2, pw, "usage:", "create", "-role", "admin", "bob")
	do("no role", 2, pw, "usage:", "create", "-password-file", "-", "bob")
	do("short", 1, "short-one\n", "password: must be at least 12 characters", "create", "-role", "viewer", "-password-file", "-", "bob")
	do("two lines", 1, pw+"\nsecond\n", "more than one line", "create", "-role", "viewer", "-password-file", "-", "bob")
	do("empty", 1, "", "password: must be at least 12", "create", "-role", "viewer", "-password-file", "-", "bob")
	do("missing file", 1, "", "no such file", "create", "-role", "viewer", "-password-file", "/nonexistent", "bob")
	do("name taken", 1, pw, "never reused", "create", "-role", "viewer", "-password-file", "-", "ROOT")

	for _, args := range [][]string{{"disable", "root"}, {"delete", "root"}, {"set-role", "-role", "viewer", "root"}} {
		do("last admin "+args[0], 1, "", "last enabled admin", args...)
	}
	file := filepath.Join(t.TempDir(), "pw")
	writeFile(t, file, pw+" of bob\r\n")
	do("create from a file", 0, "", "created local:bob", "create", "-role", "viewer", "-password-file", file, "bob")
	do("set-role", 0, "", "local:bob has role admin (was: viewer)", "set-role", "-role", "admin", "local:bob")
	do("disable", 0, "", "disabled local:Root", "disable", fmt.Sprintf("id:%d", root.ID))
	do("reset a disabled user", 0, pw+" again", "stays disabled", "reset-password", "-password-file", "-", "root")
	if u, _ := store.GetUser(t.Context(), root.ID); u.PasswordHash == root.PasswordHash || !u.Disabled() || !u.MustChangePassword {
		t.Errorf("after the reset = %+v", u)
	}
	do("enable", 0, "", "local:Root is enabled", "enable", "root")
	do("no second factor", 0, "", "nothing changed", "reset-mfa", "root")
	testutil.EnrolMFA(t, store, root.ID)
	if out := do("list with a second factor", 0, "", "MFA", "list"); !strings.Contains(out, "yes") {
		t.Errorf("list:\n%s", out)
	}
	do("reset-mfa", 0, "", "removed the second factor", "reset-mfa", "root")
	if u, _ := store.GetUser(t.Context(), root.ID); u.MFAEnrolled() {
		t.Error("still enrolled after reset-mfa")
	}
	now := time.Now()
	session := func(name string) int64 {
		t.Helper()
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
		if err := store.CreateSession(t.Context(), meta.Session{IDHash: hash, Subject: "local:Root", Role: "admin", CSRFToken: "c", CreatedAt: now,
			LastSeen: now, ExpiresAt: now.Add(time.Hour), UserID: root.ID, ClientIP: "192.0.2.9", Browser: "Firefox on Linux"}); err != nil {
			t.Fatal(err)
		}
		x, err := store.GetSession(t.Context(), hash)
		if err != nil {
			t.Fatal(err)
		}
		return x.ID
	}
	one, two := session("one"), session("two")
	if out := do("sessions", 0, "", "192.0.2.9  Firefox on Linux", "sessions", "root"); strings.Count(out, "\n") != 3 || strings.Contains(out, "a form's token") ||
		!strings.Contains(out, fmt.Sprintf("\n%d ", one)) || !strings.Contains(out, fmt.Sprintf("\n%d ", two)) {
		t.Errorf("sessions:\n%s", out)
	}
	for _, bad := range []string{"0", "-1", "x", ""} { // Never all of them.
		do("end session "+bad, 2, "", "invalid value", "end-sessions", "-session", bad, "root")
	}
	do("end a session of another", 1, "", "no such session", "end-sessions", "-session", fmt.Sprint(one), "bob")
	do("end one", 0, "", fmt.Sprintf("ended session %d of local:Root", one), "end-sessions", "-session", fmt.Sprint(one), "root")
	do("end one again", 1, "", "no such session", "end-sessions", "-session", fmt.Sprint(one), "root")
	if out := do("sessions after one", 0, "", "ID", "sessions", "root"); strings.Count(out, "\n") != 2 || !strings.Contains(out, fmt.Sprintf("\n%d ", two)) {
		t.Errorf("sessions after one ended:\n%s", out)
	}
	do("end all", 0, "", "ended every session of local:Root", "end-sessions", "root")
	if out := do("sessions after all", 0, "", "ID", "sessions", "root"); strings.Count(out, "\n") != 1 {
		t.Errorf("sessions after all ended:\n%s", out)
	}
	do("reset-mfa without a user", 2, "", "usage:", "reset-mfa")
	do("delete", 0, "", "deleted local:bob", "delete", "bob")
	do("a deleted name", 1, "", `no local user named "bob"`, "enable", "bob")
	do("no such ID", 1, "", `no user "id:77"`, "delete", "id:77")

	if _, err := store.UpsertSSOUser(t.Context(), meta.User{Issuer: "https://idp", Subject: "sub\x1b[2J", Role: meta.UserRoleViewer}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if out := do("list", 0, "", "Root", "list"); strings.Contains(out, "bob") || strings.Contains(out, "\x1b") || !strings.Contains(out, "never") {
		t.Errorf("list:\n%s", out)
	}
	if out := do("list deleted", 0, "", "Root", "list", "-deleted"); !strings.Contains(out, "bob") || !strings.Contains(out, "deleted") {
		t.Errorf("list -deleted:\n%s", out)
	}
	do("list with an argument", 2, "", "usage:", "list", "root")

	evs, err := store.ListAudit(t.Context(), meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range evs {
		got = append(got, ev.Action)
		all.WriteString(ev.Reason)
		if ev.Principal != "cli:op" {
			t.Errorf("%s by %q", ev.Action, ev.Principal)
		}
	}
	if want := "user_create user_create user_role_change user_disable user_password_reset user_enable user_mfa_reset user_session_end user_session_end user_delete"; strings.Join(got, " ") != want {
		t.Errorf("audited %v, want %s", got, want)
	}
	for _, s := range []string{pw, "short-one", "argon2id"} {
		if strings.Contains(all.String(), s) {
			t.Errorf("%q was printed or audited", s)
		}
	}
}
