package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/users"
)

const adminUsage = `usage:
  stowhouse admin list -config FILE [-deleted]
  stowhouse admin create -config FILE -role ROLE -password-file FILE|- USERNAME
  stowhouse admin reset-password -config FILE -password-file FILE|- [-revoke-tokens] USER
  stowhouse admin set-role -config FILE -role ROLE USER
  stowhouse admin unlock -config FILE USER
  stowhouse admin reset-mfa -config FILE USER
  stowhouse admin sessions -config FILE USER
  stowhouse admin end-sessions -config FILE [-session ID] USER
  stowhouse admin enable -config FILE USER
  stowhouse admin disable -config FILE [-keep-tokens] USER
  stowhouse admin delete -config FILE USER

USER is a local user's name, or id:N with the id of any user, from list.
ROLE is admin, viewer or none. -password-file - reads the password from stdin.
`

// adminArgs are the flags of the admin commands and what they work on.
type adminArgs struct {
	role, passwordFile                string
	revokeTokens, keepTokens, deleted bool
	session                           int64

	password string
	user     meta.User // The user named, but for create and list.
	name     string    // The argument.
	svc      *admin.Service
}

// adminCommand is one of the admin commands.
type adminCommand struct {
	// flags registers the command's own flags; nil for none.
	flags func(*flag.FlagSet, *adminArgs)
	// password is whether it reads one, and create and list whether its
	// argument is a new name or there is none.
	password, create, list bool
	run                    func(ctx context.Context, a *adminArgs, stdout, stderr io.Writer) error
}

func roleFlag(fs *flag.FlagSet, a *adminArgs) {
	fs.StringVar(&a.role, "role", "", "admin, viewer or none (required)")
}

var adminCommands = map[string]adminCommand{
	"list": {list: true, run: adminList, flags: func(fs *flag.FlagSet, a *adminArgs) {
		fs.BoolVar(&a.deleted, "deleted", false, "list deleted users too")
	}},
	"create": {create: true, password: true, flags: roleFlag, run: func(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
		u, err := a.svc.CreateUser(ctx, principal(), admin.UserSpec{Username: a.name, Role: a.role, Password: a.password})
		if err == nil {
			fmt.Fprintf(stdout, "created %s with role %s; the password must be changed at the first sign-in\n", userName(u), u.Role)
		}
		return err
	}},
	"reset-password": {password: true, flags: func(fs *flag.FlagSet, a *adminArgs) {
		fs.BoolVar(&a.revokeTokens, "revoke-tokens", false, "revoke the tokens the user owns too")
	}, run: func(ctx context.Context, a *adminArgs, stdout, stderr io.Writer) error {
		d, err := a.svc.ResetPassword(ctx, principal(), a.user.ID, a.password, a.revokeTokens)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "reset the password of %s, ended their sessions and revoked %d tokens; it must be changed at the next sign-in\n", userName(d.User), len(d.Revoked))
		noteDisabled(stderr, d.User)
		return nil
	}},
	"set-role": {flags: roleFlag, run: func(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
		u, err := a.svc.SetUserRole(ctx, principal(), a.user.ID, a.role)
		if err == nil {
			fmt.Fprintf(stdout, "%s has role %s (was: %s)\n", userName(u), u.Role, a.user.Role)
		}
		return err
	}},
	"unlock": {run: func(ctx context.Context, a *adminArgs, stdout, stderr io.Writer) error {
		u, before, err := a.svc.UnlockUser(ctx, principal(), a.user.ID)
		if err != nil {
			return err
		}
		was := fmt.Sprintf("%d failed attempts, not locked", before.FailedAttempts)
		if before.Locked(time.Now()) {
			was = fmt.Sprintf("%d failed attempts, locked until %s", before.FailedAttempts, before.LockedUntil.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(stdout, "unlocked %s (was: %s)\n", userName(u), was)
		noteDisabled(stderr, u)
		return nil
	}},
	"reset-mfa": {run: func(ctx context.Context, a *adminArgs, stdout, stderr io.Writer) error {
		u, removed, err := a.svc.ResetMFA(ctx, principal(), a.user.ID)
		if err != nil {
			return err
		}
		if !removed {
			fmt.Fprintf(stdout, "%s has no second factor; nothing changed\n", userName(u))
			return nil
		}
		fmt.Fprintf(stdout, "removed the second factor and the recovery codes of %s and ended their sessions; the password stays as it is\n", userName(u))
		noteDisabled(stderr, u)
		return nil
	}},
	"sessions": {run: adminSessions},
	"end-sessions": {flags: func(fs *flag.FlagSet, a *adminArgs) {
		// Not Int64Var: a 0 must not mean all of them.
		fs.Func("session", "end only the session with this `ID`, from sessions", func(v string) (err error) {
			if a.session, err = strconv.ParseInt(v, 10, 64); err == nil && a.session <= 0 {
				err = errors.New("not a session's id")
			}
			return err
		})
	}, run: func(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
		if a.session != 0 {
			if err := a.svc.EndSession(ctx, principal(), a.user.ID, a.session); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "ended session %d of %s\n", a.session, userName(a.user))
			return nil
		}
		if err := a.svc.EndSessions(ctx, principal(), a.user.ID); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "ended every session of %s; they can sign in again unless you disable them\n", userName(a.user))
		return nil
	}},
	"enable": {run: func(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
		u, err := a.svc.EnableUser(ctx, principal(), a.user.ID)
		if err == nil {
			fmt.Fprintf(stdout, "%s is enabled\n", userName(u))
		}
		return err
	}},
	"disable": {flags: func(fs *flag.FlagSet, a *adminArgs) {
		fs.BoolVar(&a.keepTokens, "keep-tokens", false, "leave the tokens the user owns working")
	}, run: func(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
		d, err := a.svc.DisableUser(ctx, principal(), a.user.ID, !a.keepTokens)
		if err == nil {
			fmt.Fprintf(stdout, "disabled %s and revoked %d tokens\n", userName(d.User), len(d.Revoked))
		}
		return err
	}},
	"delete": {run: func(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
		d, err := a.svc.DeleteUser(ctx, principal(), a.user.ID)
		if err == nil {
			fmt.Fprintf(stdout, "deleted %s and revoked %d tokens\n", userName(d.User), len(d.Revoked))
		}
		return err
	}},
}

// adminCmd implements `stowhouse admin` (ADR 0062, ADR 0071): managing users
// on the database directly, for when nobody can sign in to the web UI. It
// goes through the admin API's own service, so the rules and the audit
// events are the same.
func adminCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, adminUsage)
		return 2
	}
	cmd, ok := adminCommands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "stowhouse: unknown admin command %q\n%s", args[0], adminUsage)
		return 2
	}
	var a adminArgs
	fs := flag.NewFlagSet("stowhouse admin "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "configuration file (required)")
	if cmd.flags != nil {
		cmd.flags(fs, &a)
	}
	if cmd.password {
		fs.StringVar(&a.passwordFile, "password-file", "", "file that holds the password on one line, or - for stdin (required)")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	wantArgs := 1
	if cmd.list {
		wantArgs = 0
	}
	if a.name = fs.Arg(0); *path == "" || fs.NArg() != wantArgs || wantArgs == 1 && a.name == "" ||
		cmd.password && a.passwordFile == "" || fs.Lookup("role") != nil && a.role == "" {
		fmt.Fprint(stderr, adminUsage)
		return 2
	}
	if err := runAdminCommand(cmd, &a, *path, stdin, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	return 0
}

func runAdminCommand(cmd adminCommand, a *adminArgs, path string, stdin io.Reader, stdout, stderr io.Writer) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if cmd.password {
		if a.password, err = readPassword(a.passwordFile, stdin); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		return err
	}
	defer func() { _ = ms.Close() }()
	// The audit log goes where the server's goes, except stdout, which
	// carries the command's report. It is opened before the write, so a
	// write that could not be audited does not happen.
	var out io.WriteCloser = nopWriteCloser{stderr}
	if cfg.Audit.Output != config.AuditStdout && cfg.Audit.Output != config.AuditStderr {
		if out, err = audit.OpenOutput(cfg.Audit.Output); err != nil {
			return err
		}
	}
	defer func() { _ = out.Close() }()
	log := slog.New(slog.NewTextHandler(stderr, nil))
	rec, err := audit.New(audit.Options{Output: out, Store: ms, Logger: log})
	if err != nil {
		return err
	}
	defer func() { _ = rec.Close(context.Background()) }()
	audited := &auditErrors{rec: rec}

	// This process hashes one password, so it needs no share of the
	// server's cap.
	var passwords admin.PasswordHasher
	if cfg.UI.LocalUsers.Enabled {
		if passwords, err = session.NewHasher(cfg.UI.LocalUsers); err != nil {
			return err
		}
	}
	if a.svc, err = admin.New(admin.Options{Config: cfg, Store: ms, Tokens: ms, Audit: audited, Users: ms, Passwords: passwords,
		RoleBindings: ms, Logger: log}); err != nil {
		return err
	}
	if !cmd.create && !cmd.list {
		if a.user, err = findUser(ctx, ms, a.name); err != nil {
			return err
		}
	}
	if err := cmd.run(ctx, a, stdout, stderr); err != nil {
		if fes := api.FieldErrors(err); len(fes) > 0 {
			// Without the "config: " a FieldError starts with.
			return errors.New(api.Status(err).Message)
		}
		return err
	}
	if audited.err != nil {
		return fmt.Errorf("done, but the audit line could not be written: %w", audited.err)
	}
	return nil
}

// auditErrors keeps the first error of an audit write, which the service
// only logs: a server goes on, a command exits.
type auditErrors struct {
	rec *audit.Recorder
	err error
}

func (a *auditErrors) Activity(ctx context.Context, r audit.Request, act audit.Activity) error {
	err := a.rec.Activity(ctx, r, act)
	if a.err == nil {
		a.err = err
	}
	return err
}

// readPassword reads a password from the file path, or from stdin for "-",
// without the newline that ends it. It is never an argument, which the
// process list and the shell history would show. One that is too long is
// returned cut, still too long, for the service to refuse.
func readPassword(path string, stdin io.Reader) (string, error) {
	if path != "-" {
		f, err := os.Open(path) //nolint:gosec // The operator names the file.
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		defer func() { _ = f.Close() }()
		stdin = f
	}
	b, err := io.ReadAll(io.LimitReader(stdin, users.MaxPasswordBytes+3))
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	p := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if strings.ContainsAny(p, "\r\n") {
		return "", errors.New("read password: more than one line")
	}
	return p, nil
}

// adminList prints every user, one line each.
func adminList(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tKIND\tUSER\tROLE\tSTATE\tLAST SIGN-IN\tMFA")
	for after := int64(0); ; {
		page, err := a.svc.ListUsers(ctx, after, meta.MaxUserList, a.deleted)
		if err != nil {
			return err
		}
		for _, u := range page {
			state, last, factor := "enabled", "never", "no"
			switch {
			case u.Deleted():
				state = "deleted"
			case u.Disabled():
				state = "disabled"
			case u.Locked(time.Now()):
				state = "locked"
			}
			switch {
			case u.Kind == meta.UserSSO:
				factor = "-" // The identity provider knows.
			case u.MFAEnrolled():
				factor = "yes"
			}
			if !u.LastSignInAt.IsZero() {
				last = u.LastSignInAt.UTC().Format(time.RFC3339)
			}
			name := u.Username
			if u.Kind == meta.UserSSO {
				// Quoted: the identity provider chose it.
				name = strconv.Quote(u.Subject)
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", u.ID, u.Kind, name, u.Role, state, last, factor)
		}
		if len(page) < meta.MaxUserList {
			return w.Flush()
		}
		after = page[len(page)-1].ID
	}
}

// adminSessions prints the user's web UI sessions, one line each.
func adminSessions(ctx context.Context, a *adminArgs, stdout, _ io.Writer) error {
	ss, err := a.svc.ListSessions(ctx, a.user.ID)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tSIGNED IN\tLAST SEEN\tENDS BY\tMFA\tADDRESS\tBROWSER")
	for _, x := range ss {
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", x.ID, x.CreatedAt.UTC().Format(time.RFC3339), x.LastSeen.UTC().Format(time.RFC3339),
			x.ExpiresAt.UTC().Format(time.RFC3339), cmp.Or(x.MFA, "-"), cmp.Or(x.ClientIP, "-"), cmp.Or(x.Browser, "-"))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(ss) == meta.MaxSessionList {
		fmt.Fprintf(stdout, "these are the %d last seen; there may be more\n", len(ss))
	}
	return nil
}

// userName names u in a report.
func userName(u meta.User) string {
	if u.Kind == meta.UserLocal {
		return meta.LocalPrincipalPrefix + u.Username
	}
	return fmt.Sprintf("SSO user %d (%q)", u.ID, u.Subject)
}

func noteDisabled(stderr io.Writer, u meta.User) {
	if u.Disabled() {
		fmt.Fprintf(stderr, "stowhouse: %s is disabled and stays disabled: it still cannot sign in\n", userName(u))
	}
}

// findUser returns the user name names: "id:N", or a local user's name.
func findUser(ctx context.Context, ms meta.Users, name string) (meta.User, error) {
	v, ok := strings.CutPrefix(name, "id:")
	if !ok {
		return findLocalUser(ctx, ms, name)
	}
	id, err := strconv.ParseInt(v, 10, 64)
	if err == nil && id > 0 {
		var u meta.User
		if u, err = ms.GetUser(ctx, id); err == nil {
			return u, nil
		} else if !errors.Is(err, meta.ErrNotFound) {
			return meta.User{}, err
		}
	}
	return meta.User{}, fmt.Errorf("no user %q", name)
}

// findLocalUser returns the local user named name, or "local:<name>" as
// the audit log shows it. For a name that is only an SSO user's subject or
// email, the error says how to name them.
func findLocalUser(ctx context.Context, ms meta.Users, name string) (meta.User, error) {
	u, err := ms.GetLocalUser(ctx, strings.TrimPrefix(name, meta.LocalPrincipalPrefix))
	if !errors.Is(err, meta.ErrNotFound) {
		return u, err
	}
	for after := int64(0); ; {
		page, err := ms.ListUsers(ctx, after, meta.MaxUserList)
		if err != nil {
			return meta.User{}, err
		}
		for _, u := range page {
			if u.Kind == meta.UserSSO && (u.Subject == name || u.Email != "" && strings.EqualFold(u.Email, name)) {
				return meta.User{}, fmt.Errorf("%q is a single sign-on user, who has no password, lockout or role here; to enable, disable or delete them, or to end their sessions, name them id:%d", name, u.ID)
			}
		}
		if len(page) < meta.MaxUserList {
			return meta.User{}, fmt.Errorf("no local user named %q", name)
		}
		after = page[len(page)-1].ID
	}
}
