package npmlogin

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// Paths below a repository's mount.
const (
	loginPath = "/-/v1/login"
	donePath  = "/-/v1/done"
	// userPrefix is before the name of a password login and userTokenPrefix
	// before the token of a logout. What follows userPrefix is never logged.
	userPrefix      = "/-/user/"
	userTokenPrefix = userPrefix + "token/"
)

// handler answers the login endpoints of one repository.
type handler struct {
	s    *Service
	repo string
	next http.Handler
}

// Handler returns next, the guarded handler of the npm repository repo,
// with the login endpoints in front of it: they come before the guard,
// which would ask for the token a login is there to get.
func (s *Service) Handler(repo string, next http.Handler) http.Handler {
	return &handler{s: s, repo: repo, next: next}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), strings.TrimSuffix(format.MountPath(h.repo), "/"))
	token, isToken := strings.CutPrefix(rest, userTokenPrefix)
	switch {
	case rest == loginPath && r.Method == http.MethodPost:
		h.start(w, r)
	case rest == donePath && r.Method == http.MethodGet:
		h.done(w, r)
	case isToken && r.Method == http.MethodDelete:
		h.logout(w, r, token)
	case strings.HasPrefix(rest, userPrefix) && r.Method == http.MethodPut:
		// A password login. The body, which has the password, is not read.
		fail(w, http.StatusForbidden, "stowhouse takes no passwords from npm: use npm login --auth-type=web, or create a token in the web UI")
	default:
		h.next.ServeHTTP(w, r)
	}
}

func (h *handler) start(w http.ResponseWriter, r *http.Request) {
	s, ctx := h.s, r.Context()
	if !s.available() {
		fail(w, http.StatusNotImplemented, "npm login needs the web UI of stowhouse, which is off here: ask an administrator for a token")
		return
	}
	ip := audit.ClientIP(r, s.trusted)
	ok, retry := s.startClient.Take(ip)
	if ok {
		ok, retry = s.startGlobal.Take(globalKey)
	}
	if !ok {
		s.log.LogAttrs(ctx, slog.LevelWarn, "npm login: start refused, too many logins", slog.String("client_ip", ip))
		w.Header().Set("Retry-After", retry)
		fail(w, http.StatusServiceUnavailable, "too many logins were started: wait a little and try again")
		return
	}
	id, err := oidc.RandomString()
	var poll string
	if err == nil {
		poll, err = oidc.RandomString()
	}
	if err == nil {
		now := s.now()
		err = s.store.PutNPMLogin(ctx, meta.NPMLogin{IDHash: hash(id), PollHash: hash(poll), Repository: h.repo,
			ClientIP: ip, UserAgent: printable(r.UserAgent()), CreatedAt: now, ExpiresAt: now.Add(LoginTTL)})
	}
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "npm login: start failed", slog.String("repo", h.repo), slog.String("error", err.Error()))
		fail(w, http.StatusServiceUnavailable, "the login could not be started: try again later")
		return
	}
	// The values are in the query, which no log of stowhouse has.
	write(w, http.StatusOK, map[string]string{
		"loginUrl": s.base() + ApprovalPath + "?" + url.Values{"id": {id}}.Encode(),
		"doneUrl":  s.base() + strings.TrimSuffix(format.MountPath(h.repo), "/") + donePath + "?" + url.Values{"id": {poll}}.Encode(),
	})
}

// done answers npm's poll: 202 while the login waits, 200 with the token
// once, and 200 without one, which ends npm's wait, when there is none to
// come. npm prints the npm-notice header.
func (h *handler) done(w http.ResponseWriter, r *http.Request) {
	s, ctx := h.s, r.Context()
	wait := func() {
		w.Header().Set("Retry-After", pollSeconds)
		write(w, http.StatusAccepted, struct{}{})
	}
	over := func(notice string) {
		w.Header().Set("npm-notice", notice)
		write(w, http.StatusOK, struct{}{})
	}
	if !s.available() {
		over("npm login is off in stowhouse")
		return
	}
	if ok, _ := s.pollClient.Take(audit.ClientIP(r, s.trusted)); !ok {
		wait()
		return
	}
	l, approved, err := s.store.TakeNPMLogin(ctx, hash(r.URL.Query().Get("id")), h.repo, s.now())
	switch {
	case errors.Is(err, meta.ErrNotFound):
		over("The login was denied, has expired or was used already. Run npm login again.")
		return
	case err != nil:
		s.log.LogAttrs(ctx, slog.LevelError, "npm login: poll failed", slog.String("repo", h.repo), slog.String("error", err.Error()))
		fail(w, http.StatusServiceUnavailable, "the login could not be read: try again later")
		return
	case !approved:
		wait()
		return
	}
	secret, err := s.mint(ctx, l)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "npm login: no token issued", slog.String("repo", h.repo),
			slog.String("principal", l.Approval.Principal), slog.String("error", err.Error()))
		over("The login was approved, but no token could be issued: the approver's rights may have changed. Run npm login again.")
		return
	}
	write(w, http.StatusOK, map[string]string{"token": secret})
}

// logout revokes the personal token npm authenticates with, which is also
// the one in the path: a token cannot revoke another.
func (h *handler) logout(w http.ResponseWriter, r *http.Request, escaped string) {
	s, ctx := h.s, r.Context()
	id, err := s.auth.Authenticate(r)
	var rl *auth.RateLimitedError
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		fail(w, http.StatusTooManyRequests, rl.Message("too many failed authentication attempts; retry later"))
		return
	case err != nil:
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		fail(w, http.StatusUnauthorized, "the token is not valid, so there is nothing to log out")
		return
	}
	presented, err := auth.Extract(r.Header)
	named, perr := url.PathUnescape(escaped)
	if err != nil || perr != nil || subtle.ConstantTimeCompare([]byte(presented), []byte(named)) != 1 {
		fail(w, http.StatusForbidden, "npm logout revokes only the token it authenticates with")
		return
	}
	if id.AgentRun().ID != 0 {
		// Name is that of the token that made the run, which is not revoked.
		fail(w, http.StatusForbidden, "this is the token of an agent run, which npm logout does not revoke")
		return
	}
	if id.OwnerUserID() == 0 {
		fail(w, http.StatusForbidden, "this token was not issued to a person, so npm logout does not revoke it: an administrator can, and you can remove it from your .npmrc")
		return
	}
	if _, err := s.tokens.RevokeToken(audit.WithOwner(ctx, id.Name(), id.OwnerUserID()), id.Name(), id.Name()); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "npm logout: revoke failed", slog.String("token", id.Name()), slog.String("error", err.Error()))
		fail(w, http.StatusServiceUnavailable, "the token could not be revoked: try again later")
		return
	}
	write(w, http.StatusOK, map[string]bool{"ok": true})
}

// RedactPath returns path, the path of a request, without what follows
// "/-/user/": npm puts the token of a logout and the name of a password
// login there.
func RedactPath(path string) string {
	if i := strings.Index(path, userPrefix); i >= 0 && len(path) > i+len(userPrefix) {
		return path[:i+len(userPrefix)] + "[redacted]"
	}
	return path
}

func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	format.WriteJSONError(w, status, msg)
}

func write(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}
