// Package npmlogin is `npm login` and `npm logout` (ADR 0069).
//
// npm has two ways to log in. With --auth-type=legacy it asks for a
// password and sends it to the registry; stowhouse refuses that. With
// --auth-type=web, the default since npm 9, it
//
//  1. sends POST /-/v1/login and gets a loginUrl and a doneUrl,
//  2. shows the person the loginUrl, a page of the web UI, where someone
//     signed in approves the login or denies it, and
//  3. asks the doneUrl until it answers with a token.
//
// The token is a personal token of the person who approved (ADR 0062),
// minted through the same call as the tokens page, for the one repository.
//
// Invariants:
//   - The loginUrl and the doneUrl carry independent random values, stored
//     only as hashes. Who sees the loginUrl (a terminal, a chat, a browser
//     history) cannot collect the token, and the doneUrl cannot approve.
//   - A login is approved at most once and collected at most once, within
//     LoginTTL. The token is minted when it is collected, so its secret is
//     in no store and in no log.
//   - npm falls back to asking for a password when a login request gets any
//     4xx or a 500. No answer here is one of those: a login that cannot go
//     on answers 501 or 503, and a poll answers 200 without a token.
//   - The Authorization header of a login is not read: npm sends the old
//     token of its configuration along, which may well be expired.
package npmlogin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

const (
	// ApprovalPath is the page of the web UI where a login is approved.
	ApprovalPath = "/ui/npm-login"
	// LoginTTL is how long a login waits for approval and collection.
	LoginTTL = 10 * time.Minute
	// TokenTTL is how long a token of a login works, unless the
	// configuration says otherwise (TokenLifetime): what the web UI's token
	// form suggests.
	TokenTTL = 90 * 24 * time.Hour

	// Every start writes a row before anyone has authenticated, so starts
	// are limited per client and overall, as sign-in starts are.
	startBurst        = auth.DefaultFailureBurst
	startRefill       = auth.DefaultFailureRefill
	startGlobalBurst  = 1000
	startGlobalRefill = 100 * time.Millisecond
	globalKey         = "0.0.0.0"
	// npm polls every pollSeconds; many people may share an address.
	pollSeconds = "2"
	pollBurst   = 300
	pollRefill  = 100 * time.Millisecond

	maxUserAgent = 256
)

// ErrGone is a login that does not wait for approval: it never existed,
// expired, or was approved or denied already.
var ErrGone = errors.New("npm login: not waiting for approval")

// TokenLifetime is how long a token of a login works: nobody chooses it, so
// auth.default_token_lifetime stands in for TokenTTL, and
// auth.max_token_lifetime caps both.
func TokenLifetime(a config.Auth) time.Duration { return a.TokenLifetime(TokenTTL) }

// Tokens is the part of admin.Service a login needs.
type Tokens interface {
	CheckToken(ctx context.Context, spec admin.TokenSpec) error
	CreateToken(ctx context.Context, actor string, spec admin.TokenSpec) (admin.CreatedToken, error)
	RevokeToken(ctx context.Context, actor, name string) (meta.RobotToken, error)
}

// Store is the part of meta.Store a login needs.
type Store interface {
	meta.NPMLogins
	GetUser(ctx context.Context, id int64) (meta.User, error)
}

// Options configure New. All but Logger and Now are required.
type Options struct {
	Config *config.Config
	Store  Store
	Tokens Tokens
	Auth   *auth.Authenticator
	// Repository returns the repository served under a name now.
	Repository func(name string) (config.Repository, bool)
	Logger     *slog.Logger
	Now        func() time.Time
}

// Service is npm login for every npm repository of a node.
type Service struct {
	cfg         *config.Config
	store       Store
	tokens      Tokens
	auth        *auth.Authenticator
	repository  func(name string) (config.Repository, bool)
	log         *slog.Logger
	now         func() time.Time
	trusted     []netip.Prefix
	startClient *auth.ClientLimiter
	startGlobal *auth.ClientLimiter
	pollClient  *auth.ClientLimiter
}

// New returns a Service.
func New(o Options) (*Service, error) {
	if o.Config == nil || o.Store == nil || o.Tokens == nil || o.Auth == nil || o.Repository == nil {
		return nil, errors.New("npmlogin: Config, Store, Tokens, Auth and Repository are required")
	}
	s := &Service{cfg: o.Config, store: o.Store, tokens: o.Tokens, auth: o.Auth, repository: o.Repository, log: o.Logger, now: o.Now,
		trusted: o.Config.Server.TrustedProxyPrefixes()}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.startClient = auth.NewClientLimiter(startBurst, startRefill, auth.DefaultMaxClients, s.now)
	s.startGlobal = auth.NewClientLimiter(startGlobalBurst, startGlobalRefill, 1, s.now)
	s.pollClient = auth.NewClientLimiter(pollBurst, pollRefill, auth.DefaultMaxClients, s.now)
	return s, nil
}

// Pending is a login as the person who decides about it sees it.
type Pending struct {
	Repository string
	// ClientIP and UserAgent are of the request that started it.
	ClientIP, UserAgent  string
	CreatedAt, ExpiresAt time.Time
	// PublishTo is the repository the token may publish to if the caller
	// says so: the login's own or, for a group, its writable member. Empty
	// when there is none or the caller may not publish there.
	PublishTo string
}

// Pending returns the login of id, the value in its loginUrl, for the
// caller, or ErrGone.
func (s *Service) Pending(ctx context.Context, caller session.Identity, id string) (Pending, error) {
	l, err := s.store.GetNPMLogin(ctx, hash(id), s.now())
	if err != nil {
		return Pending{}, gone(err)
	}
	p := Pending{Repository: l.Repository, ClientIP: l.ClientIP, UserAgent: l.UserAgent, CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt}
	repo, ok := s.repository(l.Repository)
	if !ok {
		return Pending{}, ErrGone
	}
	rights := auth.NewOwnerRights(string(caller.Role), caller.RepositoryRoles)
	if to := publishTo(repo); to != "" && rights.Holds(to, config.ScopeWrite) {
		p.PublishTo = to
	}
	return p, nil
}

// Approve approves the login of id as the caller, whose session it must be:
// the token will be theirs. The caller must have passed
// api.Service.AuthorizeTokens. It returns the error minting would give now,
// or ErrGone. clientIP is the approver's, for the log.
func (s *Service) Approve(ctx context.Context, caller session.Identity, id string, publish bool, clientIP string) error {
	if caller.Via != session.ViaSession || caller.UserID == 0 {
		return errors.New("npm login: only a signed-in user can approve")
	}
	now := s.now()
	l, err := s.store.GetNPMLogin(ctx, hash(id), now)
	if err != nil {
		return gone(err)
	}
	a := meta.NPMLoginApproval{UserID: caller.UserID, Principal: caller.Principal, Role: string(caller.Role), Publish: publish}
	l.Approval = a
	spec, err := s.spec(l, a.Role)
	if err != nil {
		return err
	}
	if err := s.tokens.CheckToken(ctx, spec); err != nil {
		return err
	}
	if err := s.store.ApproveNPMLogin(ctx, l.IDHash, a, now); err != nil {
		return gone(err)
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "npm login: approved", slog.String("repo", l.Repository), slog.String("principal", a.Principal),
		slog.Bool("publish", publish), slog.String("client_ip", clientIP), slog.String("requested_from", l.ClientIP))
	return nil
}

// Deny ends the login of id, if it waits.
func (s *Service) Deny(ctx context.Context, caller session.Identity, id string) error {
	if err := s.store.DenyNPMLogin(ctx, hash(id)); err != nil {
		return err
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "npm login: denied", slog.String("principal", caller.Principal))
	return nil
}

// mint creates the token of the approved login l and returns its secret.
// The approver's rights are those of now: a role lost since the approval
// counts.
func (s *Service) mint(ctx context.Context, l meta.NPMLogin) (string, error) {
	a := l.Approval
	u, err := s.store.GetUser(ctx, a.UserID)
	if err != nil {
		return "", err
	}
	role := meta.LesserUserRole(u.Role, a.Role)
	if !s.cfg.Auth.RepositoryRoles.Enabled && role != meta.UserRoleAdmin {
		// As api.Service.AuthorizeTokens: without per-repository roles only
		// admins have tokens.
		return "", errors.New("npm login: the approver is not an admin any more")
	}
	spec, err := s.spec(l, role)
	if err != nil {
		return "", err
	}
	ct, err := s.tokens.CreateToken(ctx, a.Principal, spec)
	if err != nil {
		return "", err
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "npm login: token issued", slog.String("repo", l.Repository),
		slog.String("principal", a.Principal), slog.String("token", ct.Token.Name))
	return ct.Secret, nil
}

// spec is the token of the approved login l: read on the repository and,
// with Publish, also write where a publish through it goes. It can never
// delete or administer.
func (s *Service) spec(l meta.NPMLogin, role string) (admin.TokenSpec, error) {
	repo, ok := s.repository(l.Repository)
	if !ok {
		return admin.TokenSpec{}, ErrGone
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return admin.TokenSpec{}, fmt.Errorf("npm login: random: %w", err)
	}
	spec := admin.TokenSpec{Name: "npm-login-" + hex.EncodeToString(b), ExpiresAt: s.now().Add(TokenLifetime(s.cfg.Auth)),
		OwnerUserID: l.Approval.UserID, OwnerRole: role}
	repos, scopes := []string{l.Repository}, []string{config.ScopeRead}
	to := ""
	if l.Approval.Publish {
		if to = publishTo(repo); to == "" {
			return admin.TokenSpec{}, &config.FieldError{Path: "publish", Msg: "nothing can be published through this repository"}
		}
		scopes = append(scopes, config.ScopeWrite)
	}
	if !s.cfg.Auth.RepositoryRoles.Enabled {
		if to != "" && to != l.Repository {
			repos = append(repos, to)
		}
		spec.Repositories, spec.Scopes = repos, scopes
		return spec, nil
	}
	if to != "" && to != l.Repository {
		spec.Grants = []meta.RobotGrant{{Repositories: repos, Scopes: []string{config.ScopeRead}}, {Repositories: []string{to}, Scopes: scopes}}
	} else {
		spec.Grants = []meta.RobotGrant{{Repositories: repos, Scopes: scopes}}
	}
	return spec, nil
}

// publishTo is the hosted repository a publish through repo goes to, or "".
func publishTo(repo config.Repository) string {
	switch {
	case repo.Type == config.TypeHosted:
		return repo.Name
	case repo.Group != nil:
		return repo.Group.WritableMember
	}
	return ""
}

func gone(err error) error {
	if errors.Is(err, meta.ErrNotFound) {
		return ErrGone
	}
	return err
}

func hash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// printable is s, a header a stranger sent, as a page and a log can show
// it.
func printable(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > maxUserAgent {
		s = strings.ToValidUTF8(s[:maxUserAgent], "")
	}
	return s
}

// base is server.base_url without a trailing slash.
func (s *Service) base() string { return strings.TrimSuffix(s.cfg.Server.BaseURL, "/") }

// available reports whether anyone could approve a login: people sign in
// to the web UI only.
func (s *Service) available() bool { return s.cfg.UI.Enabled && s.base() != "" }
