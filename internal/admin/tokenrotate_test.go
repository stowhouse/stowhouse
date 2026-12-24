package admin

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const day = 24 * time.Hour

// newRotateEnv is newUserEnv with a clock at *now and auth configured by
// adjust.
func newRotateEnv(t *testing.T, now *time.Time, adjust func(*config.Auth)) *tokenEnv {
	t.Helper()
	e := newTokenEnv(t)
	cfg, err := config.Parse(strings.NewReader(tokenBase))
	if err != nil {
		t.Fatal(err)
	}
	if adjust != nil {
		adjust(&cfg.Auth)
	}
	e.svc, err = New(Options{Config: cfg, Tokens: e.store, TokenAuthority: e.auth, Audit: e.audit, Users: e.store.Store,
		Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *tokenEnv) mint(t *testing.T, name string, owner int64, expires time.Time) CreatedToken {
	t.Helper()
	ct, err := e.svc.CreateToken(t.Context(), "alice", TokenSpec{Name: name, Repositories: []string{"npm"}, Scopes: []string{"read"}, Paths: []string{"@acme/*"},
		OwnerUserID: owner, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func over(d time.Duration) *time.Duration { return &d }

func TestRotateToken(t *testing.T) {
	now := tokenNow
	e := newRotateEnv(t, &now, nil)
	ctx := t.Context()
	first := e.mint(t, "ci", 0, now.Add(30*day))
	now = now.Add(10 * day)
	e.auth.applied = 0

	ct, err := e.svc.RotateToken(ctx, "bob", "ci", TokenRotation{})
	if err != nil {
		t.Fatal(err)
	}
	if ct.Secret == first.Secret || !strings.HasPrefix(ct.Secret, auth.TokenPrefix) || ct.Token.SHA256 != auth.Hash(ct.Secret) || ct.Token.PreviousSHA256 != first.Token.SHA256 {
		t.Errorf("rotated = %+v", ct.Token)
	}
	// The same rights, creator and lifetime; the expiry restarts.
	if tok := ct.Token; !slices.Equal(tok.Scopes, first.Token.Scopes) || !slices.Equal(tok.Repositories, first.Token.Repositories) || !slices.Equal(tok.Paths, first.Token.Paths) ||
		tok.CreatedBy != "alice" || !tok.ExpiresAt.Equal(now.Add(30*day)) || !tok.PreviousExpiresAt.Equal(now.Add(DefaultTokenOverlap)) {
		t.Errorf("rotated = %+v", tok)
	}
	if e.auth.applied != 1 || len(e.auth.forgotten) != 0 {
		t.Errorf("authority %+v", e.auth)
	}
	last := e.audit.events[len(e.audit.events)-1]
	if last.Action != meta.ActionTokenRotate || e.audit.actors[1] != "bob" || last.Coordinates.Name != "ci" ||
		!strings.Contains(last.Reason, "previous_secret_expires_at=2026-12-05T12:00:00Z") || !strings.Contains(last.Reason, "scopes=read") {
		t.Errorf("audit %+v by %v", last, e.audit.actors)
	}

	// While both work a third would end the first early: refused, but for
	// an overlap of 0, which ends both.
	if _, err := e.svc.RotateToken(ctx, "bob", "ci", TokenRotation{Overlap: over(time.Hour)}); !errors.Is(err, ErrTokenOverlap) || !errors.Is(err, ErrConflict) {
		t.Errorf("in the overlap: %v", err)
	}
	third, err := e.svc.RotateToken(ctx, "bob", "ci", TokenRotation{Overlap: over(0)})
	if err != nil || third.Token.PreviousAccepted() {
		t.Fatalf("with an overlap of 0: %+v, %v", third.Token, err)
	}
	if want := []string{ct.Token.SHA256, first.Token.SHA256}; !slices.Equal(e.auth.forgotten, want) {
		t.Errorf("forgot %v, want both earlier digests", e.auth.forgotten)
	}
	if last := e.audit.events[len(e.audit.events)-1]; !strings.Contains(last.Reason, "previous_secret=ended") {
		t.Errorf("audit %+v", last)
	}
	for _, ev := range e.audit.events {
		for _, c := range []CreatedToken{first, ct, third} {
			if strings.Contains(ev.Reason, c.Secret) || strings.Contains(ev.Reason, c.Token.SHA256) {
				t.Errorf("audit has a secret or digest: %q", ev.Reason)
			}
		}
	}
	// That one is over at once, so the next is an ordinary one.
	now = now.Add(time.Minute)
	fourth, err := e.svc.RotateToken(ctx, "bob", "ci", TokenRotation{Overlap: over(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}

	// A revoke forgets both secrets.
	e.auth.forgotten = nil
	if _, err := e.svc.RevokeToken(ctx, "bob", "ci"); err != nil {
		t.Fatal(err)
	}
	if want := []string{fourth.Token.SHA256, third.Token.SHA256}; !slices.Equal(e.auth.forgotten, want) {
		t.Errorf("revoke forgot %v, want %v", e.auth.forgotten, want)
	}
	if _, err := e.svc.RotateToken(ctx, "bob", "ci", TokenRotation{}); !errors.Is(err, ErrTokenEnded) || !errors.Is(err, ErrConflict) {
		t.Errorf("revoked: %v", err)
	}
	if _, err := e.svc.RotateToken(ctx, "bob", "nope", TokenRotation{}); !errors.Is(err, ErrTokenNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := e.svc.RotateToken(ctx, "", "ci", TokenRotation{}); err == nil {
		t.Error("rotated without an actor")
	}
}

// TestRotateTokenExpiry: what a rotation makes of the expiry, and that the
// replaced secret never outlives the token's old or new one.
func TestRotateTokenExpiry(t *testing.T) {
	limit := func(d time.Duration) func(*config.Auth) {
		return func(a *config.Auth) { a.MaxTokenLifetime = config.Duration(d) }
	}
	for _, tt := range []struct {
		name     string
		had      time.Duration // lifetime at creation, 0 never
		max      time.Duration // set after the creation
		after    time.Duration
		r        TokenRotation
		want     time.Duration // from the rotation, 0 never
		overlap  time.Duration
		badField string
	}{
		{name: "never stays never", after: day, overlap: day},
		{name: "never is capped", after: day, max: 90 * day, want: 90 * day, overlap: day},
		{name: "longer is capped", had: 365 * day, after: day, max: 90 * day, want: 90 * day, overlap: day},
		{name: "shorter stays", had: 30 * day, after: 29 * day, max: 90 * day, want: 30 * day, overlap: day},
		{name: "old secret keeps its expiry", had: 30 * day, after: 30*day - time.Hour, want: 30 * day, overlap: time.Hour},
		{name: "old secret ends with a shorter new expiry", after: day, r: TokenRotation{Overlap: over(7 * day), ExpiresAt: tokenNow.Add(3 * day)}, want: 2 * day, overlap: 2 * day},
		{name: "asked never", had: 30 * day, r: TokenRotation{NeverExpires: true}, overlap: day},
		{name: "asked never under a maximum", had: 30 * day, max: 90 * day, r: TokenRotation{NeverExpires: true}, badField: "expires_at"},
		{name: "asked the maximum", max: 90 * day, r: TokenRotation{ExpiresAt: tokenNow.Add(90 * day)}, want: 90 * day, overlap: day},
		{name: "asked more", max: 90 * day, r: TokenRotation{ExpiresAt: tokenNow.Add(90*day + 1)}, badField: "expires_at"},
		{name: "asked the past", after: day, r: TokenRotation{ExpiresAt: tokenNow}, badField: "expires_at"},
		{name: "asked both", r: TokenRotation{NeverExpires: true, ExpiresAt: tokenNow.Add(day)}, badField: "expires_at"},
		{name: "overlap below 0", r: TokenRotation{Overlap: over(-1)}, badField: "overlap"},
		{name: "overlap above the limit", r: TokenRotation{Overlap: over(MaxTokenOverlap + 1)}, badField: "overlap"},
		{name: "overlap at the limit", r: TokenRotation{Overlap: over(MaxTokenOverlap)}, overlap: MaxTokenOverlap},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := tokenNow
			e := newRotateEnv(t, &now, nil)
			var expires time.Time
			if tt.had > 0 {
				expires = now.Add(tt.had)
			}
			made := e.mint(t, "ci", 0, expires)
			limit(tt.max)(&e.svc.cfg.Auth)
			now = now.Add(tt.after)
			ct, err := e.svc.RotateToken(t.Context(), "bob", "ci", tt.r)
			if tt.badField != "" {
				var fe *config.FieldError
				if !errors.As(err, &fe) || fe.Path != tt.badField {
					t.Fatalf("%v, want a field error on %s", err, tt.badField)
				}
				if tok, err := e.store.GetRobotToken(t.Context(), "ci"); err != nil || tok.SHA256 != made.Token.SHA256 {
					t.Errorf("a refused rotation changed the token: %+v, %v", tok, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == 0 && !ct.Token.ExpiresAt.IsZero() || tt.want > 0 && !ct.Token.ExpiresAt.Equal(now.Add(tt.want)) {
				t.Errorf("expires %v, want %v from %v", ct.Token.ExpiresAt, tt.want, now)
			}
			if !ct.Token.PreviousExpiresAt.Equal(now.Add(tt.overlap)) {
				t.Errorf("replaced secret ends %v, want %v from %v", ct.Token.PreviousExpiresAt, tt.overlap, now)
			}
		})
	}

	// An expired token stays expired.
	now := tokenNow
	e := newRotateEnv(t, &now, nil)
	e.mint(t, "ci", 0, now.Add(time.Hour))
	now = now.Add(time.Hour)
	if _, err := e.svc.RotateToken(t.Context(), "bob", "ci", TokenRotation{}); !errors.Is(err, ErrTokenEnded) {
		t.Errorf("expired: %v", err)
	}
}

func TestCreateTokenLifetime(t *testing.T) {
	for _, tt := range []struct {
		name     string
		max, def time.Duration
		spec     TokenSpec
		want     time.Duration
		refused  bool
	}{
		{name: "nothing configured"},
		{name: "default", def: 30 * day, want: 30 * day},
		{name: "never in spite of a default", def: 30 * day, spec: TokenSpec{NeverExpires: true}},
		{name: "longer than the default", def: 30 * day, spec: TokenSpec{ExpiresAt: tokenNow.Add(60 * day)}, want: 60 * day},
		{name: "maximum stands in for a default", max: 90 * day, want: 90 * day},
		{name: "both", max: 90 * day, def: 30 * day, want: 30 * day},
		{name: "at the maximum", max: 90 * day, spec: TokenSpec{ExpiresAt: tokenNow.Add(90 * day)}, want: 90 * day},
		{name: "over the maximum", max: 90 * day, spec: TokenSpec{ExpiresAt: tokenNow.Add(90*day + time.Second)}, refused: true},
		{name: "never under a maximum", max: 90 * day, spec: TokenSpec{NeverExpires: true}, refused: true},
	} {
		now := tokenNow
		e := newRotateEnv(t, &now, func(a *config.Auth) {
			a.MaxTokenLifetime, a.DefaultTokenLifetime = config.Duration(tt.max), config.Duration(tt.def)
		})
		tt.spec.Name, tt.spec.Repositories, tt.spec.Scopes = "ci", []string{"*"}, []string{"admin"}
		ct, err := e.svc.CreateToken(t.Context(), "alice", tt.spec)
		var fe *config.FieldError
		switch {
		case tt.refused:
			if !errors.As(err, &fe) || fe.Path != "expires_at" || !strings.Contains(fe.Msg, "auth.max_token_lifetime") {
				t.Errorf("%s: %v, want it refused at expires_at", tt.name, err)
			}
		case err != nil:
			t.Errorf("%s: %v", tt.name, err)
		case tt.want == 0 && !ct.Token.ExpiresAt.IsZero(), tt.want > 0 && !ct.Token.ExpiresAt.Equal(now.Add(tt.want)):
			t.Errorf("%s: expires %v", tt.name, ct.Token.ExpiresAt)
		}
	}
}

func TestRotatePersonalToken(t *testing.T) {
	now := tokenNow
	e := newRotateEnv(t, &now, nil)
	ctx := t.Context()
	vic := e.addUser(t, "vic", meta.UserRoleViewer)
	e.addUser(t, "root", meta.UserRoleAdmin)
	e.mint(t, "vic-ci", vic, time.Time{})
	// A session from when they had less gets nothing that may do more.
	if _, err := e.svc.RotateToken(ctx, "vic", "vic-ci", TokenRotation{CallerRole: meta.UserRoleNone}); !errors.Is(err, ErrRoleRaised) {
		t.Errorf("a session below the owner's role: %v", err)
	}
	// One from when they had more may: the token follows the role they have.
	ct, err := e.svc.RotateToken(ctx, "vic", "vic-ci", TokenRotation{CallerRole: meta.UserRoleAdmin})
	if err != nil || ct.Token.OwnerUserID != vic {
		t.Fatalf("rotate = %+v, %v", ct.Token, err)
	}
	e.auth.forgotten = nil
	if d, err := e.svc.DisableUser(ctx, "root", vic, true); err != nil || len(d.Revoked) != 1 {
		t.Fatalf("disable = %+v, %v", d, err)
	}
	if want := []string{ct.Token.SHA256, ct.Token.PreviousSHA256}; !slices.Equal(e.auth.forgotten, want) {
		t.Errorf("disabling the owner forgot %v, want %v", e.auth.forgotten, want)
	}
	uma := e.addUser(t, "uma", meta.UserRoleViewer)
	e.mint(t, "uma-ci", uma, time.Time{})
	if _, err := e.svc.DisableUser(ctx, "root", uma, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RotateToken(ctx, "uma", "uma-ci", TokenRotation{}); !errors.Is(err, ErrOwnerDisabled) {
		t.Errorf("a disabled owner's: %v", err)
	}
}

// TestRotateTokenConcurrently: of many rotations at once one succeeds, and
// its secret is the token's.
func TestRotateTokenConcurrently(t *testing.T) {
	now := tokenNow
	e := newRotateEnv(t, &now, nil)
	e.auth, e.audit = nil, nil
	var err error
	if e.svc, err = New(Options{Config: e.svc.cfg, Tokens: e.store, Now: func() time.Time { return tokenNow }}); err != nil {
		t.Fatal(err)
	}
	first := e.mint(t, "ci", 0, time.Time{})
	var (
		mu  sync.Mutex
		won []CreatedToken
		wg  sync.WaitGroup
	)
	for range 16 {
		wg.Go(func() {
			ct, err := e.svc.RotateToken(t.Context(), "bob", "ci", TokenRotation{Overlap: over(time.Hour)})
			switch {
			case err == nil:
				mu.Lock()
				won = append(won, ct)
				mu.Unlock()
			case !errors.Is(err, ErrConflict):
				t.Errorf("a loser got %v", err)
			}
		})
	}
	wg.Wait()
	tok, err := e.store.GetRobotToken(t.Context(), "ci")
	if err != nil || len(won) != 1 || tok.SHA256 != auth.Hash(won[0].Secret) || tok.PreviousSHA256 != first.Token.SHA256 {
		t.Errorf("%d rotations won; token %+v, %v", len(won), tok, err)
	}
	// A form of before that rotation no longer holds.
	if _, err := e.svc.RotateToken(t.Context(), "bob", "ci", TokenRotation{Overlap: over(0), LastRotatedAt: &time.Time{}}); !errors.Is(err, ErrTokenChanged) {
		t.Errorf("a form from before: %v", err)
	}
	if _, err := e.svc.RotateToken(t.Context(), "bob", "ci", TokenRotation{Overlap: over(0), LastRotatedAt: &tok.RotatedAt}); err != nil {
		t.Errorf("a form from after: %v", err)
	}
}

func TestRotateTokenOfFileName(t *testing.T) {
	now := tokenNow
	e := newRotateEnv(t, &now, nil)
	e.mint(t, "ci", 0, time.Time{})
	e.auth.fileNames = append(e.auth.fileNames, "ci")
	var fe *config.FieldError
	if _, err := e.svc.RotateToken(t.Context(), "bob", "ci", TokenRotation{}); !errors.As(err, &fe) || fe.Path != "name" {
		t.Errorf("a configuration token's name: %v", err)
	}
}
