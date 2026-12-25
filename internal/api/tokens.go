package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// tokenJSON is a robot token as the API shows it: its grants and history,
// never its secret or digest.
type tokenJSON struct {
	Name         string   `json:"name"`
	Repositories []string `json:"repositories"`
	Scopes       []string `json:"scopes"`
	Paths        []string `json:"paths"`
	// AllowedCIDRs are the address ranges the token is accepted from (ADR
	// 0130); absent for every address.
	AllowedCIDRs []string  `json:"allowed_cidrs,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
	CreatedAt    time.Time `json:"created_at"`
	CreatedBy    string    `json:"created_by"`
	RevokedAt    time.Time `json:"revoked_at,omitzero"`
	LastUsedAt   time.Time `json:"last_used_at,omitzero"`
	// Active is whether the token authenticates now: not revoked, not
	// expired.
	Active bool `json:"active"`
	// OwnerUserID is the user a personal token belongs to (ADR 0062);
	// absent for a service token.
	OwnerUserID int64 `json:"owner_user_id,omitempty"`
	// Grants are what a token stored per repository may do (ADR 0063);
	// absent for any other. Repositories and Scopes are then all those the
	// grants name, which together say more than the token may do.
	Grants []grantJSON `json:"grants,omitempty"`
	// RotatedAt is when the token last got a new secret (ADR 0083); absent
	// for never. PreviousSecretExpiresAt is when the one before stops
	// working, while it still works.
	RotatedAt               time.Time `json:"rotated_at,omitzero"`
	PreviousSecretExpiresAt time.Time `json:"previous_secret_expires_at,omitzero"`
	// ExceedsMaxLifetime marks an active token that was given longer to live
	// than auth.max_token_lifetime allows now.
	ExceedsMaxLifetime bool `json:"exceeds_max_lifetime,omitempty"`
	// Project is the project a project's token belongs to (ADR 0156): it
	// counts in that project's repositories only. Absent for any other.
	Project string `json:"project,omitempty"`
}

// grantJSON is scopes on repositories.
type grantJSON struct {
	Repositories []string `json:"repositories"`
	// Scopes left out or null in a request is [read], as for the token.
	Scopes []string `json:"scopes"`
}

// allGranted returns the repositories and the scopes of every grant, each
// once, in order; ["*"] when a grant names it.
func allGranted(grants []meta.RobotGrant) (repositories, scopes []string) {
	rs, ss := map[string]bool{}, map[string]bool{}
	for _, g := range grants {
		for _, r := range g.Repositories {
			if !rs[r] {
				rs[r] = true
				repositories = append(repositories, r)
			}
		}
		for _, sc := range g.Scopes {
			if !ss[sc] {
				ss[sc] = true
				scopes = append(scopes, sc)
			}
		}
	}
	if rs[config.WildcardRepositories] {
		repositories = []string{config.WildcardRepositories}
	}
	return repositories, scopes
}

// toTokenJSON returns t at now; limit is auth.max_token_lifetime.
func toTokenJSON(t meta.RobotToken, now time.Time, limit config.Duration) tokenJSON {
	paths := t.Paths
	if paths == nil {
		paths = []string{}
	}
	repositories, scopes := t.Repositories, t.Scopes
	var grants []grantJSON
	if len(t.Grants) > 0 {
		repositories, scopes = allGranted(t.Grants)
		for _, g := range t.Grants {
			grants = append(grants, grantJSON{Repositories: g.Repositories, Scopes: g.Scopes})
		}
	}
	out := tokenJSON{
		Name: t.Name, Repositories: repositories, Scopes: scopes, Grants: grants, Paths: paths, AllowedCIDRs: t.AllowedCIDRs, ExpiresAt: t.ExpiresAt,
		CreatedAt: t.CreatedAt, CreatedBy: t.CreatedBy, RevokedAt: t.RevokedAt, LastUsedAt: t.LastUsedAt,
		Active: t.Active(now), OwnerUserID: t.OwnerUserID, RotatedAt: t.RotatedAt,
		ExceedsMaxLifetime: t.Active(now) && t.Outlives(limit.Std()), Project: t.Project,
	}
	if t.Overlapping(now) {
		out.PreviousSecretExpiresAt = t.PreviousExpiresAt
	}
	return out
}

// createdTokenJSON is the answer to a create or a rotation: the record and, once, the
// token itself.
type createdTokenJSON struct {
	Token string `json:"token"`
	tokenJSON
}

// tokenRequestJSON is the body of POST /api/v1/tokens.
type tokenRequestJSON struct {
	Name         string   `json:"name"`
	Repositories []string `json:"repositories"`
	// Scopes left out or null is [read], as for a configuration token; an
	// empty list is refused, as there.
	Scopes []string `json:"scopes"`
	// Grants, in place of Repositories and Scopes, say what the token may
	// do per repository (ADR 0063). Null is left out.
	Grants []grantJSON `json:"grants"`
	// Paths left out, null or empty is every path.
	Paths []string `json:"paths"`
	// AllowedCIDRs left out or null is every address; an empty list is
	// refused, as in the configuration.
	AllowedCIDRs []string `json:"allowed_cidrs"`
	// ExpiresAt is an RFC 3339 time; ExpiresIn a duration from now in the
	// configuration's syntax ("720h", "30d"), or expiresNever. At most one;
	// neither means auth.default_token_lifetime, or never without one.
	ExpiresAt string `json:"expires_at"`
	ExpiresIn string `json:"expires_in"`
}

// readTokenSpec reads and decodes a token request: JSON, unknown fields
// refused, every problem located by its field.
func readTokenSpec(w http.ResponseWriter, r *http.Request, now time.Time) (admin.TokenSpec, error) {
	b, err := readJSONBody(w, r)
	if err != nil {
		return admin.TokenSpec{}, err
	}
	var req tokenRequestJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return admin.TokenSpec{}, decodeError(err)
	}
	if dec.More() {
		return admin.TokenSpec{}, &bodyError{status: http.StatusBadRequest, msg: "the body must hold one JSON object"}
	}
	if req.Scopes == nil && req.Grants == nil {
		req.Scopes = []string{config.ScopeRead}
	}
	spec := admin.TokenSpec{Name: req.Name, Repositories: req.Repositories, Scopes: req.Scopes, Paths: req.Paths, AllowedCIDRs: req.AllowedCIDRs}
	if req.Grants != nil {
		spec.Grants = make([]meta.RobotGrant, len(req.Grants))
		for i, g := range req.Grants {
			if g.Scopes == nil {
				g.Scopes = []string{config.ScopeRead}
			}
			spec.Grants[i] = meta.RobotGrant{Repositories: g.Repositories, Scopes: g.Scopes}
		}
	}
	spec.ExpiresAt, spec.NeverExpires, err = readExpiry(req.ExpiresAt, req.ExpiresIn, now)
	return spec, err
}

// expiresNever is the expires_in of a token that shall not expire.
const expiresNever = "never"

// readExpiry reads the expires_at and expires_in of a request: when the
// token ends, or that it never does. Both are zero for a request that says
// neither.
func readExpiry(at, in string, now time.Time) (expires time.Time, never bool, _ error) {
	switch {
	case at != "" && in != "":
		return time.Time{}, false, &InvalidError{Field: "expires_in", Msg: "set expires_at or expires_in, not both"}
	case at != "":
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return time.Time{}, false, &InvalidError{Field: "expires_at", Msg: "must be an RFC 3339 time, such as \"2027-01-31T00:00:00Z\""}
		}
		return t, false, nil
	case in == expiresNever:
		return time.Time{}, true, nil
	case in != "":
		d, err := config.ParseDuration(in)
		if err != nil || d <= 0 {
			return time.Time{}, false, &InvalidError{Field: "expires_in", Msg: "must be a positive duration, such as \"720h\" or \"30d\", or \"never\""}
		}
		return now.Add(d.Std()), false, nil
	}
	return time.Time{}, false, nil
}

// rotationRequestJSON is the optional body of POST
// /api/v1/tokens/{name}/rotate.
type rotationRequestJSON struct {
	// Overlap is how long the replaced secret works on, a duration; "0"
	// ends it at once. Left out is admin.DefaultTokenOverlap.
	Overlap string `json:"overlap"`
	// ExpiresAt and ExpiresIn are as for a create; neither gives the token
	// the lifetime it had, from now.
	ExpiresAt string `json:"expires_at"`
	ExpiresIn string `json:"expires_in"`
}

// readTokenRotation reads a rotation request; no body is an empty one.
func readTokenRotation(w http.ResponseWriter, r *http.Request, now time.Time) (admin.TokenRotation, error) {
	var req rotationRequestJSON
	if r.ContentLength != 0 {
		b, err := readJSONBody(w, r)
		if err != nil {
			return admin.TokenRotation{}, err
		}
		if len(bytes.TrimSpace(b)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				return admin.TokenRotation{}, decodeError(err)
			}
			if dec.More() {
				return admin.TokenRotation{}, &bodyError{status: http.StatusBadRequest, msg: "the body must hold one JSON object"}
			}
		}
	}
	var rot admin.TokenRotation
	if req.Overlap != "" {
		d, err := config.ParseDuration(req.Overlap)
		if err != nil {
			return admin.TokenRotation{}, &InvalidError{Field: "overlap", Msg: "must be a duration, such as \"24h\", or \"0\" to end the old secret at once"}
		}
		overlap := d.Std()
		rot.Overlap = &overlap
	}
	var err error
	rot.ExpiresAt, rot.NeverExpires, err = readExpiry(req.ExpiresAt, req.ExpiresIn, now)
	return rot, err
}

// decodeError locates a JSON decoding error at its field where it can.
func decodeError(err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return &InvalidError{Field: te.Field, Msg: "must be a JSON " + te.Type.Kind().String()}
	}
	if f, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		return &InvalidError{Field: strings.Trim(f, `"`), Msg: "unknown field"}
	}
	return &bodyError{status: http.StatusBadRequest, msg: "the body is not a valid JSON token request"}
}

// AuthorizeTokens decides who creates, rotates and revokes robot tokens: an admin
// any, and with auth.repository_roles on, someone signed in with a role or
// a role binding their own (ADR 0063 section 5). It returns nil or an error
// wrapping ErrForbidden. A token never mints for its owner, or a leaked one
// could outlive its revoke.
func (s *Service) AuthorizeTokens(id session.Identity) error {
	err := Authorize(id, ActionTokens)
	if err != nil && s.OwnTokensOnly(id) {
		return nil
	}
	return err
}

// OwnTokensOnly reports whether id manages its own tokens and no others: a
// session of a user who is not an admin, with auth.repository_roles on.
func (s *Service) OwnTokensOnly(id session.Identity) bool {
	return OwnTokensOnly(s.cfg.Auth.RepositoryRoles.Enabled, id)
}

// OwnTokensOnly is Service.OwnTokensOnly; repositoryRoles is
// auth.repository_roles.enabled.
func OwnTokensOnly(repositoryRoles bool, id session.Identity) bool {
	if !repositoryRoles || id.Via != session.ViaSession || id.UserID == 0 || id.Principal == "" {
		return false
	}
	return id.Role == oidc.RoleViewer || id.Role == oidc.RoleNone && id.HasBindings()
}

func (s *Service) seesTokens(id session.Identity) (all bool, owner int64, err error) {
	return SeesTokens(s.cfg.Auth.RepositoryRoles.Enabled, id)
}

// SeesTokens says which robot tokens id may see: all of them, or those of
// the user owner. An admin sees all, and with auth.repository_roles off a
// viewer does too. With it on a viewer sees their own, and so does a
// personal token with the viewer scope, or minting one would show
// everyone's. A viewer token without an owner keeps seeing all: an admin
// issued it, and `terraform plan` reads tokens with one. repositoryRoles is
// auth.repository_roles.enabled.
func SeesTokens(repositoryRoles bool, id session.Identity) (all bool, owner int64, err error) {
	if Authorize(id, ActionTokens) == nil {
		return true, 0, nil
	}
	if OwnTokensOnly(repositoryRoles, id) {
		return false, id.UserID, nil
	}
	if err := Authorize(id, ActionRead); err != nil {
		return false, 0, err
	}
	if !repositoryRoles || id.Via == session.ViaToken && id.OwnerUserID == 0 {
		return true, 0, nil
	}
	// A session without a user owns nothing: 0, which ownsToken refuses.
	return false, id.OwnerUserID, nil
}

// MayRotateToken reports whether id may rotate t, which it may see
// (GetToken): a service token whoever may create one, itself included if it
// is an admin's, and a personal token only its owner's session. Whoever
// rotates a token holds its secret, and what a personal token does is
// recorded as its owner's doing, so not even an admin gets another
// person's; they revoke it. As for creating, a personal token does not
// rotate for its owner, or a leaked one could renew itself.
func (s *Service) MayRotateToken(id session.Identity, t meta.RobotToken) bool {
	if t.OwnerUserID == 0 {
		return Authorize(id, ActionTokens) == nil
	}
	return s.AuthorizeTokens(id) == nil && id.Via == session.ViaSession && ownsToken(id.UserID, t)
}

// ownsToken reports whether the user owner owns t. User 0 is nobody: it is
// also the owner of service tokens.
func ownsToken(owner int64, t meta.RobotToken) bool { return owner != 0 && t.OwnerUserID == owner }

func (h *Handler) tokenJSON(t meta.RobotToken, now time.Time) tokenJSON {
	return toTokenJSON(t, now, h.svc.cfg.Auth.MaxTokenLifetime)
}

func (h *Handler) listTokens(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ts, err := h.svc.ListTokens(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	now := time.Now()
	out := struct {
		Tokens []tokenJSON `json:"tokens"`
	}{Tokens: make([]tokenJSON, 0, len(ts))}
	for _, t := range ts {
		out.Tokens = append(out.Tokens, h.tokenJSON(t, now))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) getToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	t, err := h.svc.GetToken(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, h.tokenJSON(t, time.Now()))
}

// createToken authorizes before reading the body, as createRepository,
// and answers 201 with the token, which is never shown again.
func (h *Handler) createToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := h.svc.AuthorizeTokens(id); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readTokenSpec(w, r, time.Now())
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	ct, err := h.svc.CreateToken(r.Context(), id, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"tokens/"+url.PathEscape(ct.Token.Name))
	writeJSON(w, http.StatusCreated, createdTokenJSON{Token: ct.Secret, tokenJSON: h.tokenJSON(ct.Token, time.Now())})
}

// rotateToken gives a token a new secret and answers 200 with its record and
// that secret, which is never shown again.
func (h *Handler) rotateToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := h.svc.AuthorizeTokens(id); err != nil {
		h.fail(w, r, err)
		return
	}
	rot, err := readTokenRotation(w, r, time.Now())
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	ct, err := h.svc.RotateToken(r.Context(), id, r.PathValue("name"), rot)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, createdTokenJSON{Token: ct.Secret, tokenJSON: h.tokenJSON(ct.Token, time.Now())})
}

// revokeToken revokes a token and answers 200 with its record, also when
// it was already revoked.
func (h *Handler) revokeToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	t, err := h.svc.RevokeToken(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, h.tokenJSON(t, time.Now()))
}
