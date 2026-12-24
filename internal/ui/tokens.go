package ui

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The token pages list the runtime robot tokens (ADR 0020), show one, and
// let an admin, and with auth.repository_roles on everyone else for their
// own (ADR 0063), create, rotate and revoke them through the same Service calls as
// the API, which validate, store, apply and audit. They never show a
// token's digest, and its secret only once: in the answer to the create
// or rotate form's POST, rendered directly rather than after a redirect, so the
// secret is never in a URL, a later page or a server-side store. Every UI
// response is no-store, and posting the form again is refused because a
// token name is never reused, and a rotate form holds for one rotation, so a
// reload cannot show it twice or mint a second token. A robot token's grants
// cannot change: the API has no update, so one revokes it and creates
// another.
//
// A token's pages live under /ui/tokens/<name>; the new-token form is
// /ui/robots/new so that no fixed segment under /ui/tokens/ shadows a
// token name.

// Token states, as the pages show them.
const (
	tokenActive  = "active"
	tokenRevoked = "revoked"
	tokenExpired = "expired"
)

// tokenScopes are the scopes the form offers, in the order it shows them.
var tokenScopes = []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete, config.ScopeViewer, config.ScopeAdmin}

// tokenFields are the token form's field names, which are also the keys
// of its errors.
var tokenFields = []string{"name", "repositories", "scopes", "grants", "paths", "allowed_cidrs", "expires"}

// tokenRow is a robot token with its state at the time of the page.
type tokenRow struct {
	meta.RobotToken
	State string
	// Owner is the user a personal token belongs to (ADR 0062), or nil for
	// a service token and for a caller who may not see users.
	Owner *userRow
	// Mine is whether it is the caller's own, for one who sees no others.
	Mine bool
	// Overlapping is whether the secret of before the last rotation still
	// works (ADR 0083), until PreviousExpiresAt.
	Overlapping bool
	// OverMax is whether it is active and was given longer to live than
	// auth.max_token_lifetime allows now.
	OverMax bool
}

func newTokenRow(t meta.RobotToken, now time.Time) tokenRow {
	switch {
	case !t.RevokedAt.IsZero():
		return tokenRow{RobotToken: t, State: tokenRevoked}
	case !t.Active(now):
		return tokenRow{RobotToken: t, State: tokenExpired}
	}
	return tokenRow{RobotToken: t, State: tokenActive, Overlapping: t.Overlapping(now)}
}

// tokenPath returns the path of a token's page.
func tokenPath(name string) string { return TokensPath + "/" + url.PathEscape(name) }

// tokenForbidden answers an attempt at a token form by someone who may not
// create or revoke tokens.
func (h *Handler) tokenForbidden(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if err := h.svc.AuthorizeTokens(id); err != nil {
		h.fail(w, r, id, err)
		return true
	}
	return false
}

// tokenAccess is what the token pages let the caller do.
type tokenAccess struct {
	// CanManage is whether they create tokens and revoke those they see.
	CanManage bool
	// Own is whether those are their own only.
	Own bool
	// CanAudit is whether they may open the audit log.
	CanAudit bool
}

func (h *Handler) tokenAccess(id session.Identity) tokenAccess {
	return tokenAccess{CanManage: h.svc.AuthorizeTokens(id) == nil, Own: h.svc.OwnTokensOnly(id),
		CanAudit: api.Authorize(id, api.ActionRead) == nil}
}

type tokensPage struct {
	Tokens []tokenRow
	tokenAccess
	// Poll is how soon every replica follows a create or revoke.
	Poll time.Duration
}

func (h *Handler) tokens(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ts, err := h.svc.ListTokens(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	rows, err := h.tokenRows(r.Context(), id, ts)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := tokensPage{Tokens: rows, tokenAccess: h.tokenAccess(id), Poll: h.cfg.RuntimeRepositories.PollInterval.Std()}
	h.render(w, r, http.StatusOK, "tokens.html", view{Title: "Tokens", Nav: "tokens", ID: id, Page: p})
}

type tokenPage struct {
	Token tokenRow
	Poll  time.Duration
	// CanRotate is whether the caller may rotate this token, and MaxLifetime
	// auth.max_token_lifetime.
	CanRotate   bool
	MaxLifetime time.Duration
	tokenAccess
}

func (h *Handler) token(w http.ResponseWriter, r *http.Request, id session.Identity) {
	t, err := h.svc.GetToken(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	rows, err := h.tokenRows(r.Context(), id, []meta.RobotToken{t})
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	row := rows[0]
	v := view{Title: t.Name, Nav: "tokens", ID: id,
		Page: tokenPage{Token: row, tokenAccess: h.tokenAccess(id), Poll: h.cfg.RuntimeRepositories.PollInterval.Std(),
			CanRotate: row.State == tokenActive && h.svc.MayRotateToken(id, t), MaxLifetime: h.cfg.Auth.MaxTokenLifetime.Std()}}
	// The notice follows the token's state, not the link alone, so a
	// crafted link cannot make a live token look revoked.
	if r.URL.Query().Get("done") == "revoked" && row.State == tokenRevoked {
		v.Notice = "Token revoked. This replica refuses it now; every other replica within " +
			shortDuration(h.cfg.RuntimeRepositories.PollInterval.Std()) + "."
	}
	h.render(w, r, http.StatusOK, "token.html", v)
}

// tokenForm is the new-token form as submitted, every value as typed.
type tokenForm struct {
	Name string
	// Repositories and Paths are lists separated by commas, spaces or
	// line breaks (paths: spaces or line breaks).
	Repositories, Paths string
	Scopes              []string
	// AllowedCIDRs is a list as Repositories is.
	AllowedCIDRs string
	// Expires is blank for what the configuration says, "never", a duration
	// from now ("30d") or a time: a date (midnight UTC) or RFC 3339.
	Expires string
	// Grants are the boxes checked in the form of someone who is not an
	// admin, which has them in place of Repositories and Scopes: each
	// "repository:scope" (grantChoices).
	Grants []string
}

func readTokenForm(v url.Values) tokenForm {
	return tokenForm{Name: strings.TrimSpace(v.Get("name")), Repositories: v.Get("repositories"), Paths: v.Get("paths"),
		Scopes: v["scopes"], AllowedCIDRs: v.Get("allowed_cidrs"), Expires: strings.TrimSpace(v.Get("expires")), Grants: v["grant"]}
}

// splitList splits s at any of seps and at line breaks, dropping empty
// entries.
func splitList(s, seps string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || strings.ContainsRune(seps, r) })
}

// spec builds the token the form describes. An expiry that does not
// parse is a field error; everything else is left to the service, which
// validates the token as the file's tokens are validated.
func (f tokenForm) spec(now time.Time) (admin.TokenSpec, map[string]string) {
	errs := map[string]string{}
	s := admin.TokenSpec{Name: f.Name, Repositories: splitList(f.Repositories, ", \t"), Scopes: slices.Clone(f.Scopes),
		Paths: splitList(f.Paths, " \t")}
	if cidrs := splitList(f.AllowedCIDRs, ", \t"); len(cidrs) > 0 {
		s.AllowedCIDRs = cidrs
	}
	var msg string
	if s.ExpiresAt, s.NeverExpires, msg = parseExpires(f.Expires, now); msg != "" {
		errs["expires"] = msg
	}
	return s, errs
}

// parseExpires reads the expiry field of a token form: when the token ends
// or that it never does, both zero for a blank one, or what is wrong.
func parseExpires(v string, now time.Time) (at time.Time, never bool, problem string) {
	switch v {
	case "":
		return time.Time{}, false, ""
	case "never":
		return time.Time{}, true, ""
	}
	if d, err := config.ParseDuration(v); err == nil {
		if d <= 0 {
			return time.Time{}, false, "must be a positive duration"
		}
		return now.Add(d.Std()), false, ""
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, false, ""
		}
	}
	return time.Time{}, false, "must be a duration such as 30d or 720h, a date such as 2027-01-31, an RFC 3339 time, or never"
}

// tokenFormErrors spreads a create's error over the token form: each
// validation problem next to its field, a taken name next to the name,
// the rest in general.
func tokenFormErrors(err error) (fields map[string]string, general []string) {
	fields = map[string]string{}
	add := func(k, msg string) {
		if fields[k] != "" {
			fields[k] += "; " + msg
			return
		}
		fields[k] = msg
	}
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		p := api.Status(err)
		if slices.Contains(tokenFields, p.Field) {
			add(p.Field, p.Message)
			return fields, nil
		}
		return fields, []string{p.Message}
	}
	for _, fe := range fes {
		k := indexSuffix.ReplaceAllString(fe.Path, "")
		if k == "expires_at" {
			k = "expires"
		}
		if strings.HasPrefix(k, "grants[") {
			k = "grants"
		}
		if !slices.Contains(tokenFields, k) {
			general = append(general, fe.Path+": "+fe.Msg)
			continue
		}
		add(k, fe.Msg)
	}
	return fields, general
}

// tokenFormPage is the data of tokenform.html.
type tokenFormPage struct {
	Form   tokenForm
	Scopes []scopeChoice
	// Grants are the rows of the form of someone who is not an admin.
	Own     bool
	Grants  []grantChoice
	Errors  map[string]string
	General []string
	// NoExpiry says what an empty expiry field means.
	NoExpiry string
}

// scopeChoice is one scope checkbox of the token form.
type scopeChoice struct {
	Name    string
	Checked bool
}

// grantChoice is a repository in the form of someone who is not an admin,
// "*" for every one, with the scopes they hold on it.
type grantChoice struct {
	Repository string
	Scopes     []scopeChoice
}

// grantChoices returns what the caller holds, as their session has it: a
// box per repository and scope, checked as in f. The service checks the
// database again.
func (h *Handler) grantChoices(ctx context.Context, id session.Identity, f tokenForm) ([]grantChoice, error) {
	rights := auth.NewOwnerRights(string(id.Role), id.RepositoryRoles)
	names := slices.Collect(maps.Keys(id.RepositoryRoles))
	if rights.Holds(config.WildcardRepositories, config.ScopeRead) {
		// They read every repository, and may want a token for just one.
		repos, err := h.svc.ListRepositories(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, r := range repos {
			names = append(names, r.Name)
		}
	}
	slices.Sort(names)
	var out []grantChoice
	for _, repo := range slices.Concat([]string{config.WildcardRepositories}, slices.Compact(names)) {
		c := grantChoice{Repository: repo}
		for _, sc := range tokenScopes {
			// viewer and admin are about the whole registry.
			if global := sc == config.ScopeViewer || sc == config.ScopeAdmin; global && repo != config.WildcardRepositories || !rights.Holds(repo, sc) {
				continue
			}
			c.Scopes = append(c.Scopes, scopeChoice{Name: sc, Checked: slices.Contains(f.Grants, repo+":"+sc)})
		}
		if len(c.Scopes) > 0 {
			out = append(out, c)
		}
	}
	return out, nil
}

// grants returns the boxes checked as grants, repositories with the same
// scopes in one.
func (f tokenForm) grants() []meta.RobotGrant {
	var repos []string
	scopes := map[string][]string{}
	for _, g := range f.Grants {
		i := strings.LastIndexByte(g, ':')
		if i < 0 {
			continue
		}
		repo, sc := g[:i], g[i+1:]
		if scopes[repo] == nil {
			repos = append(repos, repo)
		}
		if !slices.Contains(scopes[repo], sc) {
			scopes[repo] = append(scopes[repo], sc)
		}
	}
	out := []meta.RobotGrant{}
	for _, repo := range repos {
		i := slices.IndexFunc(out, func(g meta.RobotGrant) bool { return slices.Equal(g.Scopes, scopes[repo]) })
		if i < 0 {
			out = append(out, meta.RobotGrant{Repositories: []string{repo}, Scopes: scopes[repo]})
			continue
		}
		out[i].Repositories = append(out[i].Repositories, repo)
	}
	return out
}

// renderTokenForm shows the new-token form with code.
func (h *Handler) renderTokenForm(w http.ResponseWriter, r *http.Request, code int, id session.Identity, f tokenForm, errs map[string]string, general []string) {
	v := tokenFormView(id, f, errs, general)
	p := v.Page.(tokenFormPage)
	p.NoExpiry = "never"
	if d := h.cfg.Auth.TokenLifetime(0); d > 0 {
		p.NoExpiry = lifetimeText(d) + " from now"
	}
	if limit := h.cfg.Auth.MaxTokenLifetime.Std(); limit > 0 {
		p.NoExpiry += "; no token may live longer than " + lifetimeText(limit)
	}
	v.Page = p
	if h.svc.OwnTokensOnly(id) {
		var err error
		if p.Grants, err = h.grantChoices(r.Context(), id, f); err != nil {
			h.fail(w, r, id, err)
			return
		}
		p.Own = true
		v.Page = p
	}
	h.render(w, r, code, "tokenform.html", v)
}

func tokenFormView(id session.Identity, f tokenForm, errs map[string]string, general []string) view {
	p := tokenFormPage{Form: f, Errors: errs, General: general}
	for _, s := range tokenScopes {
		p.Scopes = append(p.Scopes, scopeChoice{Name: s, Checked: slices.Contains(f.Scopes, s)})
	}
	return view{Title: "New token", Nav: "tokens", ID: id, Page: p}
}

// suggestedLifetime is what the new-token form starts with: 90 days unless
// the configuration has a default or a lower maximum.
func (h *Handler) suggestedLifetime() string {
	d := h.cfg.Auth.TokenLifetime(90 * 24 * time.Hour)
	if days := d / (24 * time.Hour); d%(24*time.Hour) == 0 {
		return strconv.Itoa(int(days)) + "d"
	}
	return shortDuration(d)
}

// lifetimeText is d for a sentence: "90 days", or "36h" when it is not whole
// days.
func lifetimeText(d time.Duration) string {
	switch days := d / (24 * time.Hour); {
	case d%(24*time.Hour) != 0:
		return shortDuration(d)
	case days == 1:
		return "1 day"
	default:
		return strconv.Itoa(int(days)) + " days"
	}
}

func (h *Handler) newTokenForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.tokenForbidden(w, r, id) {
		return
	}
	f := tokenForm{Scopes: []string{config.ScopeRead}, Expires: h.suggestedLifetime()}
	h.renderTokenForm(w, r, http.StatusOK, id, f, map[string]string{}, nil)
}

// tokenCreatedPage is the data of tokencreated.html, the one page that
// shows a token's secret.
type tokenCreatedPage struct {
	Token  tokenRow
	Secret string
	// Rotated is whether it is the new secret of a token that existed, and
	// Poll then how soon every replica knows it.
	Rotated bool
	Poll    time.Duration
}

func (h *Handler) createToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.tokenForbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := readTokenForm(r.PostForm)
	now := h.now()
	spec, errs := f.spec(now)
	if h.svc.OwnTokensOnly(id) {
		spec.Repositories, spec.Scopes, spec.Grants = nil, nil, f.grants()
		if len(spec.Grants) == 0 {
			errs["grants"] = "choose at least one"
		}
	}
	if len(errs) > 0 {
		h.renderTokenForm(w, r, http.StatusBadRequest, id, f, errs, nil)
		return
	}
	ct, err := h.svc.CreateToken(r.Context(), id, spec)
	if err != nil {
		p := api.Status(err)
		if p.Status == http.StatusInternalServerError || p.Status == http.StatusForbidden {
			h.fail(w, r, id, err)
			return
		}
		fields, general := tokenFormErrors(err)
		h.renderTokenForm(w, r, p.Status, id, f, fields, general)
		return
	}
	name := ct.Token.Name
	b, err := h.execute(r, "tokencreated.html", view{Title: "Token " + name + " created", Nav: "tokens", ID: id,
		Page: tokenCreatedPage{Token: newTokenRow(ct.Token, now), Secret: ct.Secret}})
	if err != nil {
		// The token exists but nobody can ever learn its secret: say so,
		// rather than a generic error that hides a live, unusable token.
		h.tokenMessage(w, r, id, http.StatusInternalServerError, "Token "+name+" created, but not shown",
			"Token "+name+" was created, but its secret could not be shown, so nobody can use it. "+
				"Revoke "+name+" and create another token. The server log has the details.",
			tokenPath(name)+"/revoke", "Revoke "+name)
		return
	}
	writeHTML(w, http.StatusCreated, b)
}

func (h *Handler) tokenMessage(w http.ResponseWriter, r *http.Request, id session.Identity, code int, title, msg, back, backText string) {
	h.render(w, r, code, "message.html", view{Title: title, Nav: "tokens", ID: id,
		Page: message{Title: title, Message: msg, Back: back, BackText: backText}})
}

// tokenRotatePage is the data of tokenrotate.html.
type tokenRotatePage struct {
	Token tokenRow
	// Overlap and Expires are the fields as typed, and RotatedAt the
	// token's when the form was made: the form works for one rotation.
	Overlap, Expires, RotatedAt string
	Poll, MaxLifetime           time.Duration
	Errors                      map[string]string
	General                     []string
}

func rotatedAtText(t meta.RobotToken) string {
	if t.RotatedAt.IsZero() {
		return ""
	}
	return t.RotatedAt.UTC().Format(time.RFC3339Nano)
}

// rotatableToken returns the token for the rotate form and its POST, or
// answers why the caller may not rotate it.
func (h *Handler) rotatableToken(w http.ResponseWriter, r *http.Request, id session.Identity) (meta.RobotToken, bool) {
	t, ok := h.revokableToken(w, r, id)
	if !ok {
		return meta.RobotToken{}, false
	}
	if !h.svc.MayRotateToken(id, t) {
		h.tokenMessage(w, r, id, http.StatusForbidden, "Not yours to rotate",
			t.Name+" is a personal token. Whoever rotates it holds its secret, and what it does is recorded as its owner's doing, so only its owner can, signed in here. You can revoke it.",
			tokenPath(t.Name), "Back to "+t.Name)
		return meta.RobotToken{}, false
	}
	return t, true
}

func (h *Handler) renderRotateForm(w http.ResponseWriter, r *http.Request, code int, id session.Identity, t meta.RobotToken, p tokenRotatePage) {
	p.Token, p.RotatedAt = newTokenRow(t, h.now()), rotatedAtText(t)
	p.Poll, p.MaxLifetime = h.cfg.RuntimeRepositories.PollInterval.Std(), h.cfg.Auth.MaxTokenLifetime.Std()
	h.render(w, r, code, "tokenrotate.html", view{Title: "Rotate " + t.Name, Nav: "tokens", ID: id, Page: p})
}

func (h *Handler) rotateTokenForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if t, ok := h.rotatableToken(w, r, id); ok {
		h.renderRotateForm(w, r, http.StatusOK, id, t, tokenRotatePage{Overlap: shortDuration(admin.DefaultTokenOverlap)})
	}
}

func (h *Handler) rotateToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	t, ok := h.rotatableToken(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := r.PostForm
	p := tokenRotatePage{Overlap: strings.TrimSpace(f.Get("overlap")), Expires: strings.TrimSpace(f.Get("expires")), Errors: map[string]string{}}
	now := h.now()
	var rot admin.TokenRotation
	if p.Overlap != "" {
		d, err := config.ParseDuration(p.Overlap)
		if err != nil {
			p.Errors["overlap"] = "must be a duration such as 24h or 2d, or 0"
		}
		overlap := d.Std()
		rot.Overlap = &overlap
	}
	var msg string
	if rot.ExpiresAt, rot.NeverExpires, msg = parseExpires(p.Expires, now); msg != "" {
		p.Errors["expires"] = msg
	}
	var last time.Time
	if v := f.Get("rotated"); v != "" {
		var err error
		if last, err = time.Parse(time.RFC3339Nano, v); err != nil {
			p.General = []string{"The form is damaged; open it again."}
		}
	}
	rot.LastRotatedAt = &last
	if len(p.Errors)+len(p.General) > 0 {
		h.renderRotateForm(w, r, http.StatusBadRequest, id, t, p)
		return
	}
	ct, err := h.svc.RotateToken(r.Context(), id, t.Name, rot)
	switch pr := api.Status(err); {
	case errors.Is(err, admin.ErrTokenChanged):
		// Not the form again: with it a reload would rotate once more.
		h.tokenMessage(w, r, id, http.StatusConflict, t.Name+" was not rotated",
			t.Name+" was rotated or revoked since this form was opened, perhaps by the form itself, sent twice. Nothing has changed now. A secret is shown only once: if nobody has the new one, rotate the token again.",
			tokenPath(t.Name), "Back to "+t.Name)
		return
	case errors.Is(err, admin.ErrRoleRaised):
		h.tokenMessage(w, r, id, http.StatusForbidden, "Sign in again",
			"Your role has changed since you signed in, and "+t.Name+" may do more than this session. Sign out and in again, then rotate it.",
			tokenPath(t.Name), "Back to "+t.Name)
		return
	case err != nil && (pr.Status == http.StatusBadRequest || pr.Status == http.StatusConflict):
		for _, fe := range api.FieldErrors(err) {
			switch fe.Path {
			case "overlap":
				p.Errors["overlap"] = fe.Msg
			case "expires_at":
				p.Errors["expires"] = fe.Msg
			default:
				p.General = append(p.General, fe.Path+": "+fe.Msg)
			}
		}
		if len(p.Errors)+len(p.General) == 0 {
			p.General = []string{pr.Message}
		}
		h.renderRotateForm(w, r, pr.Status, id, t, p)
		return
	case err != nil:
		h.fail(w, r, id, err)
		return
	}
	b, err := h.execute(r, "tokencreated.html", view{Title: "Token " + t.Name + " rotated", Nav: "tokens", ID: id,
		Page: tokenCreatedPage{Token: newTokenRow(ct.Token, now), Secret: ct.Secret, Rotated: true, Poll: h.cfg.RuntimeRepositories.PollInterval.Std()}})
	if err != nil {
		h.tokenMessage(w, r, id, http.StatusInternalServerError, "Token "+t.Name+" rotated, but not shown",
			"Token "+t.Name+" was rotated, but its new secret could not be shown, so nobody can use that. "+
				"Rotate it again with an overlap of 0, or revoke it. The server log has the details.",
			tokenPath(t.Name), "Back to "+t.Name)
		return
	}
	writeHTML(w, http.StatusOK, b)
}

// revokableToken returns the token for the revoke confirmation and its
// POST, or answers why there is none.
func (h *Handler) revokableToken(w http.ResponseWriter, r *http.Request, id session.Identity) (meta.RobotToken, bool) {
	if h.tokenForbidden(w, r, id) {
		return meta.RobotToken{}, false
	}
	t, err := h.svc.GetToken(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, id, err)
		return meta.RobotToken{}, false
	}
	return t, true
}

func (h *Handler) revokeTokenForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	t, ok := h.revokableToken(w, r, id)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "tokenrevoke.html", view{Title: "Revoke " + t.Name, Nav: "tokens", ID: id,
		Page: tokenPage{Token: newTokenRow(t, h.now()), Poll: h.cfg.RuntimeRepositories.PollInterval.Std()}})
}

func (h *Handler) revokeToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	t, ok := h.revokableToken(w, r, id)
	if !ok {
		return
	}
	if _, err := h.svc.RevokeToken(r.Context(), id, t.Name); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, tokenPath(t.Name)+"?done=revoked", http.StatusSeeOther)
}
