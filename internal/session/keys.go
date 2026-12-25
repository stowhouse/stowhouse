package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/webauthn"
)

// Paths of security keys (WebAuthn), a second factor of local users beside
// the authenticator app (ADR 0142).
const (
	// KeyPath takes a key's answer after the password, in place of a code.
	KeyPath = "/ui/auth/key"
	// KeyScriptPath is the script of the forms that ask a key. It is
	// served here, not with the UI's assets, so that the sign-in pages work
	// without the UI's layout too.
	KeyScriptPath    = "/ui/auth/webauthn.js"
	mfaKeysPath      = MFAPath + "/keys"
	mfaKeyAddPath    = mfaKeysPath + "/add"
	mfaKeyRemovePath = mfaKeysPath + "/remove"
)

// Form fields of security keys.
const (
	fieldChallenge = "challenge"
	fieldResponse  = "response"
	fieldKeyName   = "name"
	fieldKey       = "key"
)

// Purposes of sealed challenges.
const (
	challengeGet    = "get"
	challengeCreate = "create"
)

const (
	challengeBytes = 32
	// keyTimeout is how long the browser waits for the key, in ms.
	keyTimeout = 120_000
)

//go:embed webauthn.js
var keyScript []byte

// KeyForm is a form that asks a security key and posts its answer. The
// script at KeyScriptPath drives it: without script its button stays
// disabled.
type KeyForm struct {
	Action, CSRF string
	Hidden       []Hidden
	Fields       []Field
	Submit       string
	// Create is whether a key is registered, not asked to sign in.
	Create bool
	// Options are the options of the request, JSON, with base64url for
	// bytes.
	Options string
}

// KeyRow is a security key in a list, with the form that removes it.
type KeyRow struct {
	Name, Detail string
	Remove       Form
}

// securityKeys is ui.local_users.mfa.security_keys as it is used.
type securityKeys struct {
	on bool
	rp webauthn.RelyingParty
	// verification is the userVerification the browser is asked for.
	verification string
}

func newSecurityKeys(c config.SecurityKeys, base *url.URL) securityKeys {
	// The origin as browsers write it: without the scheme's own port.
	host := strings.ToLower(base.Host)
	if p := base.Port(); p == "443" && base.Scheme == "https" || p == "80" && base.Scheme == "http" {
		host = strings.ToLower(base.Hostname())
	}
	return securityKeys{on: c.Enabled, verification: c.UserVerification, rp: webauthn.RelyingParty{
		ID: strings.ToLower(base.Hostname()), Origin: base.Scheme + "://" + host,
		RequireUserVerification: c.UserVerification == config.UserVerificationRequired}}
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (m *Manager) mountKeys(mount func(pattern string, h http.Handler)) {
	mount("GET "+KeyScriptPath, http.HandlerFunc(serveKeyScript))
	mount("POST "+KeyPath, http.HandlerFunc(m.serveKey))
	mount("GET "+mfaKeysPath, http.HandlerFunc(m.serveKeyProofForm))
	mount("POST "+mfaKeysPath, http.HandlerFunc(m.serveKeyProof))
	mount("POST "+mfaKeyAddPath, http.HandlerFunc(m.serveKeyAdd))
	mount("POST "+mfaKeyRemovePath, http.HandlerFunc(m.serveKeyRemove))
}

func serveKeyScript(w http.ResponseWriter, _ *http.Request) {
	SetUIHeaders(w.Header())
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(keyScript)
}

func credentialList(keys []meta.SecurityKey) []map[string]string {
	out := make([]map[string]string, len(keys))
	for i, k := range keys {
		out[i] = map[string]string{"type": "public-key", "id": b64url(k.ID)}
	}
	return out
}

func keyIDs(keys []meta.SecurityKey) [][]byte {
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = k.ID
	}
	return out
}

// newChallenge returns a challenge and its sealed form for purpose, the user
// and binding.
func (m *Manager) newChallenge(purpose string, userID int64, binding string, expires time.Time) (challenge []byte, sealed string, err error) {
	challenge = make([]byte, challengeBytes)
	if _, err := rand.Read(challenge); err != nil {
		return nil, "", err
	}
	sealed, err = m.local.mfa.keys.SealChallenge(purpose, userID, binding, challenge, expires)
	return challenge, sealed, err
}

// signInKeyForm is the form that signs in with one of keys in place of a
// code, for the sign-in p that waits.
func (m *Manager) signInKeyForm(p meta.MFASignIn, csrf string, keys []meta.SecurityKey) (*KeyForm, error) {
	challenge, sealed, err := m.newChallenge(challengeGet, p.UserID, p.IDHash, p.ExpiresAt)
	if err != nil {
		return nil, err
	}
	sk := m.local.mfa.security
	options, err := json.Marshal(map[string]any{"challenge": b64url(challenge), "rpId": sk.rp.ID, "allowCredentials": credentialList(keys),
		"userVerification": sk.verification, "timeout": keyTimeout})
	if err != nil {
		return nil, err
	}
	return &KeyForm{Action: KeyPath, CSRF: csrf, Submit: "Use a security key", Options: string(options),
		Hidden: []Hidden{{Name: fieldChallenge, Value: sealed}}}, nil
}

// offerKey adds to the page that asks for a code the form for a security
// key, if the user of the sign-in p has one and this server takes them.
func (m *Manager) offerKey(ctx context.Context, pg Page, p meta.MFASignIn, csrf string) (Page, error) {
	if !m.local.mfa.security.on || m.local.mfa.keys == nil {
		return pg, nil
	}
	keys, err := m.store.ListSecurityKeys(ctx, p.UserID)
	if err != nil || len(keys) == 0 {
		return pg, err
	}
	pg.Key, err = m.signInKeyForm(p, csrf, keys)
	return pg, err
}

// codeForm writes the page that asks for a code, with the form for a
// security key where there is one.
func (m *Manager) codeForm(w http.ResponseWriter, r *http.Request, status int, pg Page, p meta.MFASignIn, csrf string) {
	pg, err := m.offerKey(r.Context(), pg, p, csrf)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: security keys", err)
		return
	}
	m.page(w, status, pg)
}

// keyAnswer is what the script posts in the field "response".
type keyAnswer struct {
	ID                string `json:"id"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AttestationObject string `json:"attestationObject"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

type keyAnswerBytes struct {
	id, clientData, attestation, authData, signature []byte
}

// parseKeyAnswer decodes the field; ok is false for one that is not what the
// script writes.
func parseKeyAnswer(field string) (out keyAnswerBytes, ok bool) {
	var a keyAnswer
	if json.Unmarshal([]byte(field), &a) != nil {
		return out, false
	}
	for _, f := range []struct {
		to   *[]byte
		from string
	}{{&out.id, a.ID}, {&out.clientData, a.ClientDataJSON}, {&out.attestation, a.AttestationObject}, {&out.authData, a.AuthenticatorData}, {&out.signature, a.Signature}} {
		b, err := base64.RawURLEncoding.DecodeString(f.from)
		if err != nil {
			return out, false
		}
		*f.to = b
	}
	return out, len(out.id) > 0 && len(out.id) <= meta.MaxSecurityKeyID
}

func credentialOf(k meta.SecurityKey) webauthn.Credential {
	return webauthn.Credential{ID: k.ID, PublicKey: k.PublicKey, Algorithm: k.Algorithm, SignCount: k.SignCount, BackupEligible: k.BackupEligible}
}

// Reasons of a refused key, for the log and the audit event. None quotes
// what was sent.
const (
	whyKeyChallenge = "security key: the request was not this sign-in's, or took too long"
	whyKeyMalformed = "security key: the answer is not one of the form"
	whyKeyUnknown   = "security key: not a key of this user"
	whyKeyCopied    = "security key: the signature counter did not rise; the key may have been copied"
)

// serveKey finishes a local sign-in with a security key in place of a code.
func (m *Manager) serveKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, csrf, ok := m.waiting(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !m.sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.PostForm.Get(CSRFField)), []byte(csrf)) != 1 {
		m.writePage(w, http.StatusForbidden, "Sign-in refused", "The request did not come from this site's sign-in form. Reload the form and try again.", false)
		return
	}
	if !m.local.mfa.security.on || m.local.mfa.keys == nil {
		m.writePage(w, http.StatusNotFound, "Not found", "This server does not take security keys.", false)
		return
	}
	ip := audit.ClientIP(r, m.trusted)
	if !m.takeAttempt(w, r, ip, "local sign-in") {
		return
	}
	u, bound, err := m.store.GetUserRoles(ctx, p.UserID)
	switch {
	case errors.Is(err, meta.ErrNotFound) || err == nil && (u.Disabled() || !u.MFAEnrolled() || !mayEnter(u.Role, m.repositoryRoles(bound))):
		// Changed since the password.
		m.signInGone(w)
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: user", err)
		return
	}
	now, start := m.now(), time.Now()
	key, why, err := m.checkKey(ctx, u, p, r.PostForm.Get(fieldChallenge), r.PostForm.Get(fieldResponse), now)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: check the security key", err)
		return
	}
	if why != "" {
		m.log.LogAttrs(ctx, slog.LevelWarn, "local sign-in: refused", slog.String("client_ip", ip), slog.Int64("user_id", u.ID), slog.String("reason", why))
		// Whoever this is has the password, which does not prove they are u.
		m.refused.note(ctx, refusedUser, userEvent{action: meta.ActionUserSignInRefuse, principal: auth.Anonymous, name: userName(u), clientIP: ip, reason: "local sign-in: " + why}, "")
		m.local.pause(ctx, start.Add(refusalPause))
		m.codeForm(w, r, http.StatusUnauthorized, codePage("Sign-in failed", "The security key was not accepted. Try again, or enter a code.", csrf, false), p, csrf)
		return
	}
	// One sign-in ends in one session.
	switch _, err := m.store.TakeMFASignIn(ctx, p.IDHash, now); {
	case errors.Is(err, meta.ErrNotFound):
		m.signInGone(w)
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: security key", err)
		return
	}
	if u, err = m.store.RecordSignInSuccess(ctx, u.ID, now); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: record", err)
		return
	}
	m.setCookie(w, m.local.mfa.cookie, "", 0)
	m.enterLocal(w, r, u, p.ReturnPath, meta.Session{MFA: meta.SessionMFAKey}, ", security key "+strconv.Quote(key.Name))
}

// checkKey checks a key's answer to the sign-in p of u and stores its
// counter. why is the reason of a refusal, empty for none.
func (m *Manager) checkKey(ctx context.Context, u meta.User, p meta.MFASignIn, sealed, response string, now time.Time) (key meta.SecurityKey, why string, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	challenge, err := m.local.mfa.keys.OpenChallenge(challengeGet, u.ID, p.IDHash, sealed, now)
	if err != nil {
		return key, whyKeyChallenge, nil
	}
	a, ok := parseKeyAnswer(response)
	if !ok {
		return key, whyKeyMalformed, nil
	}
	rp := m.local.mfa.security.rp
	key, err = m.store.UseSecurityKey(ctx, u.ID, a.id, now, func(k meta.SecurityKey) (uint32, error) {
		res, err := rp.Assert(webauthn.Assertion{ClientDataJSON: a.clientData, AuthenticatorData: a.authData, Signature: a.signature}, challenge, credentialOf(k))
		return res.SignCount, err
	})
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return key, whyKeyUnknown, nil
	case errors.Is(err, webauthn.ErrCounter):
		return key, whyKeyCopied, nil
	case errors.Is(err, webauthn.ErrRefused):
		return key, keyRefusal(err), nil
	}
	return key, "", err
}

// keyRefusal is the reason of a refusal of package webauthn, for the log and
// the audit event. Its reasons name what was expected and, quoted, what the
// browser said the origin or type was: nothing secret, and cut short since a
// client wrote part of it.
func keyRefusal(err error) string {
	const most = 200
	why := "security key: " + strings.TrimPrefix(err.Error(), webauthn.ErrRefused.Error()+": ")
	if len(why) > most {
		why = strings.ToValidUTF8(why[:most], "") + "..."
	}
	return why
}

// keySession is enrolledSession on a server that takes security keys.
func (m *Manager) keySession(w http.ResponseWriter, r *http.Request) (meta.Session, meta.User, bool) {
	s, u, ok := m.enrolledSession(w, r)
	if ok && (!m.local.mfa.security.on || m.local.mfa.keys == nil) {
		m.writePage(w, http.StatusConflict, mfaTitle, "This server does not take security keys. Ask an administrator.", false)
		return s, u, false
	}
	return s, u, ok
}

func keyProofPage(u meta.User, csrf string) Page {
	f := proofForm(u, mfaKeysPath, "Go on", csrf)
	f.Fields = append([]Field{{Name: fieldKeyName, Label: "Name of the key", Type: "text", Autocomplete: "off",
		Hint: "To tell your keys apart, such as \"YubiKey on my keyring\"."}}, f.Fields...)
	return Page{Title: "Add a security key", Form: f,
		Message: "A security key or a passkey can take the place of the code from your app when you sign in. Your app and your recovery codes go on working. " +
			"Confirm that it is you; the next page asks the key."}
}

func (m *Manager) serveKeyProofForm(w http.ResponseWriter, r *http.Request) {
	if s, u, ok := m.keySession(w, r); ok {
		m.page(w, http.StatusOK, keyProofPage(u, s.CSRFToken))
	}
}

// keyName is the name a user gave a key, or false for one that cannot be
// shown or stored.
func keyName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > meta.MaxSecurityKeyName || !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", false
	}
	return s, true
}

// createBinding is what the challenge of a registration is sealed for: the
// session and the keys the user has, so that it ends with either.
func createBinding(session string, keys []meta.SecurityKey) string {
	ids := keyIDs(keys)
	slices.SortFunc(ids, bytes.Compare)
	h := sha256.New()
	for _, id := range ids {
		_ = binary.Write(h, binary.BigEndian, uint16(len(id))) //nolint:gosec // At most MaxSecurityKeyID.
		h.Write(id)
	}
	return session + "\x00" + hex.EncodeToString(h.Sum(nil))
}

// userHandle is the user's ID as the key stores it: nothing that names them.
func userHandle(id int64) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(id)) //nolint:gosec // IDs are positive.
}

func (m *Manager) serveKeyProof(w http.ResponseWriter, r *http.Request) {
	s, u, ok := m.keySession(w, r)
	if !ok {
		return
	}
	pg := keyProofPage(u, s.CSRFToken)
	if _, ok := m.prove(w, r, s, u, pg); !ok {
		return
	}
	name, ok := keyName(r.PostForm.Get(fieldKeyName))
	if !ok {
		pg.Title, pg.Message = "Nothing changed", fmt.Sprintf("Give the key a name of at most %d characters.", meta.MaxSecurityKeyName)
		m.page(w, http.StatusBadRequest, pg)
		return
	}
	keys, err := m.store.ListSecurityKeys(r.Context(), u.ID)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: security keys", err)
		return
	}
	if len(keys) >= meta.MaxSecurityKeys {
		m.page(w, http.StatusConflict, Page{Title: "Nothing changed", Message: fmt.Sprintf("You have %d security keys, which is the most. Remove one first.", len(keys)),
			Links: []Link{{Href: MFAPath, Text: "Back"}}})
		return
	}
	challenge, sealed, err := m.newChallenge(challengeCreate, u.ID, createBinding(s.IDHash, keys), m.now().Add(enrolTTL))
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: security keys", err)
		return
	}
	sk := m.local.mfa.security
	var algs []map[string]any
	for _, alg := range webauthn.Algorithms() {
		algs = append(algs, map[string]any{"type": "public-key", "alg": alg})
	}
	options, err := json.Marshal(map[string]any{
		"challenge": b64url(challenge),
		"rp":        map[string]string{"id": sk.rp.ID, "name": m.local.mfa.issuer},
		"user":      map[string]string{"id": b64url(userHandle(u.ID)), "name": u.Username, "displayName": u.Username},
		// No attestation: nothing here trusts the make of a key.
		"pubKeyCredParams": algs, "attestation": "none", "timeout": keyTimeout,
		"excludeCredentials":     credentialList(keys),
		"authenticatorSelection": map[string]string{"userVerification": sk.verification, "residentKey": "discouraged"},
	})
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: security keys", err)
		return
	}
	m.page(w, http.StatusOK, Page{Title: "Add a security key", Message: "Press the button and follow what your browser asks: touch the key, or confirm with your device.",
		Key: &KeyForm{Action: mfaKeyAddPath, CSRF: s.CSRFToken, Submit: "Add the key", Create: true, Options: string(options),
			Hidden: []Hidden{{Name: fieldChallenge, Value: sealed}, {Name: fieldKeyName, Value: name}}},
		Links: []Link{{Href: MFAPath, Text: "Cancel"}}})
}

func (m *Manager) serveKeyAdd(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, u, ok := m.keySession(w, r)
	if !ok || !m.mfaCSRF(w, r, s) {
		return
	}
	ip := audit.ClientIP(r, m.trusted)
	if !m.takeAttempt(w, r, ip, "two-step sign-in") {
		return
	}
	refuse := func(why string) {
		m.log.LogAttrs(ctx, slog.LevelWarn, "two-step sign-in: change refused", slog.String("subject", s.Subject),
			slog.String("client_ip", ip), slog.String("reason", why))
		m.refused.note(ctx, refusedUser, userEvent{action: meta.ActionUserMFARefuse, principal: s.Subject, name: s.Subject, clientIP: ip, reason: why}, "")
		m.page(w, http.StatusBadRequest, Page{Title: "Nothing changed", Message: "The key was not added: its answer was not accepted, or this took too long. Start again.",
			Links: []Link{{Href: mfaKeysPath, Text: "Start again"}, {Href: MFAPath, Text: "Back"}}})
	}
	keys, err := m.store.ListSecurityKeys(ctx, u.ID)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: security keys", err)
		return
	}
	now := m.now()
	name, named := keyName(r.PostForm.Get(fieldKeyName))
	challenge, err := m.local.mfa.keys.OpenChallenge(challengeCreate, u.ID, createBinding(s.IDHash, keys), r.PostForm.Get(fieldChallenge), now)
	if err != nil || !named {
		// Expired, of another session, or made before the keys changed.
		refuse(whyKeyChallenge)
		return
	}
	a, ok := parseKeyAnswer(r.PostForm.Get(fieldResponse))
	if !ok {
		refuse(whyKeyMalformed)
		return
	}
	cred, err := m.local.mfa.security.rp.Register(webauthn.Attestation{ClientDataJSON: a.clientData, AttestationObject: a.attestation}, challenge)
	switch {
	case errors.Is(err, webauthn.ErrRefused):
		refuse(keyRefusal(err))
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: security key", err)
		return
	}
	err = m.store.AddSecurityKey(ctx, meta.SecurityKey{ID: cred.ID, UserID: u.ID, Name: name, PublicKey: cred.PublicKey, Algorithm: cred.Algorithm,
		SignCount: cred.SignCount, BackupEligible: cred.BackupEligible, CreatedAt: now}, s.IDHash, u.MFAEnrolledAt, keyIDs(keys))
	if errors.Is(err, meta.ErrInvalid) {
		refuse("security key: not storable, or too many")
		return
	}
	if !m.changed(w, r, err) {
		return
	}
	reason := "added the security key " + strconv.Quote(name)
	m.log.LogAttrs(ctx, slog.LevelInfo, "two-step sign-in: "+reason, slog.String("subject", s.Subject), slog.String("client_ip", ip))
	m.auditUser(ctx, userEvent{action: meta.ActionUserMFAKeyAdd, principal: s.Subject, name: s.Subject, clientIP: ip, reason: reason})
	http.Redirect(w, r, MFAPath, http.StatusSeeOther)
}

func (m *Manager) serveKeyRemove(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// Also on a server that takes none any more: a key can always go.
	s, u, ok := m.enrolledSession(w, r)
	if !ok || !m.mfaCSRF(w, r, s) {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(r.PostForm.Get(fieldKey))
	var k meta.SecurityKey
	if err == nil {
		k, err = m.store.DeleteSecurityKey(ctx, u.ID, id)
	}
	switch {
	case errors.Is(err, meta.ErrNotFound) || errors.As(err, new(base64.CorruptInputError)):
		// Gone already.
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: security keys", err)
		return
	default:
		ip := audit.ClientIP(r, m.trusted)
		reason := "removed the security key " + strconv.Quote(k.Name)
		m.log.LogAttrs(ctx, slog.LevelInfo, "two-step sign-in: "+reason, slog.String("subject", s.Subject), slog.String("client_ip", ip))
		m.auditUser(ctx, userEvent{action: meta.ActionUserMFAKeyRemove, principal: s.Subject, name: s.Subject, clientIP: ip, reason: reason})
	}
	http.Redirect(w, r, MFAPath, http.StatusSeeOther)
}

// keyRows lists keys for the page of the second factor.
func keyRows(keys []meta.SecurityKey, csrf string) []KeyRow {
	out := make([]KeyRow, len(keys))
	for i, k := range keys {
		detail := "added " + k.CreatedAt.UTC().Format("2 January 2006") + ", never used"
		if !k.LastUsedAt.IsZero() {
			detail = "added " + k.CreatedAt.UTC().Format("2 January 2006") + ", last used " + k.LastUsedAt.UTC().Format("2 January 2006")
		}
		if k.BackupEligible {
			detail += ", a passkey that can be on several devices"
		}
		out[i] = KeyRow{Name: k.Name, Detail: detail, Remove: Form{Action: mfaKeyRemovePath, CSRF: csrf, Submit: "Remove", Secondary: true,
			Hidden: []Hidden{{Name: fieldKey, Value: b64url(k.ID)}}}}
	}
	return out
}
