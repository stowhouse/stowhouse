package session

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	keysOn = "enabled: true, mfa: {key_envs: [A], security_keys: {enabled: true}}"
	rpHost = "stowhouse.example.com"
)

var (
	optionsAttr    = regexp.MustCompile(`data-options="([^"]+)"`)
	challengeInput = regexp.MustCompile(`name="challenge" value="([^"]+)"`)
	nameInput      = regexp.MustCompile(`name="name" value="([^"]+)"`)
)

// keyRequest is what a page asks a security key: the options the script gets
// and the sealed challenge the form posts back.
type keyRequest struct {
	options   map[string]any
	challenge []byte
	sealed    string
}

func keyRequestIn(t *testing.T, body string) keyRequest {
	t.Helper()
	var q keyRequest
	if err := json.Unmarshal([]byte(find(t, optionsAttr, body)), &q.options); err != nil {
		t.Fatal(err)
	}
	c, err := base64.RawURLEncoding.DecodeString(q.options["challenge"].(string))
	if err != nil || len(c) != challengeBytes {
		t.Fatalf("challenge of %d bytes, %v", len(c), err)
	}
	q.challenge, q.sealed = c, find(t, challengeInput, body)
	if n := strings.Count(body, "<script"); n != 1 || !strings.Contains(body, `<script src="`+KeyScriptPath+`" defer></script>`) {
		t.Errorf("the page has %d scripts, want the one of this site:\n%s", n, body)
	}
	return q
}

// keyHarness is an mfaHarness whose alice has an authenticator app, in the
// session sc.
type keyHarness struct {
	*mfaHarness
	sc *http.Cookie
}

func newKeyHarness(t *testing.T, db auditStore, settings string) *keyHarness {
	t.Helper()
	h := &keyHarness{mfaHarness: newMFAHarness(t, db, settings)}
	h.sc = h.enrol(t, h.signInLocal(t, goodPass), "")
	return h
}

// askAdd proves who alice is and returns what the page asks the new key.
func (h *keyHarness) askAdd(t *testing.T, name string) (keyRequest, string) {
	t.Helper()
	rec := h.submit(t, mfaKeysPath, h.sc, url.Values{fieldCurrent: {goodPass}, fieldCode: {h.next()}, fieldKeyName: {name}})
	if rec.Code != http.StatusOK {
		t.Fatalf("proof = %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `data-webauthn="create"`) || !strings.Contains(body, `action="`+mfaKeyAddPath+`"`) {
		t.Fatalf("no form for a new key:\n%s", body)
	}
	return keyRequestIn(t, body), find(t, nameInput, body)
}

func (h *keyHarness) postAdd(t *testing.T, sc *http.Cookie, sealed, name, response string) *httptest.ResponseRecorder {
	t.Helper()
	s, err := h.sessionIn(t, sc)
	if err != nil {
		t.Fatal(err)
	}
	return h.post(t, 0, mfaKeyAddPath, url.Values{CSRFField: {s.CSRFToken}, fieldChallenge: {sealed}, fieldKeyName: {name}, fieldResponse: {response}}, sc)
}

// add registers k under name.
func (h *keyHarness) add(t *testing.T, name string, k *testutil.SoftKey) {
	t.Helper()
	q, hidden := h.askAdd(t, name)
	if rec := h.postAdd(t, h.sc, q.sealed, hidden, k.CreateJSON(t, q.challenge)); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != MFAPath {
		t.Fatalf("add = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
}

func (h *keyHarness) softKey(t *testing.T) *testutil.SoftKey {
	t.Helper()
	return testutil.NewSoftKey(t, localBase, rpHost)
}

// ask passes the password and returns the cookie of the second step and
// what its page asks a key, nil if it asks none.
func (h *keyHarness) ask(t *testing.T) (*http.Cookie, *keyRequest) {
	t.Helper()
	c := h.password(t, "/ui/tokens")
	rec := h.get(t, 1, CodePath, c)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `action="`+CodePath+`"`) {
		t.Fatalf("code page = %d: %s", rec.Code, body)
	}
	if !strings.Contains(body, "data-webauthn") {
		return c, nil
	}
	if !strings.Contains(body, `data-webauthn="get"`) || !strings.Contains(body, `action="`+KeyPath+`"`) {
		t.Fatalf("the form for a key:\n%s", body)
	}
	q := keyRequestIn(t, body)
	return c, &q
}

func (h *keyHarness) answer(t *testing.T, c *http.Cookie, sealed, response string) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, 0, KeyPath, url.Values{CSRFField: {hashID([]byte("csrf\x00" + c.Value))}, fieldChallenge: {sealed}, fieldResponse: {response}}, c)
}

func (h *keyHarness) keys(t *testing.T) []meta.SecurityKey {
	t.Helper()
	l, err := h.db.ListSecurityKeys(t.Context(), h.alice(t).ID)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (h *keyHarness) wantRow(t *testing.T, want string) {
	t.Helper()
	if rows := h.rows(t); !slices.ContainsFunc(rows, func(r string) bool { return strings.Contains(r, want) }) {
		t.Errorf("no audit row has %q:\n%s", want, strings.Join(rows, "\n"))
	}
}

func TestSecurityKey(t *testing.T)         { testSecurityKey(t, nil) }
func TestSecurityKeyPostgres(t *testing.T) { testSecurityKey(t, postgresStore(t)) }

// testSecurityKey registers a key and signs in with it in place of a code.
func testSecurityKey(t *testing.T, db auditStore) {
	h := newKeyHarness(t, db, keysOn)
	k := h.softKey(t)

	// What the browser is asked at registration.
	q, name := h.askAdd(t, "  YubiKey <5>  ")
	if name != "YubiKey <5>" {
		t.Errorf("name = %q", name)
	}
	rp, user := q.options["rp"].(map[string]any), q.options["user"].(map[string]any)
	if rp["id"] != rpHost || q.options["attestation"] != "none" || user["name"] != "alice" || len(q.options["pubKeyCredParams"].([]any)) != 3 ||
		len(q.options["excludeCredentials"].([]any)) != 0 || q.options["authenticatorSelection"].(map[string]any)["userVerification"] != "preferred" {
		t.Errorf("options = %v", q.options)
	}
	if rec := h.postAdd(t, h.sc, q.sealed, name, k.CreateJSON(t, q.challenge)); rec.Code != http.StatusSeeOther {
		t.Fatalf("add = %d: %s", rec.Code, rec.Body)
	}
	if l := h.keys(t); len(l) != 1 || l[0].Name != "YubiKey <5>" || string(l[0].ID) != string(k.ID) || l[0].SignCount != 0 {
		t.Fatalf("keys = %+v", l)
	}
	h.wantRow(t, `user_mfa_key_add local:alice local:alice`)
	h.wantRow(t, `added the security key "YubiKey <5>"`)
	// The session that added it goes on, and its page lists the key.
	page := h.get(t, 1, MFAPath, h.sc).Body.String()
	for _, want := range []string{"YubiKey &lt;5&gt;", "never used", `action="` + mfaKeyRemovePath + `"`, `href="` + mfaKeysPath + `"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s:\n%s", want, page)
		}
	}
	// The same answer does not add it twice, nor to the page of before.
	if rec := h.postAdd(t, h.sc, q.sealed, name, k.CreateJSON(t, q.challenge)); rec.Code != http.StatusBadRequest || len(h.keys(t)) != 1 {
		t.Errorf("the registration again = %d, %d keys", rec.Code, len(h.keys(t)))
	}

	// Sign in with it.
	c, ask := h.ask(t)
	if ask == nil {
		t.Fatal("the code page offers no key")
	}
	allow := ask.options["allowCredentials"].([]any)
	if ask.options["rpId"] != rpHost || len(allow) != 1 || allow[0].(map[string]any)["id"] != base64.RawURLEncoding.EncodeToString(k.ID) {
		t.Errorf("options = %v", ask.options)
	}
	response := k.GetJSON(t, ask.challenge)
	rec := h.answer(t, c, ask.sealed, response)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/tokens" || sc == nil {
		t.Fatalf("sign-in = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if s, err := h.sessionIn(t, sc); err != nil || s.MFA != meta.SessionMFAKey {
		t.Errorf("session = %+v, %v", s, err)
	}
	if id, err := h.identify(t, 1, sc); err != nil || id.Principal != "local:alice" {
		t.Errorf("Identify = %+v, %v", id, err)
	}
	if l := h.keys(t); l[0].SignCount != 1 || l[0].LastUsedAt.IsZero() {
		t.Errorf("after the sign-in: %+v", l[0])
	}
	h.wantRow(t, `local sign-in, role admin, security key "YubiKey <5>"`)

	// The answer again: the sign-in it was for is over.
	if rec := h.answer(t, c, ask.sealed, response); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
		t.Errorf("the answer again = %d", rec.Code)
	}
	// And it is no answer to another sign-in: neither with the challenge
	// of the first, nor with that of the second.
	c2, ask2 := h.ask(t)
	wantRefused(t, "the old answer and challenge in a new sign-in", h.answer(t, c2, ask.sealed, response))
	wantRefused(t, "the old answer to a new challenge", h.answer(t, c2, ask2.sealed, response))
	h.wantRow(t, "user_sign_in_refuse local:alice anonymous")
	// The sign-in still takes a right answer, and a code.
	if rec := h.answer(t, c2, ask2.sealed, k.GetJSON(t, ask2.challenge)); rec.Code != http.StatusSeeOther {
		t.Errorf("the second sign-in = %d: %s", rec.Code, rec.Body)
	}
	c3, _ := h.ask(t)
	if rec := h.code(t, c3, h.next(), nil); rec.Code != http.StatusSeeOther {
		t.Errorf("a code beside the key = %d: %s", rec.Code, rec.Body)
	}
	h.noSecrets(t, h.log()+h.out.String(), ask.sealed, response)
}

// TestSecurityKeyRefused: an answer that is not this site's, this sign-in's
// or this key's signs nobody in.
func TestSecurityKeyRefused(t *testing.T) {
	h := newKeyHarness(t, nil, keysOn)
	k := h.softKey(t)
	h.add(t, "key", k)
	// One good sign-in, so that the counter stands at 1.
	c, ask := h.ask(t)
	if rec := h.answer(t, c, ask.sealed, k.GetJSON(t, ask.challenge)); rec.Code != http.StatusSeeOther {
		t.Fatalf("sign-in = %d: %s", rec.Code, rec.Body)
	}
	stranger := h.softKey(t)
	for name, tt := range map[string]struct {
		key  func() *testutil.SoftKey
		want string
	}{
		"another origin":        {func() *testutil.SoftKey { x := *k; x.Origin = "https://stowhouse.example.com.evil.example"; return &x }, "origin"},
		"another relying party": {func() *testutil.SoftKey { x := *k; x.RPID = "evil.example"; return &x }, "another site"},
		"another key signed":    {func() *testutil.SoftKey { x := *k; x.SignWith = stranger.Key; return &x }, "signature"},
		"a key nobody added":    {func() *testutil.SoftKey { return stranger }, "not a key of this user"},
		"the counter fell":      {func() *testutil.SoftKey { x := *k; x.Count = 0; return &x }, "counter"},
		"the counter stands":    {func() *testutil.SoftKey { x := *k; x.NoCounter = true; return &x }, "counter"},
		"nobody touched it":     {func() *testutil.SoftKey { x := *k; x.NotPresent = true; return &x }, "not present"},
		"in a frame":            {func() *testutil.SoftKey { x := *k; x.CrossOrigin = true; return &x }, "frame"},
	} {
		t.Run(name, func(t *testing.T) {
			h.clock.add(refillAll)
			before := h.keys(t)[0]
			c, ask := h.ask(t)
			body := wantRefused(t, name, h.answer(t, c, ask.sealed, tt.key().GetJSON(t, ask.challenge)))
			if strings.Contains(body, tt.want) || !strings.Contains(body, `data-webauthn="get"`) {
				t.Errorf("the page says why, or offers no other try:\n%s", body)
			}
			h.wantRow(t, "local sign-in: security key: ")
			if rows := strings.Join(h.rows(t), "\n"); !strings.Contains(rows, tt.want) {
				t.Errorf("no audit row has %q:\n%s", tt.want, rows)
			}
			if after := h.keys(t)[0]; after.SignCount != before.SignCount || !after.LastUsedAt.Equal(before.LastUsedAt) {
				t.Errorf("a refused answer changed the key: %+v", after)
			}
			// The sign-in is still open for the right answer.
			q := keyRequestIn(t, body)
			if rec := h.answer(t, c, q.sealed, k.GetJSON(t, q.challenge)); rec.Code != http.StatusSeeOther {
				t.Errorf("the right answer after it = %d: %s", rec.Code, rec.Body)
			}
		})
	}
	// What a client wrote does not fill the audit log.
	h.clock.add(refillAll)
	c, ask = h.ask(t)
	long := *k
	long.Origin = "https://" + strings.Repeat("a", 3000) + ".example"
	wantRefused(t, "a long origin", h.answer(t, c, ask.sealed, long.GetJSON(t, ask.challenge)))
	for _, row := range h.rows(t) {
		if len(row) > 400 {
			t.Errorf("an audit row of %d bytes", len(row))
		}
	}
	h.clock.add(refillAll)
	c, ask = h.ask(t)
	for name, v := range map[string]url.Values{
		"no answer":        {fieldChallenge: {ask.sealed}},
		"not JSON":         {fieldChallenge: {ask.sealed}, fieldResponse: {"{"}},
		"not base64":       {fieldChallenge: {ask.sealed}, fieldResponse: {`{"id":"+++"}`}},
		"no challenge":     {fieldResponse: {k.GetJSON(t, ask.challenge)}},
		"a made challenge": {fieldChallenge: {base64.RawURLEncoding.EncodeToString(ask.challenge)}, fieldResponse: {k.GetJSON(t, ask.challenge)}},
	} {
		v.Set(CSRFField, hashID([]byte("csrf\x00"+c.Value)))
		wantRefused(t, name, h.post(t, 0, KeyPath, v, c))
	}
	// Not from the form of this site.
	if rec := h.post(t, 0, KeyPath, url.Values{CSRFField: {"guess"}, fieldChallenge: {ask.sealed}, fieldResponse: {k.GetJSON(t, ask.challenge)}}, c); rec.Code != http.StatusForbidden {
		t.Errorf("without the form's token = %d", rec.Code)
	}
	if rec := h.post(t, 0, KeyPath, url.Values{fieldChallenge: {ask.sealed}}); rec.Code != http.StatusBadRequest {
		t.Errorf("without a sign-in = %d", rec.Code)
	}
}

// refillAll is long enough for the budget of attempts of a client to be
// whole again.
const refillAll = 30 * 60 * 1e9

func TestSecurityKeyUserVerification(t *testing.T) {
	h := newKeyHarness(t, nil, "enabled: true, mfa: {key_envs: [A], required_for: all, security_keys: {enabled: true, user_verification: required}}")
	k := h.softKey(t)
	q, name := h.askAdd(t, "key")
	if q.options["authenticatorSelection"].(map[string]any)["userVerification"] != "required" {
		t.Errorf("options = %v", q.options)
	}
	if rec := h.postAdd(t, h.sc, q.sealed, name, k.CreateJSON(t, q.challenge)); rec.Code != http.StatusBadRequest || len(h.keys(t)) != 0 {
		t.Fatalf("a key that did not verify the user = %d", rec.Code)
	}
	h.wantRow(t, "user_mfa_refuse local:alice local:alice")
	k.UserVerified = true
	h.add(t, "key", k)
	c, ask := h.ask(t)
	if ask.options["userVerification"] != "required" {
		t.Errorf("options = %v", ask.options)
	}
	k.UserVerified = false
	wantRefused(t, "an answer without the user verified", h.answer(t, c, ask.sealed, k.GetJSON(t, ask.challenge)))
	k.UserVerified = true
	c, ask = h.ask(t)
	rec := h.answer(t, c, ask.sealed, k.GetJSON(t, ask.challenge))
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("sign-in = %d: %s\n%s", rec.Code, rec.Body, h.log())
	}
	// It is the second factor this server requires of everybody.
	if id, err := h.identify(t, 1, sc); err != nil || id.Principal != "local:alice" {
		t.Errorf("Identify = %+v, %v", id, err)
	}
	if rec := h.get(t, 1, MFAPath, sc); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "requires two-step sign-in of you: set it up") {
		t.Errorf("the page of the second factor = %d: %s", rec.Code, rec.Body)
	}
}

// TestSecurityKeyRegistrationRefused: a key is added only by who proved to
// be the user, in the session and for the request it was made for.
func TestSecurityKeyRegistrationRefused(t *testing.T) {
	h := newKeyHarness(t, nil, keysOn)
	k := h.softKey(t)

	// Without the password and a code no key is asked.
	for name, v := range map[string]url.Values{
		"a wrong password": {fieldCurrent: {"wrong"}, fieldCode: {h.next()}, fieldKeyName: {"key"}},
		"a wrong code":     {fieldCurrent: {goodPass}, fieldCode: {"000000"}, fieldKeyName: {"key"}},
	} {
		if rec := h.submit(t, mfaKeysPath, h.sc, v); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "data-webauthn") {
			t.Errorf("%s = %d: %s", name, rec.Code, rec.Body)
		}
	}
	for _, name := range []string{"", "   ", strings.Repeat("n", meta.MaxSecurityKeyName+1), "a\x00b", "a\nb"} {
		h.clock.add(refillAll)
		if rec := h.submit(t, mfaKeysPath, h.sc, url.Values{fieldCurrent: {goodPass}, fieldCode: {h.next()}, fieldKeyName: {name}}); rec.Code != http.StatusBadRequest ||
			strings.Contains(rec.Body.String(), "data-webauthn") {
			t.Errorf("the name %q = %d", name, rec.Code)
		}
	}

	h.clock.add(refillAll)
	q, name := h.askAdd(t, "key")
	edit := func(f func(x *testutil.SoftKey)) string { x := *k; f(&x); return x.CreateJSON(t, q.challenge) }
	for what, response := range map[string]string{
		"another origin":        edit(func(x *testutil.SoftKey) { x.Origin = "https://evil.example" }),
		"another relying party": edit(func(x *testutil.SoftKey) { x.RPID = "example.com" }),
		"another challenge":     k.CreateJSON(t, make([]byte, challengeBytes)),
		"an attestation":        edit(func(x *testutil.SoftKey) { x.Format = "fido-u2f" }),
		"an assertion":          k.GetJSON(t, q.challenge),
		"nothing":               "",
	} {
		if rec := h.postAdd(t, h.sc, q.sealed, name, response); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d: %s", what, rec.Code, rec.Body)
		}
	}
	// The request is of the session it was made in.
	other := h.signInWithCode(t)
	if rec := h.postAdd(t, other, q.sealed, name, k.CreateJSON(t, q.challenge)); rec.Code != http.StatusBadRequest {
		t.Errorf("in another session = %d", rec.Code)
	}
	// And not for ever.
	h.clock.add(enrolTTL)
	if rec := h.postAdd(t, h.sc, q.sealed, name, k.CreateJSON(t, q.challenge)); rec.Code != http.StatusBadRequest {
		t.Errorf("after too long = %d", rec.Code)
	}
	if n := len(h.keys(t)); n != 0 {
		t.Fatalf("%d keys were added", n)
	}
	h.wantRow(t, "user_mfa_refuse local:alice local:alice")

	// A key is one user's.
	h.clock.add(refillAll)
	h.add(t, "key", k)
	h.clock.add(refillAll)
	q, name = h.askAdd(t, "again")
	if len(q.options["excludeCredentials"].([]any)) != 1 {
		t.Errorf("options = %v", q.options)
	}
	if rec := h.postAdd(t, h.sc, q.sealed, name, k.CreateJSON(t, q.challenge)); rec.Code != http.StatusConflict || len(h.keys(t)) != 1 {
		t.Errorf("the same key again = %d", rec.Code)
	}
}

// signInWithCode is a whole sign-in of alice with a code of the app.
func (h *keyHarness) signInWithCode(t *testing.T) *http.Cookie {
	t.Helper()
	c := h.password(t, "/ui/")
	rec := h.code(t, c, h.next(), nil)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("sign-in = %d: %s", rec.Code, rec.Body)
	}
	return sc
}

// TestSecurityKeyRemoved: a key that the user removed, or that went with the
// second factor an admin reset, signs nobody in.
func TestSecurityKeyRemoved(t *testing.T) {
	h := newKeyHarness(t, nil, keysOn)
	k, spare := h.softKey(t), h.softKey(t)
	h.add(t, "key", k)
	h.clock.add(refillAll)
	h.add(t, "spare", spare)
	c, ask := h.ask(t)
	if len(ask.options["allowCredentials"].([]any)) != 2 {
		t.Fatalf("options = %v", ask.options)
	}

	s, err := h.sessionIn(t, h.sc)
	if err != nil {
		t.Fatal(err)
	}
	remove := url.Values{CSRFField: {s.CSRFToken}, fieldKey: {base64.RawURLEncoding.EncodeToString(k.ID)}}
	if rec := h.post(t, 0, mfaKeyRemovePath, url.Values{CSRFField: {"guess"}, fieldKey: remove[fieldKey]}, h.sc); rec.Code != http.StatusForbidden || len(h.keys(t)) != 2 {
		t.Errorf("removal without the form's token = %d", rec.Code)
	}
	for range 2 { // Twice is as once.
		if rec := h.post(t, 0, mfaKeyRemovePath, remove, h.sc); rec.Code != http.StatusSeeOther {
			t.Fatalf("remove = %d: %s", rec.Code, rec.Body)
		}
	}
	if l := h.keys(t); len(l) != 1 || l[0].Name != "spare" {
		t.Fatalf("keys = %+v", l)
	}
	h.wantRow(t, `removed the security key "key"`)
	// The sign-in that began before it was removed does not take it.
	wantRefused(t, "the removed key", h.answer(t, c, ask.sealed, k.GetJSON(t, ask.challenge)))
	if rec := h.answer(t, c, ask.sealed, spare.GetJSON(t, ask.challenge)); rec.Code != http.StatusSeeOther {
		t.Errorf("the key that is left = %d: %s", rec.Code, rec.Body)
	}

	// An admin's reset takes the keys with the app.
	c, ask = h.ask(t)
	if _, removed, err := h.db.RemoveMFA(t.Context(), h.alice(t).ID); err != nil || !removed {
		t.Fatal(err)
	}
	if n := len(h.keys(t)); n != 0 {
		t.Errorf("%d keys after the reset", n)
	}
	if rec := h.answer(t, c, ask.sealed, spare.GetJSON(t, ask.challenge)); cookie(t, rec, CookieName) != nil || rec.Code == http.StatusSeeOther {
		t.Errorf("a key after the reset = %d", rec.Code)
	}
}

func TestSecurityKeysOff(t *testing.T) {
	h := newKeyHarness(t, nil, mfaOn)
	if rec := h.get(t, 0, mfaKeysPath, h.sc); rec.Code != http.StatusConflict {
		t.Errorf("the form for a new key = %d", rec.Code)
	}
	if body := h.get(t, 0, MFAPath, h.sc).Body.String(); strings.Contains(body, mfaKeysPath) {
		t.Errorf("the page offers keys:\n%s", body)
	}
	c, ask := h.ask(t)
	if ask != nil {
		t.Error("the code page asks a key")
	}
	if rec := h.post(t, 0, KeyPath, url.Values{CSRFField: {hashID([]byte("csrf\x00" + c.Value))}}, c); rec.Code != http.StatusNotFound {
		t.Errorf("an answer = %d", rec.Code)
	}
}

func TestSecurityKeyScript(t *testing.T) {
	h := newKeyHarness(t, nil, keysOn)
	rec := h.get(t, 0, KeyScriptPath)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("script = %d %v", rec.Code, rec.Header())
	}
	body := rec.Body.String()
	// It asks the browser and nobody else.
	for _, bad := range []string{"fetch(", "XMLHttpRequest", "http://", "https://", "eval(", "innerHTML", "import "} {
		if strings.Contains(body, bad) {
			t.Errorf("the script has %q", bad)
		}
	}
	if !strings.Contains(body, "navigator.credentials.create") || !strings.Contains(body, "navigator.credentials.get") {
		t.Error("the script asks no key")
	}
}

func TestSecurityKeyOrigin(t *testing.T) {
	for base, want := range map[string]string{
		"https://Stowhouse.Example.com":      "https://stowhouse.example.com",
		"https://stowhouse.example.com:443":  "https://stowhouse.example.com",
		"https://stowhouse.example.com:8443": "https://stowhouse.example.com:8443",
		"http://localhost:8080":              "http://localhost:8080",
		"http://localhost:80":                "http://localhost",
	} {
		u, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		if got := newSecurityKeys(config.SecurityKeys{}, u).rp; got.Origin != want || got.ID != strings.ToLower(u.Hostname()) {
			t.Errorf("%s: %+v", base, got)
		}
	}
}
