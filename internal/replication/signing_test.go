package replication

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// testKey returns an Ed25519 key derived from seed.
func testKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey {
	return k.Public().(ed25519.PublicKey) //nolint:forcetypeassert // An Ed25519 key.
}

// privatePEM and publicPEM encode k as export's --signing-key-env and
// import's --trusted-key take it.
func privatePEM(t *testing.T, k ed25519.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func publicPEM(t *testing.T, k ed25519.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub(k))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// keyFile writes k's public key to a file and returns its path.
func keyFile(t *testing.T, k ed25519.PrivateKey) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "feed.pub")
	if err := os.WriteFile(f, []byte(publicPEM(t, k)), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func mustSigner(t *testing.T, keys ...ed25519.PrivateKey) *Signer {
	t.Helper()
	s, err := NewSigner(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustVerifier(t *testing.T, keys ...ed25519.PrivateKey) *Verifier {
	t.Helper()
	pubs := make([]ed25519.PublicKey, len(keys))
	for i, k := range keys {
		pubs[i] = pub(k)
	}
	v, err := NewVerifier(pubs...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var testStatement = Statement{V: 1, InstallID: "inst", Repo: "npm", After: 3, Limit: 500, Bootstrap: -1, Nonce: "N0nce",
	Next: 9, Head: 12, Horizon: 2, BodySHA256: strings.Repeat("ab", 32)}

// TestSignStatement checks the signature itself: a statement opens under
// the key that signed it and under no other, with the key's id; any
// changed byte of the header is refused; one good signature is enough
// beside a bad one; and a bundle's signature over the same bytes is not
// a page's (the context prefix).
func TestSignStatement(t *testing.T) {
	k1, k2 := testKey(1), testKey(2)
	header, err := mustSigner(t, k1).Sign(testStatement)
	if err != nil {
		t.Fatal(err)
	}
	st, id, err := mustVerifier(t, k1).Open(header)
	if err != nil || st != testStatement || id != bundle.KeyID(pub(k1)) {
		t.Fatalf("Open = %+v %q %v", st, id, err)
	}
	if _, _, err := mustVerifier(t, k2).Open(header); !errors.Is(err, ErrSignature) {
		t.Errorf("another key: %v", err)
	}
	// Signed by two keys, trusted by either; and by a third, by neither.
	both, err := mustSigner(t, k1, k2).Sign(testStatement)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []ed25519.PrivateKey{k1, k2} {
		if _, id, err := mustVerifier(t, k).Open(both); err != nil || id != bundle.KeyID(pub(k)) {
			t.Errorf("two signatures, one trusted: %q %v", id, err)
		}
	}
	if _, _, err := mustVerifier(t, testKey(3)).Open(both); !errors.Is(err, ErrSignature) {
		t.Errorf("neither trusted: %v", err)
	}

	raw, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	reseal := func(edit func(*envelope)) string {
		e := envelope{Statement: bytes.Clone(env.Statement), Signatures: []bundle.Signature{env.Signatures[0]}}
		e.Signatures[0].Sig = bytes.Clone(e.Signatures[0].Sig)
		edit(&e)
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	// Every byte of the statement and of the signature counts.
	for i := range env.Statement {
		h := reseal(func(e *envelope) { e.Statement[i] ^= 1 })
		if _, _, err := mustVerifier(t, k1).Open(h); !errors.Is(err, ErrSignature) {
			t.Fatalf("statement byte %d changed: %v", i, err)
		}
	}
	for i := range env.Signatures[0].Sig {
		h := reseal(func(e *envelope) { e.Signatures[0].Sig[i] ^= 1 })
		if _, _, err := mustVerifier(t, k1).Open(h); !errors.Is(err, ErrSignature) {
			t.Fatalf("signature byte %d changed: %v", i, err)
		}
	}
	// A statement another key signed, relabelled with the trusted key's id.
	other, err := mustSigner(t, k2).Sign(testStatement)
	if err != nil {
		t.Fatal(err)
	}
	oraw, _ := base64.StdEncoding.DecodeString(other)
	var oenv envelope
	if err := json.Unmarshal(oraw, &oenv); err != nil {
		t.Fatal(err)
	}
	h := reseal(func(e *envelope) { e.Signatures[0].Sig = oenv.Signatures[0].Sig })
	if _, _, err := mustVerifier(t, k1).Open(h); !errors.Is(err, ErrSignature) {
		t.Errorf("relabelled signature: %v", err)
	}
	// A signature over the statement's bytes alone, as a bundle's is over
	// its manifest, is not a page's.
	h = reseal(func(e *envelope) { e.Signatures[0].Sig = ed25519.Sign(k1, e.Statement) })
	if _, _, err := mustVerifier(t, k1).Open(h); !errors.Is(err, ErrSignature) {
		t.Errorf("signature without the context: %v", err)
	}
	// A good signature beside one that fails is accepted, as for a bundle.
	h = reseal(func(e *envelope) {
		bad := bundle.Signature{Alg: bundle.AlgEd25519, KeyID: bundle.KeyID(pub(k2)), Sig: make([]byte, ed25519.SignatureSize)}
		e.Signatures = []bundle.Signature{bad, e.Signatures[0]}
	})
	if _, _, err := mustVerifier(t, k1, k2).Open(h); err != nil {
		t.Errorf("a failing signature beside a good one: %v", err)
	}

	if _, err := NewSigner(); err == nil {
		t.Error("a signer with no key")
	}
	if _, err := NewVerifier(); err == nil {
		t.Error("a verifier with no key")
	}
	if _, err := NewSigner(make([]ed25519.PrivateKey, 9)...); err == nil {
		t.Error("a signer with nine keys")
	}
}

// seal signs the statement bytes raw with k into a header value, with
// extra as further envelope JSON.
func seal(t *testing.T, k ed25519.PrivateKey, raw []byte, edit func(map[string]any)) string {
	t.Helper()
	m := map[string]any{
		"statement": raw,
		"signatures": []any{map[string]any{"alg": "ed25519", "key_id": bundle.KeyID(pub(k)),
			"sig": ed25519.Sign(k, signedBytes(raw))}},
	}
	if edit != nil {
		edit(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// TestOpenSignatureRefusals checks the strict reading of the header:
// missing, too large, not base64, not the envelope, signatures that are
// not well-formed, and statements that verify but are not a version 1
// statement.
func TestOpenSignatureRefusals(t *testing.T) {
	k := testKey(1)
	v := mustVerifier(t, k)
	good, err := json.Marshal(testStatement)
	if err != nil {
		t.Fatal(err)
	}
	statement := func(edit func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sig := func(edit func(map[string]any)) func(map[string]any) {
		return func(m map[string]any) { edit(m["signatures"].([]any)[0].(map[string]any)) } //nolint:forcetypeassert // The test's own map.
	}
	if _, _, err := v.Open(seal(t, k, good, nil)); err != nil {
		t.Fatalf("the unedited envelope: %v", err)
	}
	for name, tc := range map[string]struct {
		header string
		want   string
	}{
		"missing":       {"", "no Stowhouse-Feed-Signature header"},
		"too large":     {strings.Repeat("A", maxSignatureHeader+4), "over"},
		"not base64":    {"{}", "not base64"},
		"not json":      {base64.StdEncoding.EncodeToString([]byte("nope")), "Stowhouse-Feed-Signature:"},
		"trailing data": {base64.StdEncoding.EncodeToString([]byte(`{"statement":"e30=","signatures":[]} {}`)), "trailing data"},
		"unknown field": {seal(t, k, good, func(m map[string]any) { m["extra"] = 1 }), "extra"},
		"no signatures": {seal(t, k, good, func(m map[string]any) { m["signatures"] = []any{} }), "1 to 8 signatures"},
		"no statement":  {seal(t, k, good, func(m map[string]any) { m["statement"] = "" }), "needs a statement"},
		"nine signatures": {seal(t, k, good, func(m map[string]any) {
			s := m["signatures"].([]any)[0] //nolint:forcetypeassert // The test's own map.
			m["signatures"] = []any{s, s, s, s, s, s, s, s, s}
		}), "1 to 8 signatures"},
		"algorithm":               {seal(t, k, good, sig(func(s map[string]any) { s["alg"] = "rsa" })), "algorithm"},
		"key id":                  {seal(t, k, good, sig(func(s map[string]any) { s["key_id"] = strings.ToUpper(bundle.KeyID(pub(k))) })), "key id"},
		"short sig":               {seal(t, k, good, sig(func(s map[string]any) { s["sig"] = []byte("short") })), "bytes"},
		"untrusted key":           {seal(t, testKey(9), good, nil), "no signature verifies"},
		"version 2":               {seal(t, k, statement(func(m map[string]any) { m["v"] = 2 }), nil), "upgrade the target"},
		"unknown statement field": {seal(t, k, statement(func(m map[string]any) { m["signed_at"] = "now" }), nil), "signed_at"},
		"body digest":             {seal(t, k, statement(func(m map[string]any) { m["body_sha256"] = "abc" }), nil), "body_sha256"},
		"statement not an object": {seal(t, k, []byte(`[1]`), nil), "statement"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := v.Open(tc.header)
			if !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want ErrSignature with %q", err, tc.want)
			}
		})
	}
}

// FuzzOpenSignature checks the header reader never panics and never
// accepts a header the trusted key did not sign.
func FuzzOpenSignature(f *testing.F) {
	k := testKey(1)
	header, err := (&Signer{keys: []ed25519.PrivateKey{k}}).Sign(testStatement)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(header)
	f.Add("")
	f.Add(base64.StdEncoding.EncodeToString([]byte(`{"statement":"e30=","signatures":[{"alg":"ed25519","key_id":"00","sig":"AA=="}]}`)))
	v, err := NewVerifier(pub(k))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, h string) {
		st, id, err := v.Open(h)
		if err != nil {
			if !errors.Is(err, ErrSignature) {
				t.Fatalf("error %v does not wrap ErrSignature", err)
			}
			return
		}
		// Whatever opens was signed by k: its statement bytes verify.
		raw, derr := base64.StdEncoding.Strict().DecodeString(h)
		var env envelope
		if derr != nil || json.Unmarshal(raw, &env) != nil || id != bundle.KeyID(pub(k)) {
			t.Fatalf("opened %q as %+v with key %q", h, st, id)
		}
		ok := false
		for _, s := range env.Signatures {
			ok = ok || ed25519.Verify(pub(k), signedBytes(env.Statement), s.Sig)
		}
		if !ok {
			t.Fatalf("opened %q although no signature verifies", h)
		}
	})
}

// TestSignerFromEnv and TestLoadVerifier check where the keys come from,
// every refusal, and that no error carries key material.
func TestSignerFromEnv(t *testing.T) {
	k1, k2 := testKey(1), testKey(2)
	env := map[string]string{"K1": privatePEM(t, k1), "K2": privatePEM(t, k2), "PUB": publicPEM(t, k1),
		"JUNK": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "EMPTY": ""}
	getenv := func(n string) string { return env[n] }
	if s, err := SignerFromEnv(nil, getenv); s != nil || err != nil {
		t.Fatalf("no names: %v %v", s, err)
	}
	s, err := SignerFromEnv([]string{"K1", "K2"}, getenv)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s.KeyIDs(), []string{bundle.KeyID(pub(k1)), bundle.KeyID(pub(k2))}; got[0] != want[0] || got[1] != want[1] {
		t.Errorf("key ids = %v, want %v", got, want)
	}
	for name, want := range map[string]string{"EMPTY": "unset or empty", "MISSING": "unset or empty", "PUB": "PRIVATE KEY", "JUNK": "PKCS#8"} {
		_, err := SignerFromEnv([]string{"K1", name}, getenv)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && env[name] != "" && strings.Contains(err.Error(), strings.Split(env[name], "\n")[1]) {
			t.Errorf("%s: the error carries the variable's value: %v", name, err)
		}
	}
}

func TestLoadVerifier(t *testing.T) {
	k1, k2 := testKey(1), testKey(2)
	files := map[string]string{"a.pub": publicPEM(t, k1), "b.pub": publicPEM(t, k2), "private": privatePEM(t, k1),
		"two": publicPEM(t, k1) + publicPEM(t, k2), "big": strings.Repeat("x", maxKeyFile+1)}
	read := func(f string) ([]byte, error) {
		if b, ok := files[f]; ok {
			return []byte(b), nil
		}
		return nil, os.ErrNotExist
	}
	if v, err := LoadVerifier(nil, read); v != nil || err != nil {
		t.Fatalf("no files: %v %v", v, err)
	}
	v, err := LoadVerifier([]string{"a.pub", "b.pub"}, read)
	if err != nil {
		t.Fatal(err)
	}
	h, err := mustSigner(t, k2).Sign(testStatement)
	if err != nil {
		t.Fatal(err)
	}
	if _, id, err := v.Open(h); err != nil || id != bundle.KeyID(pub(k2)) {
		t.Errorf("Open under a loaded key: %q %v", id, err)
	}
	for name, want := range map[string]string{"gone": "reading trusted key", "private": "PUBLIC KEY", "two": "one PEM block", "big": "larger than"} {
		if _, err := LoadVerifier([]string{"a.pub", name}, read); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// signedSource is a source that signs its feed with keys.
func signedSource(t *testing.T, keys ...ed25519.PrivateKey) *source {
	t.Helper()
	return newSourceSigning(t, mustSigner(t, keys...))
}

// feed GETs the source's feed of npm with query q as the replica.
func (s *source) feed(t *testing.T, q string) relayed {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.srv.URL+"/api/v1/replication/npm/feed?"+q, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tokReplicate)
	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return relayed{status: resp.StatusCode, header: resp.Header, body: body}
}

// TestSourceSignsPages checks the source side: with keys every page
// carries a statement of the request as received, the answer's cursor
// headers and the digest of the body sent; without keys there is no
// header; a malformed nonce is a 400 either way.
func TestSourceSignsPages(t *testing.T) {
	k := testKey(1)
	s := signedSource(t, k)
	s.publish("npm", "left-pad", "1.0.0", nil)
	s.publish("npm", "left-pad", "1.1.0", nil)
	v := mustVerifier(t, k)

	for _, q := range []string{"after=0&limit=1&nonce=abc-DEF_123", "after=1&bootstrap=0", ""} {
		resp := s.feed(t, q)
		body := resp.body
		if resp.status != http.StatusOK {
			t.Fatalf("%q: %d", q, resp.status)
		}
		st, _, err := v.Open(resp.header.Get(HeaderSignature))
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		query, _ := url.ParseQuery(q)
		want := Statement{V: 1, InstallID: resp.header.Get(HeaderInstallID), Repo: "npm", Limit: DefaultPageSize, Bootstrap: -1,
			Nonce: query.Get("nonce")}
		if n := query.Get("after"); n != "" {
			want.After, _ = strconv.ParseInt(n, 10, 64)
		}
		if n := query.Get("limit"); n != "" {
			want.Limit, _ = strconv.Atoi(n)
		}
		if n := query.Get("bootstrap"); n != "" {
			want.Bootstrap, _ = strconv.ParseInt(n, 10, 64)
		}
		want.Next, _ = strconv.ParseInt(resp.header.Get(HeaderNext), 10, 64)
		want.Head, _ = strconv.ParseInt(resp.header.Get(HeaderHead), 10, 64)
		want.Horizon, _ = strconv.ParseInt(resp.header.Get(HeaderHorizon), 10, 64)
		sum := sha256.Sum256(body)
		want.BodySHA256 = hex.EncodeToString(sum[:])
		if st != want || want.InstallID == "" || want.Head == 0 {
			t.Errorf("%q: statement = %+v, want %+v", q, st, want)
		}
	}
	for _, q := range []string{"nonce=", "nonce=a+b", "nonce=" + strings.Repeat("a", 65), "nonce=%C3%A9"} {
		if resp := s.feed(t, q); resp.status != http.StatusBadRequest || resp.header.Get(HeaderSignature) != "" {
			t.Errorf("%q: %d", q, resp.status)
		}
	}
	// An error answer is not signed.
	if resp := s.feed(t, "after=-1"); resp.status != http.StatusBadRequest || resp.header.Get(HeaderSignature) != "" {
		t.Errorf("400: %d %q", resp.status, resp.header.Get(HeaderSignature))
	}

	plain := newSource(t)
	plain.publish("npm", "left-pad", "1.0.0", nil)
	if resp := plain.feed(t, "nonce=abc"); resp.status != http.StatusOK || resp.header.Get(HeaderSignature) != "" {
		t.Errorf("unsigned source: %d %q", resp.status, resp.header.Get(HeaderSignature))
	}
	if resp := plain.feed(t, "nonce=a+b"); resp.status != http.StatusBadRequest {
		t.Errorf("unsigned source, bad nonce: %d", resp.status)
	}
}

// relayed is an answer a relay may change before passing it on.
type relayed struct {
	status int
	header http.Header
	body   []byte
}

// relay is a party between a target and its source that ends the
// target's connection: it sends each request on to the source, after
// request has edited its URL, and passes the answer back, after answer
// has edited it. It keeps the feed answers it saw.
type relay struct {
	srv *httptest.Server
	mu  sync.Mutex
	// request and answer may be nil.
	request func(u *url.URL)
	answer  func(r *http.Request, a *relayed)
	feeds   []relayed
}

func newRelay(t *testing.T, s *source) *relay {
	t.Helper()
	rl := &relay{}
	rl.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rl.mu.Lock()
		request, answer := rl.request, rl.answer
		rl.mu.Unlock()
		u := *r.URL
		if request != nil {
			request(&u)
		}
		out, err := http.NewRequestWithContext(r.Context(), r.Method, s.srv.URL+u.EscapedPath()+"?"+u.RawQuery, nil) //nolint:gosec // A test relay to the test's own source.
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out.Header = r.Header.Clone()
		resp, err := s.srv.Client().Do(out) //nolint:gosec // As above.
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		a := relayed{status: resp.StatusCode, header: resp.Header.Clone(), body: body}
		a.header.Del("Content-Length")
		isFeed := strings.HasSuffix(r.URL.Path, "/feed")
		if isFeed && a.status == http.StatusOK {
			rl.mu.Lock()
			rl.feeds = append(rl.feeds, relayed{status: a.status, header: a.header.Clone(), body: bytes.Clone(a.body)})
			rl.mu.Unlock()
		}
		if answer != nil && isFeed {
			answer(r, &a)
		}
		for k, v := range a.header {
			w.Header()[k] = v
		}
		w.WriteHeader(a.status)
		_, _ = w.Write(a.body)
	}))
	t.Cleanup(rl.srv.Close)
	return rl
}

func (rl *relay) set(request func(u *url.URL), answer func(r *http.Request, a *relayed)) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.request, rl.answer = request, answer
}

// relayedTarget is a target of s that pulls through rl and trusts keys.
func relayedTarget(t *testing.T, s *source, rl *relay, keys ...ed25519.PrivateKey) *target {
	t.Helper()
	return newTarget(t, s, func(o *PullerOptions) {
		o.Repo.Replication.SourceURL = rl.srv.URL
		o.Client = rl.srv.Client()
		for _, k := range keys {
			o.Repo.Replication.TrustedKeys = append(o.Repo.Replication.TrustedKeys, keyFile(t, k))
		}
	})
}

// TestSignedFeedThroughRelay checks a verifying target replicates
// through a relay that passes everything on, page after page and across
// a restart, and that it takes the install id and the cursor from the
// signed statement when the relay rewrites the headers that carry them.
func TestSignedFeedThroughRelay(t *testing.T) {
	k := testKey(1)
	s := signedSource(t, k)
	s.publish("npm", "left-pad", "1.0.0", map[string]string{"latest": "1.0.0"})
	s.publish("npm", "right-pad", "2.0.0", nil)
	rl := newRelay(t, s)
	tg := relayedTarget(t, s, rl, k)
	tg.round(t)
	st := tg.state(t)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "left-pad", "1.0.0") || !tg.applier.has(record.KindHostedVersion, "mirror", "right-pad", "2.0.0") ||
		st.Cursor == 0 || st.SourceInstallID != installID(t, s) || st.LastError != "" {
		t.Fatalf("not replicated: %+v", st)
	}
	// Every request carried a nonce of its own, and the blobs came too.
	if n := len(rl.feeds); n == 0 {
		t.Fatal("the relay saw no feed answer")
	}
	seen := map[string]bool{}
	for _, f := range rl.feeds {
		fst, _, err := mustVerifier(t, k).Open(f.header.Get(HeaderSignature))
		if err != nil || fst.Nonce == "" || seen[fst.Nonce] {
			t.Fatalf("statement %+v: %v", fst, err)
		}
		seen[fst.Nonce] = true
	}

	// The relay lies in every header the statement covers: the target
	// follows the statement. It asks with its stored bootstrap horizon.
	rl.set(nil, func(_ *http.Request, a *relayed) {
		a.header.Set(HeaderInstallID, "another-installation")
		a.header.Set(HeaderNext, "999999")
		a.header.Set(HeaderHead, "999999")
		a.header.Set(HeaderHorizon, "777")
	})
	s.publish("npm", "left-pad", "1.1.0", nil)
	before := st.Cursor
	tg.round(t)
	st = tg.state(t)
	head := sourceHead(t, s)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "left-pad", "1.1.0") || st.Cursor != head || st.Cursor <= before ||
		st.SourceInstallID != installID(t, s) || st.BootstrapHorizon != 0 {
		t.Fatalf("state after rewritten headers = %+v, head %d", st, head)
	}
	if m := tg.metrics(); strings.Contains(m, `reason="signature"`) || !strings.Contains(m, `stowhouse_replication_lag_changes{repo="mirror"} 0`) {
		t.Errorf("metrics:\n%s", m)
	}
}

// sourceHead returns the head of the source's npm feed.
func sourceHead(t *testing.T, s *source) int64 {
	t.Helper()
	var head int64
	err := s.store.ReplicationFeed(t.Context(), "npm", 0, 1, func(h meta.FeedHead, _ []meta.Change, _ meta.FeedSnapshot) error {
		head = h.Head
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// TestSignedFeedRefusals checks what a relay may try, each on a target
// that has replicated one page and each with the same result: the round
// fails with ErrSignature and reason "signature", nothing more is
// applied, and the cursor stays. A first page a relay forges leaves no
// state at all.
func TestSignedFeedRefusals(t *testing.T) {
	k := testKey(1)
	attacker := testKey(7)
	// forge signs st as the attacker would: with a key the target does
	// not trust.
	forge := func(t *testing.T, st Statement) string {
		h, err := mustSigner(t, attacker).Sign(st)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	query := func(u *url.URL, edit func(q url.Values)) {
		q := u.Query()
		edit(q)
		u.RawQuery = q.Encode()
	}
	for _, tc := range []struct {
		name    string
		request func(u *url.URL)
		answer  func(t *testing.T) func(r *http.Request, a *relayed)
		want    string
	}{
		{name: "body changed", want: "changed on the way", answer: func(*testing.T) func(*http.Request, *relayed) {
			// Still a page that decodes: another version number.
			return func(_ *http.Request, a *relayed) { a.body = bytes.ReplaceAll(a.body, []byte("1.1.0"), []byte("6.6.6")) }
		}},
		{name: "a delete added", want: "changed on the way", answer: func(*testing.T) func(*http.Request, *relayed) {
			return func(_ *http.Request, a *relayed) {
				a.body = append(a.body, `{"kind":"hosted_version","v":1,"op":"delete","rec":{"key":["npm","left-pad","1.0.0"]}}`+"\n"...)
			}
		}},
		{name: "body emptied", want: "changed on the way", answer: func(*testing.T) func(*http.Request, *relayed) {
			return func(_ *http.Request, a *relayed) { a.body = nil }
		}},
		{name: "signature removed", want: "no Stowhouse-Feed-Signature header", answer: func(*testing.T) func(*http.Request, *relayed) {
			return func(_ *http.Request, a *relayed) { a.header.Del(HeaderSignature) }
		}},
		{name: "signed by the relay", want: "no signature verifies", answer: func(t *testing.T) func(*http.Request, *relayed) {
			return func(r *http.Request, a *relayed) {
				// A whole page of the relay's own, consistent in itself.
				a.body = []byte(`{"kind":"hosted_version","v":1,"op":"delete","rec":{"key":["npm","left-pad","1.0.0"]}}` + "\n")
				sum := sha256.Sum256(a.body)
				after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
				a.header.Set(HeaderSignature, forge(t, Statement{V: 1, InstallID: a.header.Get(HeaderInstallID), Repo: "npm", After: after,
					Limit: 500, Bootstrap: 0, Nonce: r.URL.Query().Get("nonce"), Next: after + 1, Head: after + 1, BodySHA256: hex.EncodeToString(sum[:])}))
			}
		}},
		{name: "an earlier answer again", want: "an earlier answer was sent again", answer: func(*testing.T) func(*http.Request, *relayed) {
			// The source's own answer to the target's first request of
			// this cursor, kept and sent in place of the current one.
			var kept *relayed
			return func(_ *http.Request, a *relayed) {
				if kept == nil {
					kept = &relayed{status: a.status, header: a.header.Clone(), body: bytes.Clone(a.body)}
					a.status, a.body = http.StatusServiceUnavailable, nil
					return
				}
				*a = relayed{status: kept.status, header: kept.header.Clone(), body: kept.body}
			}
		}},
		{name: "another cursor asked", want: "the cursor", request: func(u *url.URL) {
			// Skip what the target has not applied.
			query(u, func(q url.Values) { q.Set("after", "1000000") })
		}},
		{name: "another page size asked", want: "a page of 1,", request: func(u *url.URL) {
			query(u, func(q url.Values) { q.Set("limit", "1") })
		}},
		{name: "another bootstrap asked", want: "bootstrap 5,", request: func(u *url.URL) {
			query(u, func(q url.Values) { q.Set("bootstrap", "5") })
		}},
		{name: "another repository asked", want: `repository "pypi"`, request: func(u *url.URL) {
			if strings.HasSuffix(u.Path, "/npm/feed") {
				u.Path = strings.Replace(u.Path, "/npm/feed", "/pypi/feed", 1)
			}
		}},
		{name: "nonce removed", want: "an earlier answer was sent again", request: func(u *url.URL) {
			query(u, func(q url.Values) { q.Del(ParamNonce) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := signedSource(t, k)
			s.publish("npm", "left-pad", "1.0.0", nil)
			rl := newRelay(t, s)
			tg := relayedTarget(t, s, rl, k)
			tg.round(t)
			before := tg.state(t)
			batches := len(tg.applier.batches)
			if before.Cursor == 0 || batches != 1 {
				t.Fatalf("first page: %+v, %d batches", before, batches)
			}
			s.publish("npm", "left-pad", "1.1.0", nil)

			var answer func(*http.Request, *relayed)
			if tc.answer != nil {
				answer = tc.answer(t)
			}
			rl.set(tc.request, answer)
			var err error
			for range 2 {
				// Twice: the replay case keeps the first answer.
				_, err = tg.p.Round(t.Context())
			}
			if !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrSignature with %q", err, tc.want)
			}
			after := tg.state(t)
			if after.Cursor != before.Cursor || len(tg.applier.batches) != batches || tg.applier.has(record.KindHostedVersion, "mirror", "left-pad", "1.1.0") ||
				!tg.applier.has(record.KindHostedVersion, "mirror", "left-pad", "1.0.0") || !strings.Contains(after.LastError, tc.want) {
				t.Errorf("state = %+v, %d batches", after, len(tg.applier.batches))
			}
			if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_errors_total{repo="mirror",reason="signature"}`) {
				t.Errorf("metrics:\n%s", m)
			}

			// The relay behaves again: the target carries on.
			rl.set(nil, nil)
			tg.round(t)
			if !tg.applier.has(record.KindHostedVersion, "mirror", "left-pad", "1.1.0") || tg.state(t).LastError != "" {
				t.Errorf("did not recover: %+v", tg.state(t))
			}
		})
	}

	t.Run("a forged first page leaves no state", func(t *testing.T) {
		s := signedSource(t, k)
		s.publish("npm", "left-pad", "1.0.0", nil)
		rl := newRelay(t, s)
		rl.set(nil, func(_ *http.Request, a *relayed) { a.header.Set(HeaderSignature, forge(t, testStatement)) })
		tg := relayedTarget(t, s, rl, k)
		if _, err := tg.p.Round(t.Context()); !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v", err)
		}
		if _, err := tg.store.GetReplicationState(t.Context(), "mirror"); !errors.Is(err, meta.ErrNotFound) || len(tg.applier.batches) != 0 {
			t.Errorf("state after a forged first page: %v, %d batches", err, len(tg.applier.batches))
		}
	})
}

// TestSignedFeedCompatibility checks the two mixed pairs: a target that
// trusts keys refuses a source that does not sign, and a target that
// trusts none replicates from a source that signs, sending no nonce.
func TestSignedFeedCompatibility(t *testing.T) {
	k := testKey(1)
	plain := newSource(t)
	plain.publish("npm", "left-pad", "1.0.0", nil)
	tg := relayedTarget(t, plain, newRelay(t, plain), k)
	if _, err := tg.p.Round(t.Context()); !errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), "does not sign its feed") {
		t.Fatalf("unsigned source: %v", err)
	}
	if len(tg.applier.batches) != 0 {
		t.Error("an unsigned page was applied")
	}

	s := signedSource(t, k)
	s.publish("npm", "left-pad", "1.0.0", nil)
	rl := newRelay(t, s)
	open := relayedTarget(t, s, rl)
	open.round(t)
	if !open.applier.has(record.KindHostedVersion, "mirror", "left-pad", "1.0.0") {
		t.Fatal("a target that trusts no keys did not replicate from a signing source")
	}
	st, _, err := mustVerifier(t, k).Open(rl.feeds[0].header.Get(HeaderSignature))
	if err != nil || st.Nonce != "" {
		t.Errorf("statement to a target without keys = %+v %v", st, err)
	}
}

// TestSignedFeedRotation checks a key rotation: the source signs with
// the old and the new key while targets move from one to the other, and
// a target left on a key the source no longer signs with is refused.
func TestSignedFeedRotation(t *testing.T) {
	oldKey, newKey := testKey(1), testKey(2)
	s := signedSource(t, oldKey, newKey)
	s.publish("npm", "left-pad", "1.0.0", nil)
	rl := newRelay(t, s)
	for name, keys := range map[string][]ed25519.PrivateKey{"old": {oldKey}, "new": {newKey}, "both": {oldKey, newKey}} {
		tg := relayedTarget(t, s, rl, keys...)
		tg.round(t)
		if !tg.applier.has(record.KindHostedVersion, "mirror", "left-pad", "1.0.0") {
			t.Errorf("a target trusting %s did not replicate", name)
		}
	}
	// The old key is retired: the source signs with the new one only.
	s = signedSource(t, newKey)
	s.publish("npm", "left-pad", "1.0.0", nil)
	tg := relayedTarget(t, s, newRelay(t, s), oldKey)
	if _, err := tg.p.Round(t.Context()); !errors.Is(err, ErrSignature) {
		t.Errorf("a target on the retired key: %v", err)
	}
}

// TestSignedFeedReseedUnsigned checks the one error answer an operator
// acts on: a 410 reseed_required still fails the round as before, and on
// a target that verifies pages its message says the answer is unsigned.
func TestSignedFeedReseedUnsigned(t *testing.T) {
	k := testKey(1)
	gone := func(_ *http.Request, a *relayed) {
		a.status, a.header = http.StatusGone, http.Header{"Content-Type": {"application/json"}}
		a.body = []byte(`{"error":"below the horizon","code":"reseed_required","horizon":9}`)
	}
	for name, keys := range map[string][]ed25519.PrivateKey{"verifying": {k}, "plain": nil} {
		s := signedSource(t, k)
		s.publish("npm", "left-pad", "1.0.0", nil)
		rl := newRelay(t, s)
		tg := relayedTarget(t, s, rl, keys...)
		tg.round(t)
		rl.set(nil, gone)
		_, err := tg.p.Round(t.Context())
		if !errors.Is(err, ErrReseedRequired) || strings.Contains(err.Error(), "this answer is not signed") != (name == "verifying") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestNewPullerTrustedKeys checks a puller is not made with a trusted
// key file it cannot read or that holds no key.
func TestNewPullerTrustedKeys(t *testing.T) {
	s := newSource(t)
	bad := filepath.Join(t.TempDir(), "bad.pub")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(t.TempDir(), "missing.pub"), bad} {
		tg := newTarget(t, s, nil)
		o := tg.p.o
		rp := *o.Repo.Replication
		rp.TrustedKeys = []string{f}
		o.Repo.Replication = &rp
		if _, err := NewPuller(o); err == nil || !strings.Contains(err.Error(), "trusted key") || !strings.Contains(err.Error(), `"mirror"`) {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// TestSignedFeedCarriesPromotions checks a signed page that carries
// promotions log rows (promotions=1, ADR 0045 section 3 as amended)
// verifies: the body digest covers the rows, the request the target sent
// is the one signed, and the rows reach the applier through a relay.
func TestSignedFeedCarriesPromotions(t *testing.T) {
	k := testKey(1)
	s := signedSource(t, k)
	s.publish("npm", "lib", "1.0.0", nil)
	s.promote("npm", "other", "lib", "1.0.0", false)
	rl := newRelay(t, s)
	tg := relayedTarget(t, s, rl, k)
	tg.round(t)
	if st := tg.state(t); st.LastError != "" || st.Cursor == 0 {
		t.Fatalf("state %+v", st)
	}
	n := 0
	for _, l := range tg.applier.rows {
		if _, ok := l.Rec.(*record.Promotion); ok {
			n++
		}
	}
	if n != 1 || !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Errorf("promotion rows applied: %d", n)
	}
}

// signedBytes returns what a feed page's signature of the statement raw is
// over.
func signedBytes(raw []byte) []byte { return append([]byte(signContext), raw...) }
