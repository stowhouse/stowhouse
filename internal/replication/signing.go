package replication

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Signed feed pages (ADR 0058). A source that has signing keys adds
// HeaderSignature to every feed page: Ed25519 signatures over a
// Statement, which names the request the source received, the cursor
// values of the answer and the SHA-256 of its body. A target that trusts
// keys sends a nonce with each request and applies a page only when a
// trusted key signed a statement of exactly that request and that body.
// A party relaying the feed can therefore neither change a page, nor
// send an earlier one again, nor ask the source for another cursor.

const (
	// HeaderSignature carries a feed page's signatures: the base64 of the
	// JSON envelope {"statement": <base64>, "signatures": [...]}.
	HeaderSignature = "Stowhouse-Feed-Signature"
	// ParamNonce is the feed request's nonce, which the statement echoes.
	ParamNonce = "nonce"

	// StatementVersion is the only version of a Statement.
	StatementVersion = 1
	// signContext precedes the statement in the signed bytes, so a key
	// shared with bundles (ADR 0039 section 3) never signs bytes that
	// could be read as a bundle manifest, or the reverse.
	signContext = "stowhouse-feed-page-v1\n"
	// maxSignatureHeader bounds HeaderSignature's value.
	maxSignatureHeader = 16 << 10
	// maxNonce bounds a nonce.
	maxNonce = 64
	// noBootstrap is Statement.Bootstrap of a request that names none.
	noBootstrap = -1
)

// ErrSignature is wrapped by the error of a round whose page is not
// signed, by a key the target trusts, for the request the target made
// and the body it read.
var ErrSignature = errors.New("replication: the feed page is not signed as the target requires")

// ReasonSignature is the stowhouse_replication_errors_total reason of
// such a round.
const ReasonSignature = "signature"

// Statement is what a source signs about one feed page.
type Statement struct {
	V int `json:"v"`
	// InstallID is the source installation (HeaderInstallID).
	InstallID string `json:"install_id"`
	// Repo, After, Limit, Bootstrap and Nonce are the request as the
	// source received it; Bootstrap is -1 and Nonce empty when the
	// request named none.
	Repo      string `json:"repo"`
	After     int64  `json:"after"`
	Limit     int    `json:"limit"`
	Bootstrap int64  `json:"bootstrap"`
	Nonce     string `json:"nonce"`
	// Next, Head and Horizon are HeaderNext, HeaderHead and
	// HeaderHorizon.
	Next    int64 `json:"next"`
	Head    int64 `json:"head"`
	Horizon int64 `json:"horizon"`
	// BodySHA256 is the lowercase hex SHA-256 of the page body.
	BodySHA256 string `json:"body_sha256"`
}

// envelope is HeaderSignature's value, before base64. The signatures
// are over signContext followed by the exact bytes of Statement.
type envelope struct {
	Statement  []byte             `json:"statement"`
	Signatures []bundle.Signature `json:"signatures"`
}

// Signer signs feed pages with every key it holds, so trusted keys can
// rotate: a target that trusts any one of them accepts the page.
type Signer struct {
	keys []ed25519.PrivateKey
}

// NewSigner returns a Signer of keys, at least one.
func NewSigner(keys ...ed25519.PrivateKey) (*Signer, error) {
	if len(keys) == 0 || len(keys) > config.MaxReplicationKeys {
		return nil, fmt.Errorf("replication: a feed is signed with 1 to %d keys, got %d", config.MaxReplicationKeys, len(keys))
	}
	return &Signer{keys: keys}, nil
}

// SignerFromEnv returns the Signer of the PKCS#8 PEM Ed25519 private
// keys held by the environment variables names
// (replication.signing_key_envs), or nil when names is empty. Errors
// name the variable and never contain key material.
func SignerFromEnv(names []string, getenv func(string) string) (*Signer, error) {
	if len(names) == 0 {
		return nil, nil //nolint:nilnil // No names, no signer: the feed is not signed.
	}
	keys := make([]ed25519.PrivateKey, 0, len(names))
	for _, name := range names {
		v := getenv(name)
		if v == "" {
			return nil, fmt.Errorf("replication: environment variable %s, which should hold a feed signing key, is unset or empty", name)
		}
		k, err := bundle.ParsePrivateKey([]byte(v))
		if err != nil {
			return nil, fmt.Errorf("replication: environment variable %s: %w", name, err)
		}
		keys = append(keys, k)
	}
	return NewSigner(keys...)
}

// KeyIDs returns the key ids of the signer's keys, in order.
func (s *Signer) KeyIDs() []string {
	out := make([]string, len(s.keys))
	for i, k := range s.keys {
		out[i] = bundle.KeyID(k.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // An Ed25519 private key's public key is always one.
	}
	return out
}

// Sign returns HeaderSignature's value for st.
func (s *Signer) Sign(st Statement) (string, error) { return s.sign(signContext, st) }

// sign returns HeaderSignature's value for the statement st under context.
func (s *Signer) sign(context string, st any) (string, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("replication: feed statement: %w", err)
	}
	env := envelope{Statement: raw}
	msg := append([]byte(context), raw...)
	for i, k := range s.keys {
		env.Signatures = append(env.Signatures, bundle.Signature{Alg: bundle.AlgEd25519, KeyID: s.KeyIDs()[i], Sig: ed25519.Sign(k, msg)})
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("replication: feed signature: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// signPage sets HeaderSignature on h for page, the answer to the feed
// request (repo, after, limit, bootstrap, nonce) under horizon. A nil
// Signer sets nothing.
func (s *Signer) signPage(h http.Header, repo string, after int64, limit int, bootstrap int64, nonce string, horizon int64, page *Page) error {
	if s == nil {
		return nil
	}
	sum := sha256.Sum256(page.Body)
	v, err := s.Sign(Statement{V: StatementVersion, InstallID: page.InstallID, Repo: repo, After: after, Limit: limit,
		Bootstrap: bootstrap, Nonce: nonce, Next: page.Next, Head: page.Head, Horizon: horizon, BodySHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		return err
	}
	h.Set(HeaderSignature, v)
	return nil
}

// nonceArg returns the feed request's ?nonce=, or a message when it is
// not 1 to maxNonce characters of A-Z, a-z, 0-9, - and _.
func nonceArg(r *http.Request) (nonce, msg string) {
	q := r.URL.Query()
	if !q.Has(ParamNonce) {
		return "", ""
	}
	nonce = q.Get(ParamNonce)
	if !validNonce(nonce) {
		return "", fmt.Sprintf("nonce must be 1 to %d characters of A-Z, a-z, 0-9, - and _", maxNonce)
	}
	return nonce, ""
}

func validNonce(s string) bool {
	if s == "" || len(s) > maxNonce {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// Verifier checks feed page signatures against the keys a target trusts.
type Verifier struct {
	keys map[string]ed25519.PublicKey
}

// NewVerifier returns a Verifier trusting keys, at least one.
func NewVerifier(keys ...ed25519.PublicKey) (*Verifier, error) {
	if len(keys) == 0 || len(keys) > config.MaxReplicationKeys {
		return nil, fmt.Errorf("replication: a target trusts 1 to %d feed keys, got %d", config.MaxReplicationKeys, len(keys))
	}
	v := &Verifier{keys: make(map[string]ed25519.PublicKey, len(keys))}
	for _, k := range keys {
		v.keys[bundle.KeyID(k)] = k
	}
	return v, nil
}

// maxKeyFile bounds a trusted key file; a PKIX PEM Ed25519 key is about
// 120 bytes.
const maxKeyFile = 16 << 10

// LoadVerifier returns the Verifier of the PKIX PEM Ed25519 public keys
// in files (replication.trusted_keys), or nil when files is empty.
func LoadVerifier(files []string, readFile func(string) ([]byte, error)) (*Verifier, error) {
	if len(files) == 0 {
		return nil, nil //nolint:nilnil // No trusted keys, no verifier: pages are not checked.
	}
	keys := make([]ed25519.PublicKey, 0, len(files))
	for _, f := range files {
		b, err := readFile(f)
		if err != nil {
			return nil, fmt.Errorf("replication: reading trusted key: %w", err)
		}
		if len(b) > maxKeyFile {
			return nil, fmt.Errorf("replication: trusted key %s is larger than %d bytes", f, maxKeyFile)
		}
		k, err := bundle.ParsePublicKey(b)
		if err != nil {
			return nil, fmt.Errorf("replication: trusted key %s: %w", f, err)
		}
		keys = append(keys, k)
	}
	return NewVerifier(keys...)
}

// Open decodes HeaderSignature's value strictly and returns its
// statement and the id of the trusted key that signed it. As for a
// bundle (ADR 0039 section 3), one signature that verifies under a
// trusted key is enough, whatever the others do. Every error wraps
// ErrSignature.
func (v *Verifier) Open(header string) (Statement, string, error) {
	raw, keyID, err := v.open(signContext, header)
	if err != nil {
		return Statement{}, "", err
	}
	var st Statement
	if err := decodeStrict(raw, &st); err != nil {
		return Statement{}, "", fmt.Errorf("%w: statement: %w", ErrSignature, err)
	}
	if err := checkStatement(st.V, st.BodySHA256); err != nil {
		return Statement{}, "", err
	}
	return st, keyID, nil
}

// checkStatement checks the fields every statement has.
func checkStatement(version int, bodySHA256 string) error {
	sum, err := hex.DecodeString(bodySHA256)
	switch {
	case version != StatementVersion:
		return fmt.Errorf("%w: statement version %d is not %d: upgrade the target", ErrSignature, version, StatementVersion)
	case err != nil || len(sum) != sha256.Size || hex.EncodeToString(sum) != bodySHA256:
		return fmt.Errorf("%w: statement: body_sha256 is not 64 lowercase hex digits", ErrSignature)
	}
	return nil
}

// open is Open up to the statement, which it returns as it was signed under
// context.
func (v *Verifier) open(context, header string) (statement []byte, keyID string, err error) {
	fail := func(format string, a ...any) ([]byte, string, error) {
		return nil, "", fmt.Errorf("%w: "+format, append([]any{ErrSignature}, a...)...)
	}
	switch {
	case header == "":
		return fail("the answer has no %s header: the source does not sign its feed (replication.signing_key_envs), or something on the way removed the header", HeaderSignature)
	case len(header) > maxSignatureHeader:
		return fail("%s is %d bytes, over %d", HeaderSignature, len(header), maxSignatureHeader)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(header)
	if err != nil {
		return fail("%s is not base64", HeaderSignature)
	}
	var env envelope
	if err := decodeStrict(raw, &env); err != nil {
		return fail("%s: %v", HeaderSignature, err)
	}
	if len(env.Statement) == 0 || len(env.Signatures) == 0 || len(env.Signatures) > config.MaxReplicationKeys {
		return fail("%s needs a statement and 1 to %d signatures, has %d", HeaderSignature, config.MaxReplicationKeys, len(env.Signatures))
	}
	for i, s := range env.Signatures {
		id, err := hex.DecodeString(s.KeyID)
		switch {
		case s.Alg != bundle.AlgEd25519:
			return fail("signature %d: algorithm %q is not %q", i+1, s.Alg, bundle.AlgEd25519)
		case err != nil || len(id) != sha256.Size || hex.EncodeToString(id) != s.KeyID:
			return fail("signature %d: key id is not 64 lowercase hex digits", i+1)
		case len(s.Sig) != ed25519.SignatureSize:
			return fail("signature %d: has %d bytes, not %d", i+1, len(s.Sig), ed25519.SignatureSize)
		}
	}
	msg := append([]byte(context), env.Statement...)
	for _, s := range env.Signatures {
		if k, ok := v.keys[s.KeyID]; ok && ed25519.Verify(k, msg, s.Sig) {
			keyID = s.KeyID
			break
		}
	}
	if keyID == "" {
		return fail("no signature verifies under a trusted key (%d signatures, %d trusted keys)", len(env.Signatures), len(v.keys))
	}
	return env.Statement, keyID, nil
}

// decodeStrict decodes the one JSON object b into v, refusing unknown
// fields and trailing data.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// newNonce returns a nonce for one feed request.
func newNonce() string { return rand.Text() }

// sealedPage is a feed answer whose statement verified: the digest the
// source signed for its body, and the digest of what was read of it.
// A nil *sealedPage is an answer the target does not verify.
type sealedPage struct {
	want  string
	hash  hash.Hash
	after int64
}

// hashingBody hashes a response body as it is read.
type hashingBody struct {
	io.Reader
	io.Closer
}

// openSigned is the target's check of a feed answer before its body is
// read (ADR 0058 section 3). Without trusted keys it does nothing. With
// them, resp must carry a statement signed by one, for the request the
// target made (the cursor after, the page size, bootstrap or -1, and
// nonce); the install id and cursor headers of resp are then replaced by
// the statement's values, so nothing a relay could have changed is read,
// and the body is hashed as it is read for verifyBody.
func (p *Puller) openSigned(resp *http.Response, after, bootstrap int64, nonce string) (*sealedPage, error) {
	if p.verifier == nil {
		return nil, nil //nolint:nilnil // No trusted keys: the page is not checked.
	}
	st, keyID, err := p.verifier.Open(resp.Header.Get(HeaderSignature))
	if err != nil {
		return nil, fmt.Errorf("%w (page after %d of %s)", err, after, p.rp.SourceURL)
	}
	var diff string
	switch {
	case st.Repo != p.source:
		diff = fmt.Sprintf("repository %q, asked for %q", st.Repo, p.source)
	case st.After != after:
		diff = fmt.Sprintf("the cursor %d, asked with %d", st.After, after)
	case st.Limit != p.rp.PageSize:
		diff = fmt.Sprintf("a page of %d, asked for %d", st.Limit, p.rp.PageSize)
	case st.Bootstrap != bootstrap:
		diff = fmt.Sprintf("bootstrap %d, sent %d", st.Bootstrap, bootstrap)
	case st.Nonce != nonce:
		diff = "another request (the nonce differs): an earlier answer was sent again"
	}
	if diff != "" {
		return nil, fmt.Errorf("%w: %s signed a page for %s (key %s)", ErrSignature, p.rp.SourceURL, diff, keyID)
	}
	h := resp.Header
	h.Set(HeaderInstallID, st.InstallID)
	h.Set(HeaderNext, strconv.FormatInt(st.Next, 10))
	h.Set(HeaderHead, strconv.FormatInt(st.Head, 10))
	h.Set(HeaderHorizon, strconv.FormatInt(st.Horizon, 10))
	sp := &sealedPage{want: st.BodySHA256, hash: sha256.New(), after: after}
	resp.Body = hashingBody{Reader: io.TeeReader(resp.Body, sp.hash), Closer: resp.Body}
	return sp, nil
}

// verifyBody checks, once the body has been read to its end, that it is
// the body the source signed.
func (s *sealedPage) verifyBody() error {
	if s == nil {
		return nil
	}
	if got := hex.EncodeToString(s.hash.Sum(nil)); got != s.want {
		return fmt.Errorf("%w: the body of the page after %d has SHA-256 %s, the source signed %s: it was changed on the way",
			ErrSignature, s.after, got, s.want)
	}
	return nil
}
