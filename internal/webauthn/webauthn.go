// Package webauthn verifies what a WebAuthn authenticator (a security key, a
// passkey) answers at registration and at sign-in, as a relying party does
// (W3C Web Authentication Level 3, sections 7.1 and 7.2; ADR 0142).
//
// It is the verification only: no state, no HTTP, no storage. The caller
// makes the challenge, remembers it for one ceremony, and stores the
// Credential and its counter.
//
// What it accepts, and nothing else:
//   - keys of ES256 (P-256), EdDSA (Ed25519) and RS256 (2048 bits or more);
//   - attestation "none", and "packed" self attestation, which proves only
//     that whoever registered has the key. No attestation is trusted to say
//     which make of authenticator it is, so there is no trust store;
//   - client data of exactly the expected origin, never of a frame of
//     another site.
//
// Invariants: every refusal is an error wrapping ErrRefused; no input makes
// it panic or allocate without bound (Max* limit what is looked at).
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"
)

// Limits of what is parsed, in bytes.
const (
	MaxClientData  = 4 << 10
	MaxAttestation = 16 << 10
	MaxAuthData    = 8 << 10
	MaxSignature   = 1 << 10
	// MaxCredentialID is the longest credential ID the standard allows.
	MaxCredentialID = 1023
	// ChallengeBytes is the least length of a challenge.
	ChallengeBytes = 16
)

// COSE algorithm identifiers of the keys accepted.
const (
	ES256 = -7
	EdDSA = -8
	RS256 = -257
)

// Algorithms are the accepted algorithms, in the order to offer them.
func Algorithms() []int { return []int{ES256, EdDSA, RS256} }

// ErrRefused is wrapped by every error of a registration or assertion that
// does not verify.
var ErrRefused = errors.New("webauthn: refused")

// ErrCounter is the refusal of an assertion whose signature counter did not
// rise: a sign that the key was copied. It wraps ErrRefused.
var ErrCounter = fmt.Errorf("%w: the signature counter did not rise, as that of a copied key", ErrRefused)

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// RelyingParty is the site as the browser sees it.
//
// Invariants: ID is a host name, the one of Origin or a parent domain of it;
// Origin is scheme://host[:port] with nothing after it.
type RelyingParty struct {
	ID     string
	Origin string
	// RequireUserVerification refuses an answer whose authenticator did not
	// verify the user itself (PIN, fingerprint).
	RequireUserVerification bool
}

// Credential is a registered key.
type Credential struct {
	ID []byte
	// PublicKey is the key in PKIX, ASN.1 DER form, and Algorithm its COSE
	// algorithm.
	PublicKey []byte
	Algorithm int
	// SignCount is the authenticator's signature counter, 0 for one that
	// has none.
	SignCount uint32
	// AAGUID is what the authenticator says its make is; not verified.
	AAGUID [16]byte
	// BackupEligible is whether the key can leave the authenticator (a
	// synced passkey). It never changes for a credential.
	BackupEligible bool
	// UserVerified is whether the authenticator verified the user.
	UserVerified bool
}

// Flags of authenticator data.
const (
	flagUP = 1 << 0
	flagUV = 1 << 2
	flagBE = 1 << 3
	flagBS = 1 << 4
	flagAT = 1 << 6
	flagED = 1 << 7
)

// decoding is strict CBOR: no duplicate keys, indefinite lengths or tags, and
// little nesting.
var decoding = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  8,
		MaxArrayElements: 64,
		MaxMapPairs:      64,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
	TopOrigin   string `json:"topOrigin"`
}

// checkClientData checks the client data of a ceremony of kind typ and
// returns its hash.
func (rp RelyingParty) checkClientData(raw []byte, typ string, challenge []byte) ([sha256.Size]byte, error) {
	var none [sha256.Size]byte
	if len(challenge) < ChallengeBytes {
		return none, fmt.Errorf("webauthn: a challenge of %d bytes is too short", len(challenge))
	}
	if len(raw) == 0 || len(raw) > MaxClientData {
		return none, refuse("client data of %d bytes", len(raw))
	}
	var c clientData
	if err := json.Unmarshal(raw, &c); err != nil {
		return none, refuse("client data is not JSON")
	}
	got, err := base64.RawURLEncoding.DecodeString(c.Challenge)
	switch {
	case c.Type != typ:
		return none, refuse("client data is of type %q, not %q", c.Type, typ)
	case err != nil || subtle.ConstantTimeCompare(got, challenge) != 1:
		return none, refuse("the challenge is not the one of this request")
	case c.Origin != rp.Origin:
		return none, refuse("the answer was made for the origin %q, not %q", c.Origin, rp.Origin)
	case c.CrossOrigin || c.TopOrigin != "":
		return none, refuse("the answer was made in a frame of another site")
	}
	return sha256.Sum256(raw), nil
}

// authData is parsed authenticator data.
type authData struct {
	flags byte
	count uint32
	// With flagAT:
	aaguid [16]byte
	id     []byte
	key    publicKey
}

// parseAuthData parses authenticator data and checks what does not depend on
// the ceremony: the relying party, the flags, and that nothing is left over.
func (rp RelyingParty) parseAuthData(raw []byte) (authData, error) {
	var a authData
	if len(raw) < 37 || len(raw) > MaxAuthData {
		return a, refuse("authenticator data of %d bytes", len(raw))
	}
	if want := sha256.Sum256([]byte(rp.ID)); subtle.ConstantTimeCompare(raw[:32], want[:]) != 1 {
		return a, refuse("the answer was made for another site than %q", rp.ID)
	}
	a.flags, a.count = raw[32], binary.BigEndian.Uint32(raw[33:37])
	switch {
	case a.flags&flagUP == 0:
		return a, refuse("the user was not present")
	case rp.RequireUserVerification && a.flags&flagUV == 0:
		return a, refuse("the authenticator did not verify the user (PIN or fingerprint), which this server requires")
	case a.flags&flagBS != 0 && a.flags&flagBE == 0:
		return a, refuse("the key is said to be backed up and not to allow it")
	}
	rest := raw[37:]
	if a.flags&flagAT != 0 {
		if len(rest) < 18 {
			return a, refuse("authenticator data ends within the credential")
		}
		copy(a.aaguid[:], rest[:16])
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > MaxCredentialID || n > len(rest) {
			return a, refuse("a credential ID of %d bytes", n)
		}
		a.id, rest = bytes.Clone(rest[:n]), rest[n:]
		var err error
		if a.key, rest, err = parseKey(rest); err != nil {
			return a, err
		}
	}
	if a.flags&flagED != 0 {
		var ext map[string]cbor.RawMessage
		var err error
		if rest, err = decoding.UnmarshalFirst(rest, &ext); err != nil {
			return a, refuse("the extensions are not a CBOR map")
		}
	}
	if len(rest) != 0 {
		return a, refuse("%d bytes after the authenticator data", len(rest))
	}
	return a, nil
}

// publicKey is a credential's key.
type publicKey struct {
	alg int
	key crypto.PublicKey
}

type coseKey struct {
	Kty int             `cbor:"1,keyasint"`
	Alg int             `cbor:"3,keyasint"`
	P1  cbor.RawMessage `cbor:"-1,keyasint"` // crv, or n of RSA
	P2  cbor.RawMessage `cbor:"-2,keyasint"` // x, or e of RSA
	P3  cbor.RawMessage `cbor:"-3,keyasint"` // y
}

// parseKey parses the COSE key that b begins with and returns what follows.
func parseKey(b []byte) (publicKey, []byte, error) {
	var c coseKey
	rest, err := decoding.UnmarshalFirst(b, &c)
	if err != nil {
		return publicKey{}, nil, refuse("the key is not a COSE key")
	}
	bad := refuse("the key is not one of ES256 on P-256, EdDSA on Ed25519 or RS256 of 2048 bits or more")
	integer := func(raw cbor.RawMessage) (v int) {
		if decoding.Unmarshal(raw, &v) != nil {
			return 0
		}
		return v
	}
	octets := func(raw cbor.RawMessage) (v []byte) {
		if decoding.Unmarshal(raw, &v) != nil {
			return nil
		}
		return v
	}
	switch {
	case c.Kty == 2 && c.Alg == ES256:
		x, y := octets(c.P2), octets(c.P3)
		if integer(c.P1) != 1 || len(x) != 32 || len(y) != 32 {
			return publicKey{}, nil, bad
		}
		// Refuses a point that is not on the curve.
		k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return publicKey{}, nil, bad
		}
		return publicKey{alg: ES256, key: k}, rest, nil
	case c.Kty == 1 && c.Alg == EdDSA:
		x := octets(c.P2)
		if integer(c.P1) != 6 || len(x) != ed25519.PublicKeySize {
			return publicKey{}, nil, bad
		}
		return publicKey{alg: EdDSA, key: ed25519.PublicKey(x)}, rest, nil
	case c.Kty == 3 && c.Alg == RS256:
		n, e := new(big.Int).SetBytes(octets(c.P1)), new(big.Int).SetBytes(octets(c.P2))
		if n.BitLen() < 2048 || n.BitLen() > 8192 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
			return publicKey{}, nil, bad
		}
		return publicKey{alg: RS256, key: &rsa.PublicKey{N: n, E: int(e.Int64())}}, rest, nil
	}
	return publicKey{}, nil, bad
}

// verify checks sig over msg.
func (k publicKey) verify(msg, sig []byte) bool {
	if len(sig) == 0 || len(sig) > MaxSignature {
		return false
	}
	sum := sha256.Sum256(msg)
	switch key := k.key.(type) {
	case *ecdsa.PublicKey:
		return k.alg == ES256 && ecdsa.VerifyASN1(key, sum[:], sig)
	case ed25519.PublicKey:
		return k.alg == EdDSA && ed25519.Verify(key, msg, sig)
	case *rsa.PublicKey:
		return k.alg == RS256 && rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) == nil
	}
	return false
}

// storedKey is the key of a stored Credential.
func storedKey(c Credential) (publicKey, error) {
	key, err := x509.ParsePKIXPublicKey(c.PublicKey)
	if err != nil {
		return publicKey{}, fmt.Errorf("webauthn: stored key: %w", err)
	}
	k := publicKey{alg: c.Algorithm, key: key}
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		if c.Algorithm == ES256 && key.Curve == elliptic.P256() {
			return k, nil
		}
	case ed25519.PublicKey:
		if c.Algorithm == EdDSA {
			return k, nil
		}
	case *rsa.PublicKey:
		if c.Algorithm == RS256 && key.N.BitLen() >= 2048 {
			return k, nil
		}
	}
	return publicKey{}, fmt.Errorf("webauthn: stored key is not one of algorithm %d", c.Algorithm)
}

// Attestation is what navigator.credentials.create answered.
type Attestation struct {
	ClientDataJSON    []byte
	AttestationObject []byte
}

type attestationObject struct {
	Fmt      string                     `cbor:"fmt"`
	AttStmt  map[string]cbor.RawMessage `cbor:"attStmt"`
	AuthData []byte                     `cbor:"authData"`
}

// Register verifies a registration made for challenge and returns the new
// credential.
func (rp RelyingParty) Register(a Attestation, challenge []byte) (Credential, error) {
	hash, err := rp.checkClientData(a.ClientDataJSON, "webauthn.create", challenge)
	if err != nil {
		return Credential{}, err
	}
	if len(a.AttestationObject) == 0 || len(a.AttestationObject) > MaxAttestation {
		return Credential{}, refuse("an attestation of %d bytes", len(a.AttestationObject))
	}
	var obj attestationObject
	if err := decoding.Unmarshal(a.AttestationObject, &obj); err != nil {
		return Credential{}, refuse("the attestation is not CBOR as the standard has it")
	}
	d, err := rp.parseAuthData(obj.AuthData)
	if err != nil {
		return Credential{}, err
	}
	if d.flags&flagAT == 0 {
		return Credential{}, refuse("the answer has no credential")
	}
	switch obj.Fmt {
	case "none":
		if len(obj.AttStmt) != 0 {
			return Credential{}, refuse("attestation %q with a statement", obj.Fmt)
		}
	case "packed":
		// Self attestation only: signed with the new key itself.
		var alg int
		var sig []byte
		if len(obj.AttStmt) != 2 || decoding.Unmarshal(obj.AttStmt["alg"], &alg) != nil || decoding.Unmarshal(obj.AttStmt["sig"], &sig) != nil {
			return Credential{}, refuse("an attestation with a certificate is not accepted: none was asked for, and none is trusted")
		}
		if alg != d.key.alg || !d.key.verify(append(bytes.Clone(obj.AuthData), hash[:]...), sig) {
			return Credential{}, refuse("the self attestation is not signed with the new key")
		}
	default:
		return Credential{}, refuse("attestation %q is not accepted: none was asked for, and none is trusted", obj.Fmt)
	}
	der, err := x509.MarshalPKIXPublicKey(d.key.key)
	if err != nil {
		return Credential{}, fmt.Errorf("webauthn: encode the key: %w", err)
	}
	return Credential{ID: d.id, PublicKey: der, Algorithm: d.key.alg, SignCount: d.count, AAGUID: d.aaguid,
		BackupEligible: d.flags&flagBE != 0, UserVerified: d.flags&flagUV != 0}, nil
}

// Assertion is what navigator.credentials.get answered.
type Assertion struct {
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

// Result is what a verified assertion says.
type Result struct {
	// SignCount is the counter to store in place of the credential's.
	SignCount    uint32
	UserVerified bool
	// BackedUp is whether the key is on more than one device now.
	BackedUp bool
}

// Assert verifies an assertion made for challenge with the stored credential
// c. An answer whose counter did not rise above c.SignCount is ErrCounter,
// unless both are 0: such an authenticator has no counter.
func (rp RelyingParty) Assert(a Assertion, challenge []byte, c Credential) (Result, error) {
	key, err := storedKey(c)
	if err != nil {
		return Result{}, err
	}
	hash, err := rp.checkClientData(a.ClientDataJSON, "webauthn.get", challenge)
	if err != nil {
		return Result{}, err
	}
	d, err := rp.parseAuthData(a.AuthenticatorData)
	if err != nil {
		return Result{}, err
	}
	switch {
	case d.flags&flagAT != 0:
		return Result{}, refuse("an assertion with a new credential in it")
	case (d.flags&flagBE != 0) != c.BackupEligible:
		return Result{}, refuse("whether the key can be backed up has changed, which it never does")
	case !key.verify(append(bytes.Clone(a.AuthenticatorData), hash[:]...), a.Signature):
		return Result{}, refuse("the signature is not one of this key")
	case (d.count != 0 || c.SignCount != 0) && d.count <= c.SignCount:
		return Result{}, ErrCounter
	}
	return Result{SignCount: d.count, UserVerified: d.flags&flagUV != 0, BackedUp: d.flags&flagBS != 0}, nil
}
