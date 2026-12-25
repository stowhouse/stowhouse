package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// SoftKey is a WebAuthn authenticator in software, with one ES256 key, and
// the browser around it: it answers as navigator.credentials would. The
// fields can be changed between answers to make ones that must be refused.
type SoftKey struct {
	// ID is the credential ID.
	ID  []byte
	Key *ecdsa.PrivateKey
	// Origin and RPID are what the browser and the authenticator say the
	// site is.
	Origin, RPID string
	// Count is the signature counter, raised before each assertion unless
	// NoCounter is set, which leaves it as it is.
	Count     uint32
	NoCounter bool
	// UserVerified, BackupEligible and BackedUp are the flags.
	UserVerified, BackupEligible, BackedUp bool
	// NotPresent clears the user-present flag.
	NotPresent bool
	// CrossOrigin says the answer was made in a frame of another site.
	CrossOrigin bool
	// Format is the attestation format: "none" (the default), "packed" for
	// self attestation, or anything else, sent with an empty statement.
	Format string
	// SignWith signs in place of Key, if set: another key's signature.
	SignWith *ecdsa.PrivateKey
}

// NewSoftKey returns an authenticator for the site at origin with rpID.
func NewSoftKey(t testing.TB, origin, rpID string) *SoftKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &SoftKey{ID: id, Key: key, Origin: origin, RPID: rpID}
}

func (k *SoftKey) clientData(t testing.TB, typ string, challenge []byte) []byte {
	t.Helper()
	m := map[string]any{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": k.Origin}
	if k.CrossOrigin {
		m["crossOrigin"] = true
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (k *SoftKey) authData(t testing.TB, attested bool) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte(k.RPID))
	var flags byte
	for bit, on := range map[byte]bool{1 << 0: !k.NotPresent, 1 << 2: k.UserVerified, 1 << 3: k.BackupEligible, 1 << 4: k.BackedUp, 1 << 6: attested} {
		if on {
			flags |= bit
		}
	}
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, k.Count)
	if !attested {
		return out
	}
	out = append(out, make([]byte, 16)...)                      // AAGUID
	out = binary.BigEndian.AppendUint16(out, uint16(len(k.ID))) //nolint:gosec // Short.
	out = append(out, k.ID...)
	pub, err := k.Key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	return append(out, cose...)
}

func (k *SoftKey) sign(t testing.TB, authData, clientData []byte) []byte {
	t.Helper()
	key := k.Key
	if k.SignWith != nil {
		key = k.SignWith
	}
	h := sha256.Sum256(clientData)
	sum := sha256.Sum256(append(append([]byte{}, authData...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// Create answers navigator.credentials.create for challenge: the client data
// and the attestation object.
func (k *SoftKey) Create(t testing.TB, challenge []byte) (clientData, attestation []byte) {
	t.Helper()
	clientData = k.clientData(t, "webauthn.create", challenge)
	authData := k.authData(t, true)
	obj := map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData}
	switch k.Format {
	case "", "none":
	case "packed":
		obj["fmt"], obj["attStmt"] = "packed", map[string]any{"alg": -7, "sig": k.sign(t, authData, clientData)}
	default:
		obj["fmt"] = k.Format
	}
	attestation, err := cbor.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return clientData, attestation
}

// Get answers navigator.credentials.get for challenge: the client data, the
// authenticator data and the signature.
func (k *SoftKey) Get(t testing.TB, challenge []byte) (clientData, authData, sig []byte) {
	t.Helper()
	if !k.NoCounter {
		k.Count++
	}
	clientData = k.clientData(t, "webauthn.get", challenge)
	authData = k.authData(t, false)
	return clientData, authData, k.sign(t, authData, clientData)
}

// CreateJSON is Create as the page's script posts it.
func (k *SoftKey) CreateJSON(t testing.TB, challenge []byte) string {
	t.Helper()
	cd, att := k.Create(t, challenge)
	return softJSON(t, map[string]any{"id": b64(k.ID), "clientDataJSON": b64(cd), "attestationObject": b64(att)})
}

// GetJSON is Get as the page's script posts it.
func (k *SoftKey) GetJSON(t testing.TB, challenge []byte) string {
	t.Helper()
	cd, ad, sig := k.Get(t, challenge)
	return softJSON(t, map[string]any{"id": b64(k.ID), "clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func softJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
