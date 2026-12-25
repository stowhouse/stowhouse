package webauthn_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/webauthn"
)

const (
	origin = "https://stowhouse.example.com"
	rpID   = "stowhouse.example.com"
)

var (
	rp        = webauthn.RelyingParty{ID: rpID, Origin: origin}
	challenge = bytes.Repeat([]byte{7}, 32)
)

func register(t *testing.T, k *testutil.SoftKey) webauthn.Credential {
	t.Helper()
	cd, att := k.Create(t, challenge)
	c, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: att}, challenge)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func assert(t *testing.T, party webauthn.RelyingParty, k *testutil.SoftKey, with []byte, c webauthn.Credential) (webauthn.Result, error) {
	t.Helper()
	cd, ad, sig := k.Get(t, with)
	return party.Assert(webauthn.Assertion{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}, challenge, c)
}

func TestRegisterAndAssert(t *testing.T) {
	for _, format := range []string{"none", "packed"} {
		k := testutil.NewSoftKey(t, origin, rpID)
		k.Format, k.UserVerified, k.BackupEligible = format, true, true
		c := register(t, k)
		if !bytes.Equal(c.ID, k.ID) || c.Algorithm != webauthn.ES256 || c.SignCount != 0 || !c.BackupEligible || !c.UserVerified {
			t.Fatalf("%s: credential = %+v", format, c)
		}
		k.BackedUp = true
		for want := uint32(1); want <= 2; want++ {
			got, err := assert(t, rp, k, challenge, c)
			if err != nil || got.SignCount != want || !got.UserVerified || !got.BackedUp {
				t.Fatalf("%s: assertion %d = %+v, %v", format, want, got, err)
			}
			c.SignCount = got.SignCount
		}
	}
}

// TestRegisterRefuses: a registration that is not for this site, this
// request or a key of its own is refused.
func TestRegisterRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		edit  func(k *testutil.SoftKey)
		party webauthn.RelyingParty
		with  []byte
		want  string
	}{
		"another origin":           {func(k *testutil.SoftKey) { k.Origin = "https://stowhouse.example.com.evil.example" }, rp, challenge, "origin"},
		"the origin with a path":   {func(k *testutil.SoftKey) { k.Origin = origin + "/" }, rp, challenge, "origin"},
		"http":                     {func(k *testutil.SoftKey) { k.Origin = "http://stowhouse.example.com" }, rp, challenge, "origin"},
		"another relying party":    {func(k *testutil.SoftKey) { k.RPID = "example.com" }, rp, challenge, "another site"},
		"another challenge":        {func(*testutil.SoftKey) {}, rp, bytes.Repeat([]byte{8}, 32), "challenge"},
		"a frame of another site":  {func(k *testutil.SoftKey) { k.CrossOrigin = true }, rp, challenge, "frame"},
		"user not present":         {func(k *testutil.SoftKey) { k.NotPresent = true }, rp, challenge, "not present"},
		"user not verified":        {func(*testutil.SoftKey) {}, webauthn.RelyingParty{ID: rpID, Origin: origin, RequireUserVerification: true}, challenge, "verify the user"},
		"backed up, not eligible":  {func(k *testutil.SoftKey) { k.BackedUp = true }, rp, challenge, "backed up"},
		"an attestation not known": {func(k *testutil.SoftKey) { k.Format = "fido-u2f" }, rp, challenge, "not accepted"},
		"self attestation of another key": {func(k *testutil.SoftKey) {
			k.Format, k.SignWith = "packed", testutil.NewSoftKey(t, origin, rpID).Key
		}, rp, challenge, "not signed with the new key"},
	} {
		t.Run(name, func(t *testing.T) {
			k := testutil.NewSoftKey(t, origin, rpID)
			tt.edit(k)
			cd, att := k.Create(t, tt.with)
			_, err := tt.party.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: att}, challenge)
			if !errors.Is(err, webauthn.ErrRefused) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Register = %v, want a refusal with %q", err, tt.want)
			}
		})
	}
}

func TestRegisterRefusesAnAssertion(t *testing.T) {
	k := testutil.NewSoftKey(t, origin, rpID)
	cd, _, _ := k.Get(t, challenge)
	_, att := k.Create(t, challenge)
	if _, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: att}, challenge); !errors.Is(err, webauthn.ErrRefused) {
		t.Errorf("client data of an assertion: %v", err)
	}
	if _, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: att}, []byte("short")); err == nil || errors.Is(err, webauthn.ErrRefused) {
		t.Errorf("a short challenge of the caller: %v", err)
	}
}

// TestAssertRefuses: an assertion that is not for this site and request, not
// of this key, or of a key that seems copied is refused.
func TestAssertRefuses(t *testing.T) {
	strict := webauthn.RelyingParty{ID: rpID, Origin: origin, RequireUserVerification: true}
	for name, tt := range map[string]struct {
		edit  func(k *testutil.SoftKey)
		party webauthn.RelyingParty
		with  []byte
		want  string
	}{
		"another origin":          {func(k *testutil.SoftKey) { k.Origin = "https://evil.example" }, rp, challenge, "origin"},
		"another port":            {func(k *testutil.SoftKey) { k.Origin = origin + ":8443" }, rp, challenge, "origin"},
		"another relying party":   {func(k *testutil.SoftKey) { k.RPID = "evil.example" }, rp, challenge, "another site"},
		"another challenge":       {func(*testutil.SoftKey) {}, rp, bytes.Repeat([]byte{9}, 32), "challenge"},
		"a frame of another site": {func(k *testutil.SoftKey) { k.CrossOrigin = true }, rp, challenge, "frame"},
		"user not present":        {func(k *testutil.SoftKey) { k.NotPresent = true }, rp, challenge, "not present"},
		"user not verified":       {func(*testutil.SoftKey) {}, strict, challenge, "verify the user"},
		"another key's signature": {func(k *testutil.SoftKey) { k.SignWith = testutil.NewSoftKey(t, origin, rpID).Key }, rp, challenge, "signature"},
		"the counter stands":      {func(k *testutil.SoftKey) { k.Count, k.NoCounter = 5, true }, rp, challenge, "counter"},
		"the counter fell":        {func(k *testutil.SoftKey) { k.Count = 2 }, rp, challenge, "counter"},
		"backup eligibility":      {func(k *testutil.SoftKey) { k.BackupEligible = true }, rp, challenge, "backed up"},
	} {
		t.Run(name, func(t *testing.T) {
			k := testutil.NewSoftKey(t, origin, rpID)
			c := register(t, k)
			c.SignCount = 5
			k.Count = 5
			tt.edit(k)
			_, err := assert(t, tt.party, k, tt.with, c)
			if !errors.Is(err, webauthn.ErrRefused) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Assert = %v, want a refusal with %q", err, tt.want)
			}
			if got := errors.Is(err, webauthn.ErrCounter); got != strings.HasPrefix(name, "the counter") {
				t.Errorf("ErrCounter = %v", got)
			}
		})
	}
}

// An authenticator without a counter always says 0, and is accepted.
func TestAssertWithoutCounter(t *testing.T) {
	k := testutil.NewSoftKey(t, origin, rpID)
	k.NoCounter = true
	c := register(t, k)
	for range 2 {
		if got, err := assert(t, rp, k, challenge, c); err != nil || got.SignCount != 0 {
			t.Fatalf("Assert = %+v, %v", got, err)
		}
	}
	// One that had a counter and says 0 now is refused.
	c.SignCount = 3
	if _, err := assert(t, rp, k, challenge, c); !errors.Is(err, webauthn.ErrCounter) {
		t.Errorf("a counter back at 0: %v", err)
	}
}

func TestAssertRefusesTamperedData(t *testing.T) {
	k := testutil.NewSoftKey(t, origin, rpID)
	c := register(t, k)
	cd, ad, sig := k.Get(t, challenge)
	for name, a := range map[string]webauthn.Assertion{
		"a changed counter":       {ClientDataJSON: cd, AuthenticatorData: append(bytes.Clone(ad[:36]), 9), Signature: sig},
		"bytes after the data":    {ClientDataJSON: cd, AuthenticatorData: append(bytes.Clone(ad), 0), Signature: sig},
		"short data":              {ClientDataJSON: cd, AuthenticatorData: ad[:36], Signature: sig},
		"changed client data":     {ClientDataJSON: append(bytes.Clone(cd), ' '), AuthenticatorData: ad, Signature: sig},
		"no signature":            {ClientDataJSON: cd, AuthenticatorData: ad},
		"client data not JSON":    {ClientDataJSON: []byte("{"), AuthenticatorData: ad, Signature: sig},
		"client data too long":    {ClientDataJSON: append(bytes.Clone(cd), bytes.Repeat([]byte{' '}, webauthn.MaxClientData)...), AuthenticatorData: ad, Signature: sig},
		"a registration's flag":   {ClientDataJSON: cd, AuthenticatorData: append(append(bytes.Clone(ad[:32]), ad[32]|1<<6), ad[33:]...), Signature: sig},
		"an extension flag alone": {ClientDataJSON: cd, AuthenticatorData: append(append(bytes.Clone(ad[:32]), ad[32]|1<<7), ad[33:]...), Signature: sig},
	} {
		if _, err := rp.Assert(a, challenge, c); !errors.Is(err, webauthn.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same answer verifies as it was made, and not for a stored key of
	// another kind.
	if _, err := rp.Assert(webauthn.Assertion{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}, challenge, c); err != nil {
		t.Fatal(err)
	}
	c.Algorithm = webauthn.RS256
	if _, err := rp.Assert(webauthn.Assertion{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}, challenge, c); err == nil {
		t.Error("a stored P-256 key passed for RS256")
	}
}

// attestation is an attestation object of format none around a COSE key.
func attestation(t *testing.T, key map[int]any, after ...byte) (clientData, att []byte) {
	t.Helper()
	k := testutil.NewSoftKey(t, origin, rpID)
	clientData, _ = k.Create(t, challenge)
	h := sha256.Sum256([]byte(rpID))
	ad := append(h[:], 1|1<<6, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, 4)
	ad = append(ad, 1, 2, 3, 4)
	cose, err := cbor.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	ad = append(append(ad, cose...), after...)
	if att, err = cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad}); err != nil {
		t.Fatal(err)
	}
	return clientData, att
}

func TestKeys(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ec.PublicKey.Bytes()
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pub384, _ := p384.PublicKey.Bytes()
	edPub, edKey, _ := ed25519.GenerateKey(rand.Reader)
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // To be refused.
	if err != nil {
		t.Fatal(err)
	}
	offCurve := bytes.Clone(pub[33:65])
	offCurve[31] ^= 1
	e := []byte{1, 0, 1}
	for name, tt := range map[string]struct {
		key map[int]any
		ok  bool
	}{
		"ES256":                 {map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]}, true},
		"EdDSA":                 {map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(edPub)}, true},
		"RS256":                 {map[int]any{1: 3, 3: -257, -1: rs.N.Bytes(), -2: e}, true},
		"a point off the curve": {map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: offCurve}, false},
		"P-384":                 {map[int]any{1: 2, 3: -35, -1: 2, -2: pub384[1:49], -3: pub384[49:97]}, false},
		"P-384 called ES256":    {map[int]any{1: 2, 3: -7, -1: 2, -2: pub384[1:49], -3: pub384[49:97]}, false},
		"RSA of 1024 bits":      {map[int]any{1: 3, 3: -257, -1: small.N.Bytes(), -2: e}, false},
		"RSA with e = 1":        {map[int]any{1: 3, 3: -257, -1: rs.N.Bytes(), -2: []byte{1}}, false},
		"RS1":                   {map[int]any{1: 3, 3: -65535, -1: rs.N.Bytes(), -2: e}, false},
		"an EC key called RSA":  {map[int]any{1: 2, 3: -257, -1: 1, -2: pub[1:33], -3: pub[33:65]}, false},
		"no key":                {map[int]any{}, false},
	} {
		cd, att := attestation(t, tt.key)
		c, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: att}, challenge)
		if (err == nil) != tt.ok || err != nil && !errors.Is(err, webauthn.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil {
			continue
		}
		// What is stored verifies a signature of that key.
		k := testutil.NewSoftKey(t, origin, rpID)
		cdGet, ad, _ := k.Get(t, challenge)
		h := sha256.Sum256(cdGet)
		msg := append(bytes.Clone(ad), h[:]...)
		sum := sha256.Sum256(msg)
		var sig []byte
		switch name {
		case "ES256":
			sig, err = ecdsa.SignASN1(rand.Reader, ec, sum[:])
		case "EdDSA":
			sig = ed25519.Sign(edKey, msg)
		case "RS256":
			sig, err = rsa.SignPKCS1v15(rand.Reader, rs, crypto.SHA256, sum[:])
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rp.Assert(webauthn.Assertion{ClientDataJSON: cdGet, AuthenticatorData: ad, Signature: sig}, challenge, c); err != nil {
			t.Errorf("%s: assertion: %v", name, err)
		}
	}
}

func TestAttestationObjects(t *testing.T) {
	k := testutil.NewSoftKey(t, origin, rpID)
	pub, _ := k.Key.PublicKey.Bytes()
	key := map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]}
	cd, att := attestation(t, key, 0)
	if _, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: att}, challenge); !errors.Is(err, webauthn.ErrRefused) {
		t.Errorf("bytes after the key: %v", err)
	}
	cd, att = attestation(t, key)
	for name, b := range map[string][]byte{
		"empty":           nil,
		"not CBOR":        []byte("attestation"),
		"cut short":       att[:len(att)-5],
		"something after": append(bytes.Clone(att), 0),
		"too long":        append(bytes.Clone(att), make([]byte, webauthn.MaxAttestation)...),
		"indefinite":      {0xbf, 0xff},
	} {
		if _, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: b}, challenge); !errors.Is(err, webauthn.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without a credential in it.
	_, ad, _ := k.Get(t, challenge)
	none, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: none}, challenge); !errors.Is(err, webauthn.ErrRefused) {
		t.Errorf("no credential: %v", err)
	}
}

func FuzzRegister(f *testing.F) {
	f.Add([]byte(`{"type":"webauthn.create"}`), []byte{0xa0})
	f.Fuzz(func(t *testing.T, cd, att []byte) {
		if _, err := rp.Register(webauthn.Attestation{ClientDataJSON: cd, AttestationObject: att}, challenge); err == nil {
			t.Fatal("random bytes registered a key")
		}
	})
}
