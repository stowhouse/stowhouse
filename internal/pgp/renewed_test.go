package pgp_test

import (
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestVerifyDetachedRenewed: a signature made before the key's expiry was
// moved counts, and one made while the key was not valid does not.
func TestVerifyDetachedRenewed(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Now().Truncate(time.Second)
	created, signed := now.Add(-100*day), now.Add(-90*day)
	msg := []byte("checksums")
	for name, tc := range map[string]struct {
		hash     crypto.Hash
		at       time.Time
		lifetime time.Duration // of the renewed key; 0: not renewed
		msg      string
		want     error
	}{
		"not renewed":            {at: signed, msg: "checksums"},
		"renewed":                {at: signed, lifetime: 300 * day, msg: "checksums"},
		"renewed, expired since": {at: signed, lifetime: 95 * day, msg: "checksums"},
		"expired when it signed": {at: signed, lifetime: 5 * day, msg: "checksums", want: pgp.ErrBadSignature},
		"before the key":         {at: created.Add(-day), lifetime: 300 * day, msg: "checksums", want: pgp.ErrBadSignature},
		"in the future":          {at: now.Add(day), lifetime: 300 * day, msg: "checksums", want: pgp.ErrBadSignature},
		"weak hash":              {hash: crypto.SHA1, at: signed, lifetime: 300 * day, msg: "checksums", want: pgp.ErrBadSignature},
		"another message":        {at: signed, lifetime: 300 * day, msg: "other", want: pgp.ErrBadSignature},
	} {
		t.Run(name, func(t *testing.T) {
			key := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: created, Lifetime: 30 * day, Hash: tc.hash})
			sig := key.DetachSignAt(t, msg, tc.at)
			if tc.lifetime > 0 {
				key.Renew(t, now.Add(-day), tc.lifetime)
			}
			ring, err := pgp.ParseKeyring(key.ArmoredPublicKey(t))
			if err != nil {
				t.Fatal(err)
			}
			got, err := ring.VerifyDetachedRenewed([]byte(tc.msg), sig, now)
			if !errors.Is(err, tc.want) || err == nil && (got.Fingerprint != ring.Fingerprints()[0] || !got.Created.Equal(tc.at)) {
				t.Errorf("%+v, %v; want %v", got, err, tc.want)
			}
			if _, err := ring.VerifyDetached([]byte(tc.msg), sig, now); tc.lifetime > 0 && err == nil {
				t.Error("VerifyDetached takes it too")
			}
		})
	}
	for name, reason := range map[string]packet.ReasonForRevocation{
		"no reason": packet.NoReason, "superseded": packet.KeySuperseded, "compromised": packet.KeyCompromised, "retired": packet.KeyRetired,
	} {
		t.Run("revoked: "+name, func(t *testing.T) {
			key := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Created: created, Lifetime: 30 * day})
			before, after := key.DetachSignAt(t, msg, signed), key.DetachSignAt(t, msg, now.Add(-day/2))
			key.Renew(t, now.Add(-2*day), 300*day)
			key.Revoke(t, now.Add(-day), reason)
			ring, err := pgp.ParseKeyring(key.ArmoredPublicKey(t))
			if err != nil {
				t.Fatal(err)
			}
			for when, sig := range map[string][]byte{"before": before, "after": after} {
				if got, err := ring.VerifyDetachedRenewed(msg, sig, now); err == nil {
					t.Errorf("signed %s the revocation: %+v", when, got)
				}
			}
		})
	}
	other, err := pgp.ParseKeyring(testutil.NewPGPKey(t).ArmoredPublicKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.VerifyDetachedRenewed(msg, testutil.NewPGPKey(t).DetachSign(t, msg, false), now); !errors.Is(err, pgp.ErrUnknownKey) {
		t.Errorf("another key: %v", err)
	}
}
