package sigstore_test

import (
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// VerifyChain accepts a genuine keyless bundle over the artifact from any
// signer, and refuses what does not chain to the root, covers other bytes,
// or is signed with a key.
func TestVerifyChain(t *testing.T) {
	fs, tr := testSigstore(t)
	v := sigstore.NewVerifier(tr)
	other, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.Attest(attacker, provenance(), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := key.Attest(provenance(), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := fs.SignBlob(attacker, artifact, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		bundle []byte
		d      sigstore.Digest
		want   error
	}{
		"any identity":      {mustAttest(t, attacker, provenance(), fakesigstore.Options{}), sha256Of(artifact), nil},
		"message signature": {blob, sha256Of(artifact), nil},
		"other bytes":       {mustAttest(t, release, provenance(), fakesigstore.Options{}), sha256Of([]byte("x")), sigstore.ErrUnverified},
		"another sigstore":  {foreign, sha256Of(artifact), sigstore.ErrUnverified},
		"tampered":          {tamper(t, mustAttest(t, release, provenance(), fakesigstore.Options{})), sha256Of(artifact), sigstore.ErrUnverified},
		"key-signed":        {keyed, sha256Of(artifact), sigstore.ErrUnverified},
		"not a bundle":      {[]byte("{}"), sha256Of(artifact), sigstore.ErrInvalidBundle},
		"invalid digest":    {blob, sigstore.Digest{Algorithm: "md5"}, sigstore.ErrInvalidPolicy},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := v.VerifyChain(tc.bundle, tc.d)
			if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if err == nil && (res.TrustedRootID != tr.ID || res.Signer.Subject != attacker.Subject) {
				t.Errorf("result = %+v", res)
			}
		})
	}
}
