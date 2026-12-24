package pgp_test

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Streamed content verifies as content in memory does, and an error reading
// it is not taken for a bad signature.
func TestVerifyDetachedReader(t *testing.T) {
	key := testutil.NewPGPKey(t)
	ring, err := pgp.ParseKeyring(key.ArmoredPublicKey(t))
	if err != nil {
		t.Fatal(err)
	}
	const content = "an artifact"
	sig := key.DetachSign(t, []byte(content), true)
	if s, err := ring.VerifyDetachedReader(iotest.OneByteReader(strings.NewReader(content)), sig, time.Now()); err != nil || s.Fingerprint == "" {
		t.Errorf("streamed: %+v, %v", s, err)
	}
	if _, err := ring.VerifyDetachedReader(strings.NewReader(content+"!"), sig, time.Now()); !errors.Is(err, pgp.ErrBadSignature) {
		t.Errorf("other content: err = %v, want ErrBadSignature", err)
	}
	broken := errors.New("disk on fire")
	_, err = ring.VerifyDetachedReader(io.MultiReader(strings.NewReader("an "), iotest.ErrReader(broken)), sig, time.Now())
	if !errors.Is(err, broken) || errors.Is(err, pgp.ErrBadSignature) {
		t.Errorf("unreadable content: err = %v, want the read error alone", err)
	}
}
