package pgp_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/stowhouse/stowhouse/internal/pgp"
)

// TestSignatureHasChecksum: a signature by one key also carries the CRC
// line. Without it GnuPG before 2.4 (EL 8 and 9) reads no data from a block
// whose base64 ends without padding, as one by an RSA 3072 key does.
func TestSignatureHasChecksum(t *testing.T) {
	now := time.Now()
	e, err := openpgp.NewEntity("t", "", "t@example.com", &packet.Config{RSABits: 3072, Time: func() time.Time { return now.Add(-time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	var key bytes.Buffer
	w, err := armor.Encode(&key, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SerializePrivate(w, nil); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	s, err := pgp.ParseSigningKey(key.Bytes(), now)
	if err != nil {
		t.Fatal(err)
	}
	text := []byte("Suite: stable\n")
	detached, err := s.DetachSign(text, now)
	if err != nil {
		t.Fatal(err)
	}
	inline, err := s.Clearsign(text, now)
	if err != nil {
		t.Fatal(err)
	}
	for what, b := range map[string][]byte{"detached": detached, "clearsigned": inline} {
		lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
		if l := lines[len(lines)-2]; len(l) != 5 || l[0] != '=' {
			t.Errorf("%s: %q is no checksum line:\n%s", what, l, b)
		}
	}
}
