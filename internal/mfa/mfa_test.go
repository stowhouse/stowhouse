package mfa

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// rfcSecret is the SHA-1 secret of RFC 6238's appendix B and RFC 4226's
// appendix D.
var rfcSecret = []byte("12345678901234567890")

// TestCodeRFC6238 checks the SHA-1 vectors of RFC 6238, appendix B. They have
// 8 digits; a code of 6 is the same number modulo 10^6, so its last 6.
func TestCodeRFC6238(t *testing.T) {
	for unix, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		step := Step(time.Unix(unix, 0))
		if got := truncated(rfcSecret, step) % 100_000_000; got != atoi(want) {
			t.Errorf("T=%d: %08d, want %s", unix, got, want)
		}
		if got := Code(rfcSecret, step); got != want[2:] {
			t.Errorf("Code at %d = %s, want %s", unix, got, want[2:])
		}
	}
}

func atoi(s string) uint32 {
	var n uint32
	for _, c := range s {
		n = n*10 + uint32(c-'0') //nolint:gosec // A digit.
	}
	return n
}

// TestCodeRFC4226 checks the 6-digit vectors of RFC 4226, appendix D.
func TestCodeRFC4226(t *testing.T) {
	for i, want := range []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"} {
		if got := Code(rfcSecret, int64(i)); got != want {
			t.Errorf("Code of step %d = %s, want %s", i, got, want)
		}
	}
}

func TestMatch(t *testing.T) {
	now := time.Unix(1111111109, 0)
	cur := Step(now)
	for off, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		if step, ok := Match(rfcSecret, Code(rfcSecret, cur+off), now); ok != want || ok && step != cur+off {
			t.Errorf("code of step %+d: step %d, %t; want %t", off, step-cur, ok, want)
		}
	}
	c := Code(rfcSecret, cur)
	if _, ok := Match(rfcSecret, " "+c[:3]+" "+c[3:]+" ", now); !ok {
		t.Error("a code with a space is refused")
	}
	for _, bad := range []string{"", c[:5], c + "0", "abcdef", strings.Repeat("0", 1000)} {
		if _, ok := Match(rfcSecret, bad, now); ok {
			t.Errorf("%.10q matched", bad)
		}
	}
}

func TestSecretAndURI(t *testing.T) {
	a, err := NewSecret()
	b, err2 := NewSecret()
	if err != nil || err2 != nil || len(a) != SecretBytes || bytes.Equal(a, b) {
		t.Fatalf("NewSecret: %v %v, %d bytes", err, err2, len(a))
	}
	if got := Key(rfcSecret); got != "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ" {
		t.Errorf("Key = %q", got)
	}
	uri := URI("a & b: registry.example.com", "lee", rfcSecret)
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/a & b  registry.example.com:lee" ||
		u.Query().Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || u.Query().Get("issuer") != "a & b  registry.example.com" {
		t.Errorf("URI = %s", uri)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes, err := NewRecoveryCodes(7)
	if err != nil || len(codes) != RecoveryCodes || len(hashes) != RecoveryCodes {
		t.Fatalf("%d codes, %d hashes, %v", len(codes), len(hashes), err)
	}
	form := regexp.MustCompile(`^[a-z2-7]{4}(-[a-z2-7]{4}){3}$`)
	seen := map[string]bool{}
	for i, c := range codes {
		if !form.MatchString(c) || seen[c] {
			t.Errorf("code %d has the wrong form or is there twice", i)
		}
		seen[c] = true
		for _, typed := range []string{c, strings.ToUpper(c), strings.ReplaceAll(c, "-", ""), " " + strings.ReplaceAll(c, "-", " ")} {
			if h, ok := HashRecoveryCode(7, typed); !ok || h != hashes[i] {
				t.Errorf("code %d typed another way has another hash", i)
			}
		}
		if h, ok := HashRecoveryCode(8, c); !ok || h == hashes[i] {
			t.Error("another user's code has the same hash")
		}
	}
	for _, bad := range []string{"", "123456", codes[0] + "a", codes[0][:18], "0000-0000-0000-0000", strings.Repeat("a", 5000)} {
		if _, ok := HashRecoveryCode(7, bad); ok {
			t.Errorf("%.20q passes for a recovery code", bad)
		}
	}
}

func key(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, KeyBytes))
}

func ring(t *testing.T, keys ...string) *Keyring {
	t.Helper()
	k, err := NewKeyring(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeyring(t *testing.T) {
	old, both, next := ring(t, key(1)), ring(t, key(2)+"\n", key(1)), ring(t, key(2))
	sealed, err := old.SealSecret(7, rfcSecret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, rfcSecret) {
		t.Error("the secret is readable")
	}
	again, _ := old.SealSecret(7, rfcSecret)
	if bytes.Equal(sealed, again) {
		t.Error("sealing twice gives the same bytes")
	}
	for name, k := range map[string]*Keyring{"old": old, "both": both} {
		if got, err := k.OpenSecret(7, sealed); err != nil || !bytes.Equal(got, rfcSecret) {
			t.Errorf("%s: open: %v", name, err)
		}
	}
	if !old.Current(sealed) || both.Current(sealed) || (*Keyring)(nil).Current(sealed) {
		t.Error("Current does not say which key sealed")
	}
	refused := func(what string, k *Keyring, user int64, b []byte) {
		t.Helper()
		if _, err := k.OpenSecret(user, b); !errors.Is(err, ErrSealed) {
			t.Errorf("%s: %v, want ErrSealed", what, err)
		}
	}
	refused("without its key", next, 7, sealed)
	refused("without any key", nil, 7, sealed)
	refused("as another user", old, 8, sealed)
	for i := range sealed {
		b := bytes.Clone(sealed)
		b[i] ^= 1
		refused("with a flipped bit", old, 7, b)
	}
	for _, n := range []int{0, 1, headerBytes - 1, headerBytes, len(sealed) - 1} {
		refused("cut", old, 7, sealed[:n])
	}
}

// TestKeyringOpensOlder opens a value from before ADR 0124, when seal drew
// the nonce itself.
func TestKeyringOpensOlder(t *testing.T) {
	sealed, err := hex.DecodeString("016faf3d170ca1e5ec36f102fec3544fa5323c36ac2264a07dc9d594a179fddfd556cf25ed72189fba7c077ce6ce93f1755b475977bdd2994c")
	if err != nil {
		t.Fatal(err)
	}
	k := ring(t, key(1))
	if got, err := k.OpenSecret(7, sealed); err != nil || !bytes.Equal(got, rfcSecret) {
		t.Errorf("open: %v", err)
	}
	if now, err := k.SealSecret(7, rfcSecret); err != nil || len(now) != len(sealed) || !bytes.Equal(now[:headerBytes], sealed[:headerBytes]) {
		t.Errorf("the form has changed: %x, %v", now, err)
	}
}

func TestKeyringKeys(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for name, keys := range map[string][]string{"none": nil, "empty": {""}, "short": {short}, "not base64": {"a secret that is no key!"}, "twice": {key(1), key(1)}} {
		_, err := NewKeyring(keys...)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, k := range keys {
			if k != "" && strings.Contains(err.Error(), k) {
				t.Errorf("%s: the error quotes the key", name)
			}
		}
	}
}

func TestEnrolment(t *testing.T) {
	k := ring(t, key(1))
	now := time.Unix(1_800_000_000, 0)
	s, err := k.SealEnrolment(7, "session", rfcSecret, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.OpenEnrolment(7, "session", s, now); err != nil || !bytes.Equal(got, rfcSecret) {
		t.Fatalf("open: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(s)
	stored, _ := k.SealSecret(7, rfcSecret)
	for name, f := range map[string]func() error{
		"expired":         func() error { _, err := k.OpenEnrolment(7, "session", s, now.Add(time.Minute)); return err },
		"another session": func() error { _, err := k.OpenEnrolment(7, "other", s, now); return err },
		"another user":    func() error { _, err := k.OpenEnrolment(8, "session", s, now); return err },
		"not base64":      func() error { _, err := k.OpenEnrolment(7, "session", "%", now); return err },
		"empty":           func() error { _, err := k.OpenEnrolment(7, "session", "", now); return err },
		"as a stored one": func() error { _, err := k.OpenSecret(7, raw); return err },
		"a stored one": func() error {
			_, err := k.OpenEnrolment(7, "session", base64.RawURLEncoding.EncodeToString(stored), now)
			return err
		},
	} {
		if err := f(); !errors.Is(err, ErrSealed) {
			t.Errorf("%s: %v, want ErrSealed", name, err)
		}
	}
}

func TestChallenge(t *testing.T) {
	k := ring(t, key(1))
	now := time.Unix(1_800_000_000, 0)
	challenge := bytes.Repeat([]byte{3}, 32)
	s, err := k.SealChallenge("get", 7, "sign-in", challenge, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.OpenChallenge("get", 7, "sign-in", s, now); err != nil || !bytes.Equal(got, challenge) {
		t.Fatalf("open: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(s)
	for name, f := range map[string]func() error{
		"expired":         func() error { _, err := k.OpenChallenge("get", 7, "sign-in", s, now.Add(time.Minute)); return err },
		"another purpose": func() error { _, err := k.OpenChallenge("create", 7, "sign-in", s, now); return err },
		"another binding": func() error { _, err := k.OpenChallenge("get", 7, "other", s, now); return err },
		"another user":    func() error { _, err := k.OpenChallenge("get", 8, "sign-in", s, now); return err },
		"not base64":      func() error { _, err := k.OpenChallenge("get", 7, "sign-in", "%", now); return err },
		"as a secret":     func() error { _, err := k.OpenSecret(7, raw); return err },
		"as an enrolment": func() error { _, err := k.OpenEnrolment(7, "sign-in", s, now); return err },
		"another ring":    func() error { _, err := ring(t, key(2)).OpenChallenge("get", 7, "sign-in", s, now); return err },
	} {
		if err := f(); !errors.Is(err, ErrSealed) {
			t.Errorf("%s: %v, want ErrSealed", name, err)
		}
	}
}
