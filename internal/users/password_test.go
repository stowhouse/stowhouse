package users

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"
)

// fast is the cheapest parameter set the bounds allow, so the tests run in
// milliseconds. The defaults are checked by TestDefaultParamsValid.
var fast = Params{MemoryKiB: minMemoryKiB, Iterations: 1, Parallelism: 1}

const goodPassword = "correct horse battery staple"

func newHasher(t *testing.T, capacity int, wait time.Duration) *Hasher {
	t.Helper()
	h, err := NewHasher(fast, capacity, wait)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDefaultParamsValid(t *testing.T) {
	if !DefaultParams().valid() {
		t.Fatalf("default parameters are outside the bounds: %+v", DefaultParams())
	}
}

func TestHashVerifyRoundTrip(t *testing.T) {
	h := newHasher(t, 2, time.Second)
	ctx := context.Background()
	enc, err := h.Hash(ctx, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected PHC string %q", enc)
	}
	ok, rehash, err := h.Verify(ctx, goodPassword, enc)
	if err != nil || !ok || rehash {
		t.Fatalf("Verify(right) = %v, %v, %v; want true, false, nil", ok, rehash, err)
	}
	ok, _, err = h.Verify(ctx, goodPassword+"x", enc)
	if err != nil || ok {
		t.Fatalf("Verify(wrong) = %v, %v; want false, nil", ok, err)
	}
	// Two hashes of one password differ: the salt is random.
	enc2, _ := h.Hash(ctx, goodPassword)
	if enc == enc2 {
		t.Fatal("two hashes of the same password are identical: the salt is not random")
	}
}

func TestVerifyReportsRehashWhenParametersChange(t *testing.T) {
	ctx := context.Background()
	old := newHasher(t, 2, time.Second)
	enc, err := old.Hash(ctx, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	stronger, err := NewHasher(Params{MemoryKiB: minMemoryKiB, Iterations: 2, Parallelism: 1}, 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ok, rehash, err := stronger.Verify(ctx, goodPassword, enc)
	if err != nil || !ok || !rehash {
		t.Fatalf("Verify = %v, %v, %v; want true, true, nil", ok, rehash, err)
	}
}

func TestVerifyNeverRehashesToAWeakerHash(t *testing.T) {
	ctx := context.Background()
	strong, err := NewHasher(Params{MemoryKiB: minMemoryKiB, Iterations: 2, Parallelism: 1}, 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := strong.Hash(ctx, goodPassword)
	ok, rehash, err := newHasher(t, 2, time.Second).Verify(ctx, goodPassword, enc) // weaker setting
	if err != nil || !ok || rehash {
		t.Fatalf("Verify = %v, %v, %v; want true, false, nil: a stronger stored hash must be kept", ok, rehash, err)
	}
}

func TestPasswordPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		ok       bool
	}{
		{"eleven runes", "elevenchars", false},
		{"twelve runes", "twelve chars", true},
		{"twelve multibyte runes", strings.Repeat("é", 12), true},
		{"empty", "", false},
		{"at the byte limit", strings.Repeat("a", MaxPasswordBytes), true},
		{"over the byte limit", strings.Repeat("a", MaxPasswordBytes+1), false},
		{"invalid UTF-8", "abcdefghijkl\xff", false},
	} {
		err := ValidatePassword(tc.pw)
		if (err == nil) != tc.ok {
			t.Errorf("%s: ValidatePassword err = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrPasswordPolicy) {
			t.Errorf("%s: error %v does not wrap ErrPasswordPolicy", tc.name, err)
		}
	}
	// Hash enforces it too, so a weak password never reaches the store.
	if _, err := newHasher(t, 1, time.Second).Hash(context.Background(), "short"); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("Hash(short) err = %v, want ErrPasswordPolicy", err)
	}
}

func TestDecodeRejectsMalformedAndOutOfBounds(t *testing.T) {
	good, _ := newHasher(t, 1, time.Second).Hash(context.Background(), goodPassword)
	salt := strings.Split(good, "$")[4]
	key := strings.Split(good, "$")[5]
	mk := func(version, params string) string {
		return "$argon2id$" + version + "$" + params + "$" + salt + "$" + key
	}
	for name, enc := range map[string]string{
		"empty":                "",
		"not phc":              "plaintext",
		"argon2i":              strings.Replace(good, "argon2id", "argon2i", 1),
		"bcrypt":               "$2a$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz0123",
		"old version":          mk("v=16", "m=8192,t=1,p=1"),
		"memory too big":       mk("v=19", "m=4194304,t=1,p=1"),
		"over the memory cap":  mk("v=19", "m=65537,t=1,p=1"),
		"overflows uint32":     mk("v=19", "m=4294967296,t=1,p=1"),
		"memory too small":     mk("v=19", "m=64,t=1,p=1"),
		"zero iterations":      mk("v=19", "m=8192,t=0,p=1"),
		"too many iterations":  mk("v=19", "m=8192,t=11,p=1"),
		"zero parallelism":     mk("v=19", "m=8192,t=1,p=0"),
		"parallelism too high": mk("v=19", "m=8192,t=1,p=17"),
		"parallelism overflow": mk("v=19", "m=8192,t=1,p=256"),
		"huge number":          mk("v=19", "m=99999999999,t=1,p=1"),
		"missing field":        mk("v=19", "m=8192,t=1"),
		"swapped fields":       mk("v=19", "t=1,m=8192,p=1"),
		"bad salt":             "$argon2id$v=19$m=8192,t=1,p=1$!!!$" + key,
		"short salt":           "$argon2id$v=19$m=8192,t=1,p=1$AAAA$" + key,
		"short key":            "$argon2id$v=19$m=8192,t=1,p=1$" + salt + "$AAAA",
		"extra segment":        good + "$x",
	} {
		_, _, err := newHasher(t, 1, time.Second).Verify(context.Background(), goodPassword, enc)
		if !errors.Is(err, ErrInvalidHash) {
			t.Errorf("%s: Verify err = %v, want ErrInvalidHash", name, err)
		}
	}
}

func TestVerifyAtTheEdgesOfInput(t *testing.T) {
	h := newHasher(t, 1, time.Second)
	enc, _ := h.Hash(context.Background(), goodPassword)
	// A password longer than anything we store is simply not a match, and
	// costs no hash.
	ok, _, err := h.Verify(context.Background(), strings.Repeat("a", MaxPasswordBytes+1), enc)
	if ok || err != nil {
		t.Fatalf("over-long password: ok=%v err=%v; want false, nil", ok, err)
	}
	ok, _, err = h.Verify(context.Background(), "", enc)
	if ok || err != nil {
		t.Fatalf("empty password: ok=%v err=%v; want false, nil", ok, err)
	}
}

func TestBusyWhenAtTheCap(t *testing.T) {
	h := newHasher(t, 1, 20*time.Millisecond)
	if err := h.acquire(context.Background()); err != nil { // hold the only slot
		t.Fatal(err)
	}
	defer h.release()
	enc, _ := (&Hasher{params: fast, sem: make(chan struct{}, 1), wait: time.Second}).Hash(context.Background(), goodPassword)

	start := time.Now()
	_, _, err := h.Verify(context.Background(), goodPassword, enc)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Verify at the cap: err = %v, want ErrBusy", err)
	}
	if d := time.Since(start); d < 15*time.Millisecond || d > 2*time.Second {
		t.Fatalf("ErrBusy after %v, want about the 20ms wait", d)
	}
	if err := h.VerifyUnknown(context.Background(), "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("VerifyUnknown at the cap: err = %v, want ErrBusy", err)
	}
}

func TestCancelledWhileQueued(t *testing.T) {
	h := newHasher(t, 1, time.Minute)
	if err := h.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer h.release()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := h.VerifyUnknown(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestConcurrentVerifiesAllSucceedUnderTheCap(t *testing.T) {
	h := newHasher(t, 2, 10*time.Second)
	enc, _ := h.Hash(context.Background(), goodPassword)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			ok, _, err := h.Verify(context.Background(), goodPassword, enc)
			if err == nil && !ok {
				err = errors.New("no match")
			}
			errs <- err
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if len(h.sem) != 0 {
		t.Fatalf("%d slots still held after every check returned", len(h.sem))
	}
}

// TestUnknownUserCostsAboutAWrongPassword is the enumeration check from the
// threat model: sign-in must take the same time for a username that does not
// exist as for a wrong password. The bound is generous (a ratio of the
// medians) so a loaded CI machine does not flake it; a missing dummy hash
// would be off by orders of magnitude, not by a few percent.
func TestUnknownUserCostsAboutAWrongPassword(t *testing.T) {
	h := newHasher(t, 1, 10*time.Second)
	ctx := context.Background()
	enc, _ := h.Hash(ctx, goodPassword)
	const n = 15
	var wrong, unknown []time.Duration
	for i := 0; i < n; i++ {
		s := time.Now()
		_, _, _ = h.Verify(ctx, "not the password", enc)
		wrong = append(wrong, time.Since(s))
		s = time.Now()
		_ = h.VerifyUnknown(ctx, "not the password")
		unknown = append(unknown, time.Since(s))
	}
	med := func(d []time.Duration) time.Duration {
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		return d[len(d)/2]
	}
	w, u := med(wrong), med(unknown)
	ratio := float64(u) / float64(w)
	t.Logf("median wrong-password %v, unknown-user %v, ratio %.2f", w, u, ratio)
	if ratio < 0.6 || ratio > 1.6 {
		t.Fatalf("unknown-user check takes %.2fx a wrong-password check: usernames can be told apart by time", ratio)
	}

	// An over-long password must not tell them apart either: both paths
	// refuse it without hashing.
	long := strings.Repeat("a", MaxPasswordBytes+1)
	s := time.Now()
	_, _, _ = h.Verify(ctx, long, enc)
	knownLong := time.Since(s)
	s = time.Now()
	_ = h.VerifyUnknown(ctx, long)
	unknownLong := time.Since(s)
	t.Logf("over-long password: known user %v, unknown user %v", knownLong, unknownLong)
	if knownLong > w/4 || unknownLong > w/4 {
		t.Fatalf("an over-long password hashed (known %v, unknown %v, one hash %v): the two paths must both return before any work", knownLong, unknownLong, w)
	}
}

func TestParseBootstrap(t *testing.T) {
	h, err := NewHasher(DefaultParams(), 1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := h.Hash(context.Background(), goodPassword)
	b, err := ParseBootstrap("breakglass:" + enc)
	if err != nil || b.Username != "breakglass" || b.Hash != enc {
		t.Fatalf("ParseBootstrap = %+v, %v", b, err)
	}
	ok, _, err := h.Verify(context.Background(), goodPassword, b.Hash)
	if err != nil || !ok {
		t.Fatalf("the bootstrap hash does not verify the password it was made from: %v, %v", ok, err)
	}
	for name, v := range map[string]string{
		"empty":            "",
		"no colon":         "breakglass",
		"no user":          ":" + enc,
		"no hash":          "breakglass:",
		"plaintext secret": "breakglass:hunter2hunter2",
		"space in user":    "break glass:" + enc,
		"leading dot":      ".x:" + enc,
		"unicode user":     "bréak:" + enc,
		"long user":        strings.Repeat("a", 65) + ":" + enc,
	} {
		if _, err := ParseBootstrap(v); err == nil {
			t.Errorf("%s: ParseBootstrap accepted %q", name, v)
		}
	}
	// A hash cheaper than the defaults is refused: the value can be read from
	// a Secret and guessed at offline.
	cheap, _ := newHasher(t, 1, time.Second).Hash(context.Background(), goodPassword)
	if _, err := ParseBootstrap("breakglass:" + cheap); err == nil {
		t.Error("a bootstrap hash cheaper than the default parameters was accepted")
	}
	// A plaintext password in the variable must be refused, not hashed
	// later: the value is a hash by contract.
	if _, err := ParseBootstrap("breakglass:" + goodPassword); err == nil {
		t.Error("a plaintext password was accepted as a bootstrap hash")
	}
}

func TestNewHasherRejectsOutOfBoundsParams(t *testing.T) {
	for _, p := range []Params{
		{0, 1, 1}, {minMemoryKiB - 1, 1, 1}, {maxMemoryKiB + 1, 1, 1}, {minMemoryKiB, 0, 1}, {minMemoryKiB, 1, 0},
	} {
		if _, err := NewHasher(p, 1, time.Second); err == nil {
			t.Errorf("NewHasher accepted %+v", p)
		}
	}
}

func FuzzDecode(f *testing.F) {
	good, _ := (&Hasher{params: fast, sem: make(chan struct{}, 1), wait: time.Second}).Hash(context.Background(), goodPassword)
	for _, s := range []string{good, "", "$", "$argon2id$v=19$m=1,t=1,p=1$a$b", "$argon2id$v=19$m=8192,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, salt, key, err := decode(s)
		if err != nil {
			if !errors.Is(err, ErrInvalidHash) {
				t.Fatalf("error %v does not wrap ErrInvalidHash", err)
			}
			return
		}
		if !p.valid() || len(salt) < 8 || len(key) < 16 {
			t.Fatalf("decode accepted out-of-bounds input %q: %+v salt=%d key=%d", s, p, len(salt), len(key))
		}
	})
}

func FuzzParseBootstrap(f *testing.F) {
	good, _ := (&Hasher{params: fast, sem: make(chan struct{}, 1), wait: time.Second}).Hash(context.Background(), goodPassword)
	for _, s := range []string{"a:" + good, "", ":", "a:b", "a:" + good + ":extra"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		b, err := ParseBootstrap(s)
		if err != nil {
			return
		}
		_, _, _, hashErr := decode(b.Hash)
		if ValidateUsername(b.Username) != nil || hashErr != nil {
			t.Fatalf("ParseBootstrap(%q) accepted an invalid pair %+v", s, b)
		}
	})
}
