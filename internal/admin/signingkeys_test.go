package admin

import (
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestSigningKeys checks that an apt or rpm repository is created with a
// key of signing_keys that this replica can use, that one stored for a key
// it cannot use has a Problem, and that nothing shown holds a key (ADR
// 0111).
func TestSigningKeys(t *testing.T) {
	ctx := t.Context()
	cfg, err := config.Parse(strings.NewReader(base + `signing_keys:
  - {name: packages, key_envs: [CUR, NEXT], repositories: ["*"]}
  - {name: absent, key_envs: [UNSET], repositories: ["*"]}
  - {name: short, key_envs: [SHORT], repositories: ["*"]}
  - {name: alpine, key_envs: [RSA], repositories: ["*"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	clock := func() time.Time { return now }
	cur, next := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	env := map[string]string{"CUR": string(cur.SecretKey(t)), "NEXT": string(next.SecretKey(t)),
		"RSA":   fakeupstream.NewAPKKey(t, 1).PrivateKey(t),
		"SHORT": string(testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{Lifetime: time.Hour}).SecretKey(t))}
	logs := &testutil.SyncBuffer{}
	store := testutil.NewStore()
	open := func(env map[string]string) *Service {
		s, err := New(Options{Config: cfg, Store: store, Resolver: resolver, Now: clock, Getenv: func(k string) string { return env[k] },
			Logger: slog.New(slog.NewTextHandler(logs, nil))})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open(env)
	if got := logs.String(); !strings.Contains(got, "key=absent") || strings.Contains(got, "key=packages") {
		t.Errorf("logged at start: %s", got)
	}
	keys := s.SigningKeys()
	if len(keys) != 4 || len(keys[0].Fingerprints) != 2 || keys[0].Problem != "" || !strings.Contains(keys[1].Problem, `"UNSET" holds no signing key`) || len(keys[1].Fingerprints) != 0 {
		t.Errorf("SigningKeys = %+v", keys)
	}
	if keys[0].Kind != "openpgp" || keys[1].Kind != "" || keys[3].Kind != "rsa" || len(keys[3].Fingerprints) != 1 || keys[3].Problem != "" {
		t.Errorf("kinds: %+v", keys)
	}
	rpm := func(name, key string) config.Repository {
		r := config.DefaultRPM()
		r.SigningKey = key
		return config.Repository{Name: name, Format: config.FormatRPM, Type: config.TypeHosted, RPM: &r}
	}
	if _, err := s.Create(ctx, "alice", rpm("rpms", "absent")); fieldPath(t, err) != "rpm.signing_key" || !strings.Contains(err.Error(), "on this replica") {
		t.Errorf("a key that is not there: %v", err)
	}
	apk := func(key string) config.Repository {
		r := config.DefaultAPK()
		r.SigningKey = key
		return config.Repository{Name: "apks", Format: config.FormatAPK, Type: config.TypeHosted, APK: &r}
	}
	for path, r := range map[string]config.Repository{"rpm.signing_key": rpm("rpms", "alpine"), "apk.signing_key": apk("packages")} {
		if _, err := s.Create(ctx, "alice", r); fieldPath(t, err) != path {
			t.Errorf("a key of the other kind: %v", err)
		}
	}
	if _, err := s.Create(ctx, "alice", apk("alpine")); err != nil {
		t.Errorf("an apk repository with an RSA key: %v", err)
	}
	if _, err := s.Create(ctx, "alice", rpm("rpms", "packages")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, "alice", rpm("shorts", "short")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if r, err := s.Get(ctx, "shorts"); err != nil || !strings.Contains(r.Problem, "expired") {
		t.Errorf("a repository whose key has expired: %+v, %v", r, err)
	}
	if k := s.SigningKeys()[2]; len(k.Expired) != 1 || k.Problem == "" {
		t.Errorf("expired key = %+v", k)
	}

	// A replica that was started without the key does not serve the
	// repository, says so, and takes no group of it.
	other := open(map[string]string{"NEXT": env["NEXT"]})
	if r, err := other.Get(ctx, "rpms"); err != nil || !strings.Contains(r.Problem, `"CUR" holds no signing key`) || r.AnonymousRead {
		t.Errorf("without the key: %+v, %v", r, err)
	}
	group := rpm("all", "packages")
	group.Type, group.Group = config.TypeGroup, &config.Group{Members: []string{"rpms"}}
	if _, err := other.Create(ctx, "alice", group); err == nil {
		t.Error("a group of a repository that is not served was created")
	}
	if _, err := s.Create(ctx, "alice", group); err != nil {
		t.Errorf("group: %v", err)
	}
	list, err := s.List(ctx)
	if err != nil || !slices.ContainsFunc(list, func(r Repository) bool { return r.Name == "all" && r.Problem == "" }) {
		t.Errorf("List = %+v, %v", list, err)
	}
	if strings.Contains(logs.String(), "PRIVATE KEY") {
		t.Error("a log holds a private key")
	}
}
