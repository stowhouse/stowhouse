package apt

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const nextKeyEnv = "STOWHOUSE_TEST_APT_NEXT_SIGNING_KEY"

// signedWith returns repo signing with the keys in the variables envs.
func signedWith(repo config.Repository, envs ...string) config.Repository {
	repo = repo.Clone()
	repo.Apt.SigningKeyEnv, repo.Apt.SigningKeyEnvs = "", envs
	return repo
}

func keyringOf(t *testing.T, armored []byte) *pgp.Keyring {
	t.Helper()
	kr, err := pgp.ParseKeyring(armored)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

// checkSigned checks that the release get serves verifies with each of
// good alone, in both of its forms, and with none of bad, and that the
// public key file has the keys good and not bad.
func checkSigned(t *testing.T, what string, get func(path string) []byte, dist string, good, bad []*testutil.PGPKey) []byte {
	t.Helper()
	in, plain, sig := get("dists/"+dist+"/InRelease"), get("dists/"+dist+"/Release"), get("dists/"+dist+"/Release.gpg")
	served := keyringOf(t, get(PublicKeyFile))
	verify := func(k *testutil.PGPKey) [3]error {
		kr := keyringOf(t, k.ArmoredPublicKey(t))
		// The time is read here: a signature made in a later second than
		// it is refused.
		_, _, err := kr.VerifyClearsigned(in, time.Now())
		_, derr := kr.VerifyDetached(plain, sig, time.Now())
		_, kerr := served.VerifyDetached([]byte("x"), k.DetachSign(t, []byte("x"), true), time.Now())
		return [3]error{err, derr, kerr}
	}
	for i, k := range good {
		if errs := verify(k); errors.Join(errs[:]...) != nil {
			t.Errorf("%s: key %d alone: InRelease, Release.gpg, %s: %v", what, i, PublicKeyFile, errs)
		}
	}
	for i, k := range bad {
		if errs := verify(k); errs[0] == nil || errs[1] == nil || errs[2] == nil {
			t.Errorf("%s: key %d still signs or is still served: %v", what, i, errs)
		}
	}
	return plain
}

// TestHostedKeyRotation takes a repository from one key to another over
// one store (ADR 0111): a handler built with other keys signs the same
// indexes again with them, and beside one that still has the old
// configuration both serve what a client with the old key accepts.
func TestHostedKeyRotation(t *testing.T) {
	e := newHostedEnv(t)
	next := testutil.NewPGPKey(t)
	t.Setenv(nextKeyEnv, string(next.SecretKey(t)))
	repo := debsRepo(t, e.cfg)
	wantCode(t, "PUT", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	get := func(h http.Handler) func(string) []byte {
		return func(path string) []byte {
			rec := e.doOn(h, http.MethodGet, "debs", path, tokRead, nil)
			wantCode(t, "GET "+path, rec, http.StatusOK)
			return rec.Body.Bytes()
		}
	}
	mount := func(envs ...string) http.Handler {
		e.mount(signedWith(repo, envs...), nil, e.blobs)
		return e.handlers["debs"]
	}
	old := e.handlers["debs"]
	a, b := []*testutil.PGPKey{e.key}, []*testutil.PGPKey{next}
	both := append(append([]*testutil.PGPKey{}, a...), b...)
	before := checkSigned(t, "before", get(old), "stable", a, b)

	rotating := mount(keyEnv, nextKeyEnv)
	during := checkSigned(t, "rotating", get(rotating), "stable", both, nil)
	// A replica not yet restarted serves the same Release, so a client
	// may take a file and its signature from different replicas.
	if !bytes.Equal(checkSigned(t, "not yet restarted", get(old), "stable", a, b), during) || !bytes.Equal(before, during) {
		t.Error("the keys change the Release")
	}
	after := mount(nextKeyEnv)
	checkSigned(t, "after", get(after), "stable", b, a)
	checkSigned(t, "still rotating", get(rotating), "stable", both, nil)
}

// TestHostedNamedKey signs with a key of signing_keys, and with none that
// is not for the repository.
func TestHostedNamedKey(t *testing.T) {
	e := newHostedEnv(t)
	repo := debsRepo(t, e.cfg).Clone()
	repo.Apt.SigningKeyEnv, repo.Apt.SigningKey = "", "packages"
	keys := config.SigningKeys{{Name: "packages", KeyEnvs: []string{keyEnv}, Repositories: []string{"debs"}}}
	s, err := format.Deps{SigningKeys: keys}.Signers(repo)
	if err != nil {
		t.Fatal(err)
	}
	if signing, _ := s.Fingerprints(time.Now()); len(signing) != 1 {
		t.Errorf("signs with %v", signing)
	}
	keys[0].Repositories = []string{"other"}
	if _, err := (format.Deps{SigningKeys: keys}).Signers(repo); !errors.Is(err, pgp.ErrSigningKey) || !strings.Contains(err.Error(), "apt.signing_key:") {
		t.Errorf("another repository's key: %v", err)
	}
}

func TestGroupKeyRotation(t *testing.T) {
	f := newGroupFixture(t, "")
	next := testutil.NewPGPKey(t)
	t.Setenv(nextKeyEnv, string(next.SecretKey(t)))
	get := func(path string) []byte { return []byte(f.mustGet(path)) }
	checkSigned(t, "before", get, "bookworm", []*testutil.PGPKey{f.key}, []*testutil.PGPKey{next})
	f.mount(func(r config.Repository) config.Repository { return signedWith(r, groupKeyEnv, nextKeyEnv) })
	checkSigned(t, "rotating", get, "bookworm", []*testutil.PGPKey{f.key, next}, nil)
	f.mount(func(r config.Repository) config.Repository { return signedWith(r, nextKeyEnv) })
	checkSigned(t, "after", get, "bookworm", []*testutil.PGPKey{next}, []*testutil.PGPKey{f.key})
}

// Real apt-get, when it is on PATH, updates without a warning from a
// repository with two signatures when it has only the old key, only the
// new one, or the file the repository serves; and refuses it with another.
func TestHostedKeyRotationAptClient(t *testing.T) {
	aptGet, err := exec.LookPath("apt-get")
	if err != nil {
		t.Skip("apt-get is not on PATH")
	}
	e := newHostedEnv(t)
	next := testutil.NewPGPKeyWith(t, testutil.PGPKeyOptions{RSABits: 3072})
	t.Setenv(nextKeyEnv, string(next.SecretKey(t)))
	e.mount(signedWith(debsRepo(t, e.cfg), keyEnv, nextKeyEnv), nil, e.blobs)
	wantCode(t, "PUT", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	withoutInRelease := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if withoutInRelease && strings.HasSuffix(r.URL.Path, "/InRelease") {
			http.NotFound(w, r)
			return
		}
		r.Header.Set("Authorization", "Bearer "+tokRead)
		e.handlers["debs"].ServeHTTP(w, r)
	}))
	defer srv.Close()
	update := func(key []byte) (string, error) {
		root := t.TempDir()
		for _, d := range []string{"etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d", "etc/apt/sources.list.d",
			"var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg"} {
			if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		keyring := filepath.Join(root, "k.asc")
		for name, b := range map[string][]byte{keyring: key, filepath.Join(root, "var/lib/dpkg/status"): nil,
			filepath.Join(root, "etc/apt/sources.list"): []byte("deb [arch=amd64 signed-by=" + keyring + "] " + srv.URL + "/repository/debs stable main\n")} {
			if err := os.WriteFile(name, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.CommandContext(t.Context(), aptGet, "-o", "Dir="+root, "-o", "Dir::State::status="+filepath.Join(root, "var/lib/dpkg/status"), //nolint:gosec // apt-get, with the arguments this test built.
			"-o", "Debug::NoLocking=1", "-o", "APT::Architecture=amd64", "-o", "APT::Architectures=amd64", "-o", "Acquire::Languages=none",
			"-o", "Acquire::Retries=0", "-o", "Acquire::http::Proxy=false", "-o", "APT::Sandbox::User=", "-o", "APT::Update::Error-Mode=any", "update")
		cmd.Env = append(os.Environ(), "no_proxy=127.0.0.1", "NO_PROXY=127.0.0.1", "LC_ALL=C")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, withoutInRelease = range []bool{false, true} {
		for what, key := range map[string][]byte{"the old key": e.key.ArmoredPublicKey(t), "the new key": next.ArmoredPublicKey(t), "the served file": e.get("debs", PublicKeyFile)} {
			out, err := update(key)
			// Without an InRelease apt says that it ignores it.
			if err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
				t.Errorf("apt-get update with %s (without InRelease: %t): %v\n%s", what, withoutInRelease, err, out)
			}
		}
		if out, err := update(testutil.NewPGPKey(t).ArmoredPublicKey(t)); err == nil {
			t.Errorf("apt-get update accepts another key (without InRelease: %t):\n%s", withoutInRelease, out)
		}
	}
}
