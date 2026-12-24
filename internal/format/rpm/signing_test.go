package rpm

import (
	"bytes"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const nextKeyEnv = "STOWHOUSE_TEST_RPM_NEXT_SIGNING_KEY"

func signedWith(repo config.Repository, envs ...string) config.Repository {
	repo = repo.Clone()
	repo.RPM.SigningKeyEnv, repo.RPM.SigningKeyEnvs = "", envs
	return repo
}

// checkSigned checks that repomd.xml.asc holds one armored signature by
// each of keys, in their order, in a block of its own, and
// repomd.xml.key one block for each: dnf5 reads the first signature block
// only, and rpm of EL 7 one key of a block.
func checkSigned(t *testing.T, what string, get func(path string) []byte, keys ...*testutil.PGPKey) []byte {
	t.Helper()
	repomd := get(repomdFile)
	split := func(b []byte, begin string) [][]byte {
		var out [][]byte
		for _, p := range bytes.Split(b, []byte(begin))[1:] {
			out = append(out, append([]byte(begin), p...))
		}
		return out
	}
	sigs := split(get(signatureFile), "-----BEGIN PGP SIGNATURE-----")
	pubs := split(get(PublicKeyFile), "-----BEGIN PGP PUBLIC KEY BLOCK-----")
	if len(sigs) != len(keys) || len(pubs) != len(keys) {
		t.Fatalf("%s: %d signatures and %d public keys, want %d", what, len(sigs), len(pubs), len(keys))
	}
	for i, k := range keys {
		for src, armored := range map[string][]byte{"the key": k.ArmoredPublicKey(t), "the served key": pubs[i]} {
			kr, err := pgp.ParseKeyring(armored)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kr.VerifyDetached(repomd, sigs[i], time.Now()); err != nil {
				t.Errorf("%s: signature %d with %s: %v", what, i, src, err)
			}
		}
	}
	return repomd
}

// TestHostedKeyRotation takes a repository from one key to another over
// one store (ADR 0111): a handler built with other keys signs the same
// repomd.xml again with them, whatever another replica still has.
func TestHostedKeyRotation(t *testing.T) {
	e := newHostedEnv(t)
	next := testutil.NewPGPKey(t)
	t.Setenv(nextKeyEnv, string(next.SecretKey(t)))
	wantCode(t, "PUT", e.put("rpms", helloFile, helloRPM(t)), http.StatusCreated)
	i := slices.IndexFunc(e.cfg.Repositories, func(r config.Repository) bool { return r.Name == "rpms" })
	repo := e.cfg.Repositories[i]
	old := e.handlers["rpms"]
	get := func(path string) []byte { return e.get("rpms", path) }
	mount := func(envs ...string) {
		e.cfg.Repositories[i] = signedWith(repo, envs...)
		e.mount("rpms", nil, e.blobs)
	}
	before := checkSigned(t, "before", get, e.key)
	mount(keyEnv, nextKeyEnv)
	during := checkSigned(t, "rotating", get, e.key, next)
	if !bytes.Equal(before, during) {
		t.Error("the keys change repomd.xml")
	}
	rotating := e.handlers["rpms"]
	e.handlers["rpms"] = old
	checkSigned(t, "not yet restarted", get, e.key)
	mount(nextKeyEnv)
	checkSigned(t, "after", get, next)
	e.handlers["rpms"] = rotating
	checkSigned(t, "still rotating", get, e.key, next)
}

func TestGroupKeyRotation(t *testing.T) {
	f := newGroupFixture(t, "")
	next := testutil.NewPGPKey(t)
	t.Setenv(nextKeyEnv, string(next.SecretKey(t)))
	checkSigned(t, "before", f.mustGet, f.key)
	f.mount(func(r config.Repository) config.Repository { return signedWith(r, groupKeyEnv, nextKeyEnv) })
	checkSigned(t, "rotating", f.mustGet, f.key, next)
	f.mount(func(r config.Repository) config.Repository { return signedWith(r, nextKeyEnv) })
	checkSigned(t, "after", f.mustGet, next)
}
