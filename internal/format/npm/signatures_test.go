package npm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// registryKey is a generated npm registry signing key.
type registryKey struct {
	id   string
	priv *ecdsa.PrivateKey
}

func newRegistryKey(t testing.TB, id string) registryKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return registryKey{id, priv}
}

func (k registryKey) public(t testing.TB) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&k.priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// signedPackument is lib's packument, with registry signatures by k on the
// versions in signed; edit, when not nil, changes each dist.
func signedPackument(t testing.TB, upstreamURL string, k registryKey, edit func(version string, dist map[string]any), signed ...string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(libPackument(t, upstreamURL, nil), &doc); err != nil {
		t.Fatal(err)
	}
	for v, m := range doc["versions"].(map[string]any) {
		dist := m.(map[string]any)["dist"].(map[string]any)
		if slices.Contains(signed, v) {
			sum := sha256.Sum256([]byte("lib@" + v + ":" + dist["integrity"].(string)))
			sig, err := ecdsa.SignASN1(rand.Reader, k.priv, sum[:])
			if err != nil {
				t.Fatal(err)
			}
			dist["signatures"] = []any{map[string]string{"keyid": k.id, "sig": base64.StdEncoding.EncodeToString(sig)}}
		}
		if edit != nil {
			edit(v, dist)
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func npmRegistryRule(p provenance.NPMRegistryParams) config.Rule {
	return config.Rule{Name: "npm-signed", Type: provenance.RuleSignature, OnError: config.FailClosed, Params: &provenance.SignatureParams{NPMRegistry: &p}}
}

// A tarball is served on the registry's signature of its version, by a
// pinned key or one the upstream lists.
func TestProxyRegistrySignatures(t *testing.T) {
	key, other := newRegistryKey(t, "k1"), newRegistryKey(t, "k1")
	pin := provenance.NPMRegistryParams{Keys: []provenance.NPMRegistryKey{{Key: key.public(t), KeyID: "k1"}}}
	lenient := pin
	lenient.Missing = provenance.Allow
	fetch := provenance.NPMRegistryParams{FetchKeys: true}
	fetchLenient := provenance.NPMRegistryParams{FetchKeys: true, Missing: provenance.Allow}
	keys := func(k registryKey) string {
		return `{"keys":[{"keyid":"k1","expires":null,"keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"` + k.public(t) + `"},{"keyid":7}]}`
	}
	raw := func(v any) func(string, map[string]any) {
		return func(_ string, dist map[string]any) { dist["signatures"] = v }
	}
	for name, tc := range map[string]struct {
		rule provenance.NPMRegistryParams
		by   registryKey
		edit func(string, map[string]any)
		keys string
		// want are the statuses of 1.0.0, which is signed, and 2.0.0.
		want   [2]int
		reason string
	}{
		"pinned":             {rule: pin, by: key, want: [2]int{200, 403}, reason: "no npm registry signature"},
		"pinned, lenient":    {rule: lenient, by: key, want: [2]int{200, 200}},
		"pinned, forged":     {rule: lenient, by: other, keys: keys(other), want: [2]int{403, 200}},
		"fetched":            {rule: fetch, by: key, keys: keys(key), want: [2]int{200, 403}},
		"fetched, other key": {rule: fetchLenient, by: key, keys: keys(other), want: [2]int{403, 200}},
		"no keys":            {rule: fetch, by: key, want: [2]int{403, 403}, reason: "no npm registry signature"},
		"no keys, lenient":   {rule: fetchLenient, by: key, want: [2]int{200, 200}},
		"keys malformed":     {rule: fetchLenient, by: key, keys: "<html>", want: [2]int{403, 200}},
		"malformed":          {rule: lenient, by: key, edit: raw("yes"), want: [2]int{403, 403}, reason: "malformed"},
		"null":               {rule: lenient, by: key, edit: raw(nil), want: [2]int{200, 200}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newProvEnv(t, npmRegistryRule(tc.rule))
			e.reg.set("/lib", signedPackument(t, e.reg.srv.URL, tc.by, tc.edit, "1.0.0"))
			if tc.keys != "" {
				e.reg.set("/-/npm/v1/keys", []byte(tc.keys))
			}
			// The rule judges tarballs, not listings.
			if code, body := e.get(t, "/lib"); code != http.StatusOK || !strings.Contains(string(body), `"2.0.0"`) {
				t.Errorf("packument = %d %s", code, body)
			}
			for i, v := range []string{"1.0.0", "2.0.0"} {
				code, body := e.get(t, "/lib/-/lib-"+v+".tgz")
				if code != tc.want[i] {
					t.Errorf("%s = %d %s, want %d", v, code, body, tc.want[i])
				}
				if i == 1 && !strings.Contains(string(body), tc.reason) {
					t.Errorf("%s: %s, want %q", v, body, tc.reason)
				}
			}
			if asked := slices.Contains(e.reg.requested(), "/-/npm/v1/keys"); asked != tc.rule.FetchKeys {
				t.Errorf("asked upstream for its keys: %t", asked)
			}
		})
	}
}

// The attestations of a version are answered under the same verdict as its
// tarball.
func TestProxyRegistrySignaturesAttestations(t *testing.T) {
	key := newRegistryKey(t, "k1")
	e := newProvEnv(t, npmRegistryRule(provenance.NPMRegistryParams{Keys: []provenance.NPMRegistryKey{{Key: key.public(t), KeyID: "k1"}}}))
	e.reg.set("/lib", signedPackument(t, e.reg.srv.URL, key, func(v string, dist map[string]any) {
		dist["attestations"] = listed(e.reg.srv.URL, v)
	}, "1.0.0"))
	for _, v := range []string{"1.0.0", "2.0.0"} {
		e.reg.set("/-/npm/v1/attestations/lib@"+v, attestationsDoc(t, provBundle(t, releaseID, libTarballs[v])))
	}
	for v, want := range map[string]int{"1.0.0": http.StatusOK, "2.0.0": http.StatusForbidden} {
		if code, body := e.get(t, "/-/npm/v1/attestations/lib@"+v); code != want {
			t.Errorf("%s = %d %s, want %d", v, code, body, want)
		}
	}
}
