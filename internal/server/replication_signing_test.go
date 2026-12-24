package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// feedKey makes an Ed25519 key and returns its private key as a PKCS#8
// PEM, as replication.signing_key_envs holds it, and the path of a file
// with its public key, as replication.trusted_keys names it.
func feedKey(t *testing.T) (privatePEM, publicFile string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pder, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	publicFile = filepath.Join(t.TempDir(), "feed.pub")
	if err := os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pder})), publicFile
}

// TestReplicationSignedThroughRelay runs a source node that signs its
// feed, a target node that trusts the source's key, and between them a
// relay that ends the target's connection (ADR 0058). While the relay
// passes answers on, the target replicates and serves. Once the relay
// adds a version of its own to the feed, the target applies nothing
// more, reports reason "signature", and keeps serving what it had; when
// the relay stops, the target carries on.
func TestReplicationSignedThroughRelay(t *testing.T) {
	private, public := feedKey(t)
	t.Setenv("STOWHOUSE_TEST_FEED_KEY", private)
	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	srcStore := newFakeStore()
	src := start(t, fakeOptions(replicationConfig(t, "  - {name: npm-internal, format: npm, type: hosted}",
		`replication: {source: true, signing_key_envs: [STOWHOUSE_TEST_FEED_KEY]}
auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: [npm-internal], scopes: [replicate]}
`), srcStore))
	src.waitReady(t)
	if !strings.Contains(src.logs.String(), "signing feed pages") || strings.Contains(src.logs.String(), "PRIVATE KEY") {
		t.Errorf("source log: %s", src.logs.String())
	}
	ctx := t.Context()
	publish := func(name string) {
		t.Helper()
		info, err := src.srv.blobs.Put(ctx, strings.NewReader("tarball of "+name), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum([]byte("tarball of " + name)) //nolint:gosec // See the import.
		if _, err := srcStore.PutHosted(ctx, meta.HostedPublish{Repo: "npm-internal", Name: name, Actor: "ci", Time: time.Now(), Claim: true,
			Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"` + name + `","version":"1.0.0"}`)},
			Files:   []meta.HostedFile{{Path: name + "/-/" + name + "-1.0.0.tgz", Digest: info.Digest, Size: info.Size, SHA1: sum[:], Pin: info.Pin}}}); err != nil {
			t.Fatal(err)
		}
	}
	publish("lib")

	// The relay: a reverse proxy to the source that, while tamper is set,
	// renames a package in every feed page it passes on. The page still
	// decodes, and its blobs are the source's.
	var tamper atomic.Bool
	srcURL, err := url.Parse(src.url)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(srcURL)
	proxy.ModifyResponse = func(resp *http.Response) error {
		if !tamper.Load() || !strings.HasSuffix(resp.Request.URL.Path, "/feed") || resp.StatusCode != http.StatusOK {
			return nil
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		body = bytes.ReplaceAll(body, []byte("second"), []byte("sec0nd"))
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		return nil
	}
	relay := httptest.NewServer(proxy)
	t.Cleanup(relay.Close)

	tgtStore := newFakeStore()
	tgt := start(t, fakeOptions(replicationConfig(t, `  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "`+relay.URL+`", source_repo: npm-internal, token_env: STOWHOUSE_TEST_REPLICA_TOKEN, interval: 20ms, trusted_keys: ["`+public+`"]}`,
		"auth: {anonymous_read: true}\n"), tgtStore))
	tgt.waitReady(t)
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: timed out\nlogs: %s", what, tgt.logs.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	held := func(name string) func() bool {
		return func() bool {
			_, err := tgtStore.GetHostedVersion(ctx, "mirror", name, "1.0.0")
			return err == nil
		}
	}
	waitFor("replicated through the relay", held("lib"))
	if code, out := tgt.get(t, "/repository/mirror/lib"); code != http.StatusOK || !strings.Contains(out, `"1.0.0"`) {
		t.Errorf("target serves lib: %d %s", code, out)
	}

	tamper.Store(true)
	publish("second")
	waitFor("the changed page refused", func() bool {
		_, out := tgt.get(t, "/metrics")
		return strings.Contains(out, `stowhouse_replication_errors_total{repo="mirror",reason="signature"}`)
	})
	for _, name := range []string{"second", "sec0nd"} {
		if held(name)() {
			t.Errorf("%s was written from a page the relay changed", name)
		}
	}
	st, err := tgtStore.GetReplicationState(ctx, "mirror")
	if err != nil || !strings.Contains(st.LastError, "changed on the way") {
		t.Errorf("state = %+v %v", st, err)
	}
	if code, _ := tgt.get(t, "/repository/mirror/lib"); code != http.StatusOK {
		t.Errorf("target stopped serving lib: %d", code)
	}

	tamper.Store(false)
	waitFor("replication carries on", held("second"))
}

// TestReplicationSigningStartup checks a node does not start half
// configured: a source whose signing variable holds no key would serve
// an unsigned feed, and a target whose trusted key cannot be read would
// have nothing to check pages with.
func TestReplicationSigningStartup(t *testing.T) {
	_, public := feedKey(t)
	t.Setenv("STOWHOUSE_TEST_FEED_KEY_BAD", "not a key")
	for name, tc := range map[string]struct {
		repos, rest, want string
	}{
		"signing variable unset": {"  - {name: npm-internal, format: npm, type: hosted}",
			"replication: {source: true, signing_key_envs: [STOWHOUSE_TEST_FEED_KEY_UNSET]}\nauth: {anonymous_read: true}\n",
			"STOWHOUSE_TEST_FEED_KEY_UNSET, which should hold a feed signing key, is unset"},
		"signing variable holds no key": {"  - {name: npm-internal, format: npm, type: hosted}",
			"replication: {source: true, signing_key_envs: [STOWHOUSE_TEST_FEED_KEY_BAD]}\nauth: {anonymous_read: true}\n",
			"STOWHOUSE_TEST_FEED_KEY_BAD: bundle: signing key is not one PEM block"},
		"trusted key missing": {`  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "http://127.0.0.1:1", trusted_keys: ["` + public + `.missing"]}`,
			"auth: {anonymous_read: true}\n", "reading trusted key"},
	} {
		o := fakeOptions(replicationConfig(t, tc.repos, tc.rest), newFakeStore())
		o.AuditOutput, o.Logger = &testutil.SyncBuffer{}, newJSONLogger(io.Discard)
		srv, err := New(t.Context(), o)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: New = %v, want an error with %q", name, err, tc.want)
		}
		if srv != nil {
			t.Errorf("%s: a server was returned", name)
		}
	}
}
