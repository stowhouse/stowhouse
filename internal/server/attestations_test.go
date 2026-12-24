package server

import (
	"context"
	"crypto/sha1" //nolint:gosec // The hosted store records SHA-1 because npm and PyPI metadata carry it.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

const (
	tokenReader = "stw_server_reader" //nolint:gosec // Test token.
	tokenScoped = "stw_server_scoped" //nolint:gosec // Test token.
)

// attestationWorld is a node with hosted npm and generic repositories, the
// generic one enforcing a provenance rule, trusting a fake sigstore, and
// tokens that may write (writer), only read (reader) or write only
// packages of another scope (scoped). wrap, when not nil, wraps the
// metadata store the node opens.
func attestationWorld(t *testing.T, wrap func(*fakeStore) meta.Store) (*running, *fakeStore, *fakesigstore.Sigstore) {
	t.Helper()
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(rootFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	cfg := w.configWith(t, "public", `auth:
  anonymous_read: true
  tokens:
    - {name: writer, sha256: `+auth.Hash(tokenWriter)+`, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: `+auth.Hash(tokenReader)+`, repositories: ["*"], scopes: [read]}
    - {name: scoped, sha256: `+auth.Hash(tokenScoped)+`, repositories: ["*"], scopes: [read, write], paths: ["@other/*"]}
`)
	cfg.SupplyChain.Sigstore.TrustedRootFile = rootFile
	h := config.DefaultHosted()
	id := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main")
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "prod-provenance", Type: provenance.RuleProvenance, OnError: config.FailClosed,
		Params: &provenance.Params{Identities: []provenance.Identity{{Issuer: id.Issuer, Subject: id.Subject}}}})
	cfg.Repositories = append(cfg.Repositories,
		config.Repository{Name: "npm-internal", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h, Policy: []string{"prod-provenance"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	o := fakeOptions(cfg, store)
	if wrap != nil {
		o.OpenMeta = func(context.Context, config.Metadata) (meta.Store, error) { return wrap(store), nil }
	}
	r := start(t, o)
	r.waitReady(t)
	return r, store, fs
}

// seedLib publishes @acme/lib@1.0.0 to npm-internal in store and returns
// its tarball.
func seedLib(t *testing.T, store *fakeStore) []byte {
	t.Helper()
	tarball := []byte("the tarball")
	s1, s256, s512 := sha1.Sum(tarball), sha256.Sum256(tarball), sha512.Sum512(tarball) //nolint:gosec // See the import.
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{
		Repo: "npm-internal", Name: "@acme/lib", Version: &meta.HostedVersion{Version: "1.0.0",
			Metadata: []byte(`{"name":"@acme/lib","version":"1.0.0","dist":{"shasum":"x"}}`)},
		Files: []meta.HostedFile{{Path: "@acme/lib/-/lib-1.0.0.tgz", Digest: blob.Digest(s256), Size: int64(len(tarball)), SHA1: s1[:], SHA512: s512[:],
			Pin: testutil.PinBlob(t, store, blob.Digest(s256))}},
		Actor: "ci", Time: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	return tarball
}

// libBundle is a SLSA v1 attestation by the acme release workflow over
// content's SHA-512.
func libBundle(t *testing.T, fs *fakesigstore.Sigstore, content []byte) string {
	t.Helper()
	sum := sha512.Sum512(content)
	id := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main")
	b, err := fs.Attest(id, fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil,
		fakesigstore.Subject{Name: "lib.tgz", Digest: map[string]string{"sha512": hex.EncodeToString(sum[:])}}), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const libPath = "/api/v1/hosted/npm-internal/attestations/@acme%2Flib/1.0.0"

// The hosted attestation upload stores a bundle for a version of a hosted
// repository, for a token that may write the package, and refuses
// everything else with a JSON error.
func TestAttestationUpload(t *testing.T) {
	r, store, fs := attestationWorld(t, nil)
	tarball := seedLib(t, store)
	s512 := sha512.Sum512(tarball)
	attest := func(content []byte) string { return libBundle(t, fs, content) }
	good := attest(tarball)
	otherCA, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	const path = libPath
	for name, tc := range map[string]struct {
		path, body string
		hdr        []string
		status     int
		want       string
	}{
		"unknown repository": {"/api/v1/hosted/nope/attestations/a/1", good, bearer(tokenWriter), http.StatusNotFound, `no hosted npm or pypi repository \"nope\"`},
		"proxy repository":   {"/api/v1/hosted/npm/attestations/a/1", good, bearer(tokenWriter), http.StatusNotFound, "takes attestations"},
		"generic repository": {"/api/v1/hosted/files/attestations/a/1", good, bearer(tokenWriter), http.StatusNotFound, "takes attestations"},
		"anonymous":          {path, good, nil, http.StatusUnauthorized, ""},
		"read-only token":    {path, good, bearer(tokenReader), http.StatusForbidden, `token "reader" may not write`},
		"other package":      {path, good, bearer(tokenScoped), http.StatusForbidden, `token "scoped" may not write "@acme/lib"`},
		"too large":          {path, strings.Repeat(" ", sigstore.MaxBundleBytes+1), bearer(tokenWriter), http.StatusRequestEntityTooLarge, "bundle larger than"},
		"not a bundle":       {path, "{}", bearer(tokenWriter), http.StatusBadRequest, "invalid sigstore bundle"},
		"unknown version":    {"/api/v1/hosted/npm-internal/attestations/@acme%2Flib/9.9.9", good, bearer(tokenWriter), http.StatusNotFound, "npm:@acme/lib@9.9.9"},
		"other bytes":        {path, attest([]byte("other")), bearer(tokenWriter), http.StatusUnprocessableEntity, "covers no file of the version"},
		"untrusted CA":       {path, libBundle(t, otherCA, tarball), bearer(tokenWriter), http.StatusUnprocessableEntity, "not a sigstore signature over sha512:"},
		"invalid name":       {"/api/v1/hosted/npm-internal/attestations/a%20b/1", good, bearer(tokenWriter), http.StatusBadRequest, "invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			code, body := r.send(t, http.MethodPut, tc.path, tc.body, tc.hdr...)
			if code != tc.status || !strings.Contains(body, tc.want) {
				t.Errorf("PUT %s = %d %s, want %d with %q", tc.path, code, body, tc.status, tc.want)
			}
		})
	}

	code, body := r.send(t, http.MethodPut, path, good, bearer(tokenWriter)...)
	if code != http.StatusCreated || !strings.Contains(body, `"coordinates":"npm:@acme/lib@1.0.0"`) ||
		!strings.Contains(body, `"artifact_digests":["sha512:`+hex.EncodeToString(s512[:])+`"]`) ||
		!strings.Contains(body, `"predicate_type":"`+fakesigstore.SLSAProvenanceV1+`"`) {
		t.Fatalf("PUT = %d %s", code, body)
	}
	if code, body := r.send(t, http.MethodPut, path, good, bearer(tokenWriter)...); code != http.StatusOK {
		t.Errorf("second PUT = %d %s, want 200", code, body)
	}
	got, err := store.ListAttestations(t.Context(), coord.Coordinates{Ecosystem: config.FormatNPM, Name: "@acme/lib", Version: "1.0.0"})
	if err != nil || len(got) != 1 || got[0].Source != provenance.SourceUpload {
		t.Errorf("stored = %+v, %v", got, err)
	}
	// SIG-6: the packument lists the uploaded bundle, as after a publish
	// with provenance: the version's dist.attestations is set, and the
	// rest of dist kept.
	v, err := store.GetHostedVersion(t.Context(), "npm-internal", "@acme/lib", "1.0.0")
	if err != nil || !strings.Contains(string(v.Metadata), `"attestations":{`) ||
		!strings.Contains(string(v.Metadata), `"predicateType":"`+fakesigstore.SLSAProvenanceV1+`"`) ||
		!strings.Contains(string(v.Metadata), `"shasum":"x"`) {
		t.Errorf("version metadata after the upload = %s, %v", v.Metadata, err)
	}
	if line := r.audit.String(); !strings.Contains(line, `"action":"hosted_attestation"`) || !strings.Contains(line, `"principal":"writer"`) {
		t.Errorf("audit log has no attestation upload by writer:\n%s", line)
	}
}

// A provenance rule is built with the node's attestation evidence and
// judges publishes: a generic file has no version, so nothing can attest
// it, and a repository enforcing the rule refuses it.
func TestProvenanceRuleRefusesPublish(t *testing.T) {
	r, _, _ := attestationWorld(t, nil)
	code, body := r.send(t, http.MethodPut, "/repository/files/dist/app.tgz", "app", bearer(tokenWriter)...)
	if code != http.StatusForbidden || !strings.Contains(body, "refused by policy rule prod-provenance") || !strings.Contains(body, "has no version") {
		t.Errorf("PUT = %d %s, want 403 from prod-provenance", code, body)
	}
}

// A version that holds as many attestations as it may refuses another
// (422), a body that cannot be read is 400, and a store failure is a 500
// whose details stay in the log.
func TestAttestationUploadFailures(t *testing.T) {
	t.Run("too many", func(t *testing.T) {
		r, store, fs := attestationWorld(t, nil)
		tarball := seedLib(t, store)
		sum := sha512.Sum512(tarball)
		c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "@acme/lib", Version: "1.0.0"}
		for i := range meta.MaxAttestationsPerArtifact {
			d := blob.Digest(sha256.Sum256([]byte{byte(i)}))
			if _, err := store.PutAttestation(t.Context(), meta.Attestation{Coordinates: c, ArtifactDigest: "sha512:" + hex.EncodeToString(sum[:]),
				BundleDigest: d, BundleSize: 1, Source: "upload", Result: []byte("{}"), CreatedAt: time.Now(),
				Pin: testutil.PinBlob(t, store, d)}); err != nil {
				t.Fatal(err)
			}
		}
		if code, body := r.send(t, http.MethodPut, libPath, libBundle(t, fs, tarball), bearer(tokenWriter)...); code != http.StatusUnprocessableEntity || !strings.Contains(body, "attestations") {
			t.Errorf("PUT = %d %s, want 422", code, body)
		}
	})
	t.Run("unreadable body", func(t *testing.T) {
		r, store, _ := attestationWorld(t, nil)
		seedLib(t, store)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, libPath, io.NopCloser(failingReader{}))
		req.Header.Set("Authorization", "Bearer "+tokenWriter)
		rec := httptest.NewRecorder()
		r.srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "reading the bundle") {
			t.Errorf("PUT = %d %s, want 400", rec.Code, rec.Body)
		}
	})
	t.Run("bundle being collected", func(t *testing.T) {
		// GC is deleting the bundle's blob (A has decided on it before the
		// upload's Put): the guard refuses the reference, the client is
		// told to retry, and nothing is stored.
		r, store, fs := attestationWorld(t, func(s *fakeStore) meta.Store { return collectingStore{s} })
		tarball := seedLib(t, store)
		code, body := r.send(t, http.MethodPut, libPath, libBundle(t, fs, tarball), bearer(tokenWriter)...)
		if code != http.StatusServiceUnavailable || !strings.Contains(body, "being deleted") {
			t.Errorf("PUT = %d %s, want 503", code, body)
		}
		c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "@acme/lib", Version: "1.0.0"}
		if got, err := store.ListAttestations(t.Context(), c); err != nil || len(got) != 0 {
			t.Errorf("attestations after a refused upload = %v, %v", got, err)
		}
	})
	t.Run("store fails", func(t *testing.T) {
		r, store, fs := attestationWorld(t, func(s *fakeStore) meta.Store { return putFailStore{s} })
		tarball := seedLib(t, store)
		code, body := r.send(t, http.MethodPut, libPath, libBundle(t, fs, tarball), bearer(tokenWriter)...)
		if code != http.StatusInternalServerError || strings.Contains(body, "store down") {
			t.Errorf("PUT = %d %s, want a 500 without the details", code, body)
		}
		if !strings.Contains(r.logs.String(), "store down") {
			t.Error("the failure is not in the log")
		}
	})
}

// putFailStore fails every attestation write.
type putFailStore struct{ *fakeStore }

func (putFailStore) PutAttestation(context.Context, meta.Attestation) (meta.Attestation, error) {
	return meta.Attestation{}, errors.New("store down")
}

// collectingStore answers every attestation write as the blob guard does
// while garbage collection deletes the bundle's blob.
type collectingStore struct{ *fakeStore }

func (collectingStore) PutAttestation(_ context.Context, a meta.Attestation) (meta.Attestation, error) {
	return meta.Attestation{}, fmt.Errorf("attestation: %w: %s is being deleted", meta.ErrBlobUnpinned, a.BundleDigest)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
