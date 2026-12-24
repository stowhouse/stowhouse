package replication

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"crypto/sha512"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

// Secrets of the test source's tokens.
const (
	tokReplicate = "stw_replicate"
	tokRead      = "stw_read"
)

// sourceConfig is the source installation's configuration: hosted npm
// "npm", hosted oci "oci", hosted PyPI "pypi", a proxy, a token that may
// replicate npm, oci and pypi, and one that may only read.
func sourceConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm, format: npm, type: hosted}
  - {name: oci, format: oci, type: hosted}
  - {name: other, format: npm, type: hosted}
  - {name: pypi, format: pypi, type: hosted}
  - {name: proxy, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
auth:
  tokens:
    - {name: replica, sha256: ` + auth.Hash(tokReplicate) + `, repositories: [npm, oci, pypi, proxy], scopes: [replicate]}
    - {name: reader, sha256: ` + auth.Hash(tokRead) + `, repositories: ["*"], scopes: [read]}
`))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// source is a source installation: its stores and its HTTP server.
type source struct {
	t     *testing.T
	store *testutil.Store
	blobs *blob.FS
	srv   *httptest.Server
	// fail, when set, answers every request with it instead.
	mu   sync.Mutex
	fail func(w http.ResponseWriter, r *http.Request) bool
}

func newSource(t *testing.T) *source {
	t.Helper()
	return newSourceSigning(t, nil)
}

// newSourceSigning is newSource with a source that signs its feed pages
// with signer, when not nil.
func newSourceSigning(t *testing.T, signer *Signer) *source {
	t.Helper()
	cfg := sourceConfig(t)
	s := &source{t: t, store: testutil.NewStore()}
	s.blobs = testutil.PinnedFS(t, s.store)
	if _, err := s.store.EnableReplicationSource(t.Context()); err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	src := &Source{Store: s.store, Blobs: s.blobs, Auth: a, Logger: testLogger(), Signer: signer, AcceptAccess: true,
		Repository: func(name string) (config.Repository, bool) {
			r, ok := cfg.Repository(name)
			if !ok {
				return config.Repository{}, false
			}
			return r, true
		}}
	mux := http.NewServeMux()
	src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		fail := s.fail
		s.mu.Unlock()
		if fail != nil && fail(w, r) {
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// failWith makes the source answer requests fail accepts with it.
func (s *source) failWith(f func(w http.ResponseWriter, r *http.Request) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = f
}

// put stores content as a blob and returns its digest and pin.
func (s *source) put(content string) (blob.Digest, blob.PinID) {
	s.t.Helper()
	info, err := s.blobs.Put(s.t.Context(), strings.NewReader(content), blob.Digest{})
	if err != nil {
		s.t.Fatal(err)
	}
	return info.Digest, info.Pin
}

// file returns a hosted file of content at path, stored as a blob.
func (s *source) file(path, content string) meta.HostedFile {
	d, pin := s.put(content)
	s1 := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	s512 := sha512.Sum512([]byte(content))
	return meta.HostedFile{Path: path, Digest: d, Size: int64(len(content)), ContentType: "application/octet-stream",
		SHA1: s1[:], SHA512: s512[:], Pin: pin}
}

// publish publishes name@version in repo, with tags.
func (s *source) publish(repo, name, version string, tags map[string]string) {
	s.t.Helper()
	_, err := s.store.PutHosted(s.t.Context(), meta.HostedPublish{Repo: repo, Name: name,
		Version:  &meta.HostedVersion{Version: version, Metadata: []byte(`{"name":"` + name + `"}`)},
		Files:    []meta.HostedFile{s.file(name+"/-/"+name+"-"+version+".tgz", repo+name+version)},
		DistTags: tags, Claim: true, Actor: "ci", Time: t0, Redeploy: true})
	if err != nil {
		s.t.Fatalf("publish %s@%s: %v", name, version, err)
	}
}

// link links content as a blob of image name in repo oci.
func (s *source) link(name, content string) blob.Digest {
	s.t.Helper()
	d, pin := s.put(content)
	if err := s.store.LinkOCIBlob(s.t.Context(), meta.OCIBlobLink{Repo: "oci", Name: name, Digest: d, CreatedAt: t0, CreatedBy: "ci", Pin: pin}); err != nil {
		s.t.Fatal(err)
	}
	return d
}

// manifest stores content as a manifest of image name with refs and tag.
func (s *source) manifest(name, content, tag string, refs ...meta.OCIRef) blob.Digest {
	s.t.Helper()
	d, pin := s.put(content)
	_, err := s.store.PutOCIManifest(s.t.Context(), meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: "oci", Name: name, Digest: d, MediaType: "application/vnd.oci.image.index.v1+json", Size: int64(len(content))},
		Refs:     refs, Tag: tag, MoveTag: true, Actor: "ci", Time: t0, Pin: pin})
	if err != nil {
		s.t.Fatalf("manifest %s: %v", content, err)
	}
	return d
}

// attest stores an attestation of c whose bundle is content.
func (s *source) attest(c, content string) blob.Digest {
	s.t.Helper()
	co, err := coord.Parse(c)
	if err != nil {
		s.t.Fatal(err)
	}
	d, pin := s.put(content)
	_, err = s.store.PutAttestation(s.t.Context(), meta.Attestation{Coordinates: co, ArtifactDigest: "sha512:" + strings.Repeat("ab", 64),
		PredicateType: "https://slsa.dev/provenance/v1", BundleDigest: d, BundleSize: int64(len(content)), Source: "upload",
		Result: json.RawMessage(`{"error":"not yet verified"}`), CreatedAt: t0, Pin: pin})
	if err != nil {
		s.t.Fatal(err)
	}
	return d
}

// mirror is a fake Applier: the target's records by kind and key, as a
// replace-mode apply would leave them, following the Applier contract:
// refuse (when set) names the puts the target's policy refuses, and a
// dist-tag of a refused version is skipped with it; deleting a version
// deletes its dist-tags.
type mirror struct {
	mu      sync.Mutex
	rows    map[string]record.Line
	batches []Batch
	err     error
	refuse  func(record.Line) string
	// keep, when set, names the deletes the target keeps.
	keep func(record.Line) string
}

func newMirror() *mirror { return &mirror{rows: map[string]record.Line{}} }

func (m *mirror) Apply(_ context.Context, b Batch) (ApplyReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return ApplyReport{}, m.err
	}
	m.batches = append(m.batches, b)
	var rep ApplyReport
	refused := map[string]bool{}
	for _, l := range b.Lines {
		k := id(l.Kind, l.Rec.Key())
		if l.Op == record.OpDelete && m.keep != nil && m.keep(l) != "" {
			rep.Kept = append(rep.Kept, Refusal{Kind: l.Kind, Key: l.Rec.Key(), Reason: m.keep(l)})
			continue
		}
		if l.Op == record.OpDelete {
			delete(m.rows, k)
			if l.Kind == record.KindHostedVersion {
				key := l.Rec.Key()
				for rk, r := range m.rows {
					if dt, ok := r.Rec.(*record.HostedDistTag); ok && dt.Repo == key[0] && dt.Name == key[1] && dt.Version == key[2] {
						delete(m.rows, rk)
					}
				}
			}
			continue
		}
		reason := ""
		if m.refuse != nil {
			reason = m.refuse(l)
		}
		if dt, ok := l.Rec.(*record.HostedDistTag); ok && refused[id(record.KindHostedVersion, []string{dt.Repo, dt.Name, dt.Version})] {
			reason = "depends on a refused version"
		}
		if reason != "" {
			refused[k] = true
			rep.Refused = append(rep.Refused, Refusal{Kind: l.Kind, Key: l.Rec.Key(), Reason: reason})
			continue
		}
		m.rows[k] = l
	}
	return rep, nil
}

// has reports whether the mirror holds the record of kind with key.
func (m *mirror) has(kind string, key ...string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.rows[id(kind, key)]
	return ok
}

// lines splits an NDJSON body into decoded lines.
func lines(t *testing.T, body []byte) []record.Line {
	t.Helper()
	var out []record.Line
	for _, raw := range bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		l, err := record.Decode(raw, record.OpPut, record.OpDelete)
		if err != nil {
			t.Fatalf("line %s: %v", raw, err)
		}
		out = append(out, l)
	}
	return out
}

// names lists lines as "<op> <kind> <key>".
func names(ls []record.Line) []string {
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.Op + " " + l.Kind + " " + strings.Join(l.Rec.Key(), "|")
	}
	return out
}
