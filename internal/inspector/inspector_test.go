package inspector

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1" //nolint:gosec // A hosted file's other digest, as npm wants it.
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inspect"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// keyBody is the part of the test's private key that is secret: nothing
// stowhouse stores or logs may hold it.
const keyBody = "MIIEowIBAAKCAQEAxVn3vnZ0hX0jJx1c2c3dQk1m5hQ2b8z9c0v1p2q3r4s5t6u7"

const pemKey = "-----BEGIN RSA PRIVATE KEY-----\n" + keyBody + "\nAbCdEf==\n-----END RSA PRIVATE KEY-----\n"

const dpkgStatus = `Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.11-1~deb12u1

Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.15-2+b2

`

const osRelease = "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"

func tarGz(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func wheel(t testing.TB) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string]string{
		"demo-1.2.3.dist-info/METADATA": "Metadata-Version: 2.1\nName: demo\nVersion: 1.2.3\nLicense: MIT\n\nA demo.\n",
		"demo/__init__.py":              "print('hello')\n",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(data))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	store *testutil.Store
	blobs *blob.FS
	clk   *clock
	log   *bytes.Buffer
	insp  *Inspector
	repos []config.Repository
	cfg   config.Inspect
}

var testRepos = []config.Repository{
	{Name: "wheels", Format: config.FormatPyPI, Type: config.TypeHosted},
	{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted},
	{Name: "hub", Format: config.FormatOCI, Type: config.TypeProxy},
	{Name: "pypi", Format: config.FormatPyPI, Type: config.TypeProxy},
}

func newEnv(t *testing.T, change func(*config.Inspect)) *env {
	t.Helper()
	e := &env{store: testutil.NewStore(), clk: &clock{t: t0}, log: &bytes.Buffer{}, repos: testRepos}
	e.blobs = testutil.PinnedFS(t, e.store)
	e.cfg = config.Inspect{Enabled: true, Secrets: true, PollInterval: config.Duration(time.Minute), Concurrency: 2,
		Timeout: config.Duration(time.Minute), MaxArtifactBytes: 1 << 20, MaxUnpackedBytes: 8 << 20}
	if change != nil {
		change(&e.cfg)
	}
	rec, err := audit.New(audit.Options{Output: e.log, Store: e.store, Now: e.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	e.insp, err = New(Options{Config: e.cfg, Repositories: func() []config.Repository { return e.repos }, Store: e.store, Blobs: e.blobs,
		Audit: flushing{rec}, Now: e.clk.now, Logger: slog.New(slog.NewTextHandler(e.log, nil)), Metrics: NewMetrics(metrics.NewRegistry())})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// flushing writes each audit row before it returns, so a test reads it.
type flushing struct{ *audit.Recorder }

func (f flushing) Activity(ctx context.Context, req audit.Request, a audit.Activity) error {
	return errors.Join(f.Recorder.Activity(ctx, req, a), f.Flush(ctx))
}

func (e *env) put(t *testing.T, data []byte) blob.Info {
	t.Helper()
	info, err := e.blobs.Put(context.Background(), bytes.NewReader(data), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// publish stores data as a file of version name@version of the hosted
// repository wheels.
func (e *env) publish(t *testing.T, name, version, file string, data []byte) meta.InspectionTarget {
	const repo = "wheels"
	t.Helper()
	info := e.put(t, data)
	s1 := sha1.Sum(data) //nolint:gosec // See the import.
	s512 := sha512.Sum512(data)
	path := name + "/" + version + "/" + file
	if _, err := e.store.PutHosted(context.Background(), meta.HostedPublish{Repo: repo, Name: name,
		Version: &meta.HostedVersion{Version: version, Metadata: []byte(`{}`)},
		Files: []meta.HostedFile{{Path: path, Digest: info.Digest, Size: info.Size, ContentType: "application/octet-stream",
			SHA1: s1[:], SHA512: s512[:], Pin: info.Pin}}, Actor: "ci", Time: e.clk.now()}); err != nil {
		t.Fatal(err)
	}
	return meta.InspectionTarget{Repo: repo, Content: meta.SBOMContentHosted,
		Coordinates: coord.Coordinates{Ecosystem: "pypi", Name: name, Version: version}, Path: path, Digest: info.Digest}
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// manifestOf writes an image manifest over layers that are stored, and
// over missing ones that are not.
func (e *env) manifestOf(t *testing.T, config string, layers [][]byte, missing ...[]byte) []byte {
	t.Helper()
	m := map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": descriptor{config, blob.Sum([]byte(`{}`)).String(), 2}}
	var ds []descriptor
	for _, l := range layers {
		e.put(t, l)
	}
	for _, l := range append(layers, missing...) {
		ds = append(ds, descriptor{"application/vnd.oci.image.layer.v1.tar+gzip", blob.Sum(l).String(), int64(len(l))})
	}
	m["layers"] = ds
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// push stores body as a manifest of image name of the hosted repository.
func (e *env) push(t *testing.T, name string, body []byte) meta.InspectionTarget {
	t.Helper()
	info := e.put(t, body)
	if _, err := e.store.PutOCIManifest(context.Background(), meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: "images", Name: name,
		Digest: info.Digest, MediaType: "application/vnd.oci.image.manifest.v1+json", Size: info.Size}, Pin: info.Pin, Actor: "ci", Time: e.clk.now()}); err != nil {
		t.Fatal(err)
	}
	return meta.InspectionTarget{Repo: "images", Content: meta.SBOMContentOCI,
		Coordinates: coord.Coordinates{Ecosystem: "oci", Name: name, Version: info.Digest.String()}, Digest: info.Digest}
}

// cache stores body as a manifest the proxy hub cached.
func (e *env) cache(t *testing.T, name string, body []byte) meta.InspectionTarget {
	t.Helper()
	info := e.put(t, body)
	c := coord.Coordinates{Ecosystem: "oci", Name: name, Version: info.Digest.String()}
	if err := e.store.PutArtifact(context.Background(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "hub", Coordinates: c, Filename: meta.OCICachedManifestFilename},
		Digest: info.Digest, Size: info.Size, UpstreamURL: "https://registry.example/v2/" + name, CreatedAt: e.clk.now(), Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
	return meta.InspectionTarget{Repo: "hub", Content: meta.SBOMContentCachedOCI, Coordinates: c, Digest: info.Digest}
}

func (e *env) round(t *testing.T) RoundStats {
	t.Helper()
	st, err := e.insp.Round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (e *env) record(t *testing.T, target meta.InspectionTarget) meta.Inspection {
	t.Helper()
	list, err := e.store.ListInspections(context.Background(), meta.InspectionFilter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range list {
		if i.Coordinates == target.Coordinates && i.ArtifactDigest == target.Digest {
			return i
		}
	}
	t.Fatalf("no inspection record of %s", target.Coordinates)
	return meta.Inspection{}
}

func (e *env) sboms(t *testing.T, target meta.InspectionTarget) []meta.SBOM {
	t.Helper()
	list, err := e.store.ListSBOMs(context.Background(), meta.SBOMFilter{Coordinates: target.Coordinates})
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func imageConfig() string { return imageConfigs[0] }

// TestInspector: a round reads what the inspected repositories hold,
// stores an SBOM of source "generated" and the secrets as a scan result,
// and records each artifact so that the next round has nothing to do.
func TestInspector(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	base := tarGz(t, map[string]string{"var/lib/dpkg/status": dpkgStatus, "etc/os-release": osRelease})
	app := tarGz(t, map[string]string{"root/.ssh/id_rsa": pemKey, "app/readme.txt": "hello\n"})
	image := e.push(t, "team/app", e.manifestOf(t, imageConfig(), [][]byte{base, app}))
	cached := e.cache(t, "library/debian", e.manifestOf(t, imageConfig(), [][]byte{base}))
	whl := e.publish(t, "demo", "1.2.3", "demo-1.2.3-py3-none-any.whl", wheel(t))
	// A package a proxy cached is not opened.
	other := e.put(t, wheel(t))
	if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "pypi",
		Coordinates: coord.Coordinates{Ecosystem: "pypi", Name: "demo", Version: "9.9.9"}, Filename: "demo-9.9.9.whl"},
		Digest: other.Digest, Size: other.Size, UpstreamURL: "https://pypi.example/demo.whl", CreatedAt: t0, Pin: other.Pin}); err != nil {
		t.Fatal(err)
	}

	if st := e.round(t); st != (RoundStats{Ran: true, Done: 3}) {
		t.Fatalf("round = %+v, want three done", st)
	}
	if st := e.round(t); st != (RoundStats{Ran: true}) {
		t.Errorf("second round = %+v, want nothing to do", st)
	}

	// The image: the distribution's packages with their purls, and the
	// key the upper layer holds.
	sbs := e.sboms(t, image)
	if len(sbs) != 1 || sbs[0].Source != meta.SBOMSourceGenerated || sbs[0].Format != meta.SBOMFormatCycloneDX || sbs[0].CreatedBy != Actor ||
		!strings.HasPrefix(sbs[0].Tool, inspect.Tool) || !sbs[0].Trusted() {
		t.Fatalf("image SBOMs = %+v", sbs)
	}
	comps, err := e.store.ListSBOMComponents(ctx, sbs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	purls := map[string]bool{}
	for _, c := range comps {
		purls[c.PURL] = true
	}
	for _, want := range []string{
		"pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/debian/bash@5.2.15-2%2Bb2?arch=amd64&distro=debian-12",
	} {
		if !purls[want] {
			t.Errorf("image components lack %s: %+v", want, comps)
		}
	}
	rs, err := e.store.ListScanResults(ctx, []int64{sbs[0].ID})
	if err != nil || len(rs) != 1 || rs[0].Scanner != config.ScannerSecrets || rs[0].Driver != meta.ScanDriverSecrets || !rs[0].Scanned() {
		t.Fatalf("image scan results = %+v, %v", rs, err)
	}
	want := meta.ScanFinding{ID: "secret:" + inspect.RulePrivateKey, Package: "root/.ssh/id_rsa", Severity: meta.SeverityHigh,
		Kind: meta.FindingKindSecret, Layer: blob.Sum(app).String(), Line: 1}
	if fs := rs[0].Findings; len(fs) != 1 || fs[0].Excerpt == "" || fs[0].ID != want.ID || fs[0].Package != want.Package ||
		fs[0].Severity != want.Severity || fs[0].Kind != want.Kind || fs[0].Layer != want.Layer || fs[0].Line != want.Line {
		t.Errorf("image findings = %+v, want %+v", fs, want)
	}
	if rec := e.record(t, image); rec.State != meta.InspectionDone || rec.Components != 2 || rec.Secrets != 1 || rec.Extractor != inspect.Extractor || rec.Detail != "" {
		t.Errorf("image record = %+v", rec)
	}

	// The cached image and the wheel: an SBOM each, and a result that
	// says they were looked at and hold no secret.
	for _, target := range []meta.InspectionTarget{cached, whl} {
		sbs := e.sboms(t, target)
		if len(sbs) != 1 || sbs[0].Source != meta.SBOMSourceGenerated || sbs[0].ArtifactDigest != target.Digest {
			t.Fatalf("%s: SBOMs = %+v", target.Coordinates, sbs)
		}
		rs, err := e.store.ListScanResults(ctx, []int64{sbs[0].ID})
		if err != nil || len(rs) != 1 || !rs[0].Scanned() || len(rs[0].Findings) != 0 {
			t.Errorf("%s: results = %+v, %v", target.Coordinates, rs, err)
		}
	}
	comps, _ = e.store.ListSBOMComponents(ctx, e.sboms(t, whl)[0].ID)
	if len(comps) != 1 || comps[0].PURL != "pkg:pypi/demo@1.2.3" || len(comps[0].Licences) != 1 || comps[0].Licences[0] != "MIT" {
		t.Errorf("wheel components = %+v", comps)
	}
	if list, _ := e.store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: "pypi", Name: "demo", Version: "9.9.9"}}); len(list) != 0 {
		t.Errorf("a proxy's cached package was inspected: %+v", list)
	}

	// Audited, without the secret; and the secret is nowhere in what was
	// stored or logged.
	events, err := e.store.ListAudit(ctx, meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, ev := range events {
		actions[ev.Action]++
		if ev.Principal != meta.AuditPrincipalSystem {
			t.Errorf("audit event by %q: %+v", ev.Principal, ev)
		}
	}
	if actions[ActionSBOMGenerate] != 3 || actions[ActionSecretDetect] != 1 {
		t.Errorf("audit actions = %v", actions)
	}
	stored, _ := json.Marshal(struct {
		R []meta.ScanResult
		E []meta.AuditEvent
		I meta.Inspection
	}{rs, events, e.record(t, image)})
	doc := e.document(t, sbs[0])
	for name, text := range map[string]string{"the stored rows": string(stored), "the log": e.log.String(), "the SBOM": doc} {
		if strings.Contains(text, keyBody) || strings.Contains(text, keyBody[:16]) {
			t.Errorf("%s holds the secret", name)
		}
	}
	if !strings.Contains(doc, `"stowhouse:layer"`) || !strings.Contains(doc, blob.Sum(base).String()) {
		t.Errorf("the SBOM names no layer: %s", doc)
	}
}

func (e *env) document(t *testing.T, sb meta.SBOM) string {
	t.Helper()
	rc, _, err := e.blobs.Get(context.Background(), sb.DocumentDigest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(rc); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// TestInspectorOutcomes: what is not an image, or over a limit, or
// malformed is skipped for good; what may yet come right fails and is
// tried again.
func TestInspectorOutcomes(t *testing.T) {
	e := newEnv(t, nil)
	layer := tarGz(t, map[string]string{"etc/os-release": osRelease})
	missing := tarGz(t, map[string]string{"app/late": "arrives later\n"})
	index := e.push(t, "team/index", []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"sha256:x"}]}`))
	chart := e.push(t, "team/chart", e.manifestOf(t, "application/vnd.cncf.helm.config.v1+json", [][]byte{layer}))
	schema1 := e.push(t, "team/old", []byte(`{"schemaVersion":1,"fsLayers":[{"blobSum":"sha256:x"}]}`))
	garbage := e.push(t, "team/garbage", []byte(`not json`))
	badDigest := e.push(t, "team/baddigest", []byte(`{"schemaVersion":2,"config":{"mediaType":"`+imageConfig()+`"},"layers":[{"digest":"md5:abc","size":1}]}`))
	big := e.push(t, "team/big", []byte(`{"schemaVersion":2,"config":{"mediaType":"`+imageConfig()+`"},"layers":[{"digest":"`+blob.Sum(layer).String()+`","size":99999999}]}`))
	truncated := e.push(t, "team/truncated", e.manifestOf(t, imageConfig(), [][]byte{layer[:len(layer)/2]}))
	// 16 MiB of zeros in a few kilobytes: over max_unpacked_bytes.
	bomb := e.publish(t, "bomb", "1.0", "bomb-1.0.tar.gz", tarGz(t, map[string]string{"bomb-1.0/zeros": strings.Repeat("\x00", 16<<20)}))
	huge := e.publish(t, "huge", "1.0", "huge-1.0.bin", bytes.Repeat([]byte("ab"), 1<<20))
	late := e.cache(t, "library/late", e.manifestOf(t, imageConfig(), [][]byte{layer}, missing))

	if st := e.round(t); st != (RoundStats{Ran: true, Skipped: 9, Failed: 1}) {
		t.Errorf("round = %+v", st)
	}
	for name, tc := range map[string]struct {
		target meta.InspectionTarget
		detail string
	}{
		"index":      {index, "an image index"},
		"chart":      {chart, "not a container image"},
		"schema 1":   {schema1, "schema 1"},
		"garbage":    {garbage, "not JSON"},
		"bad digest": {badDigest, "not a sha256 digest"},
		"big":        {big, "inspect.max_artifact_bytes"},
		"truncated":  {truncated, "malformed"},
		"bomb":       {bomb, "limit"},
		"huge":       {huge, "inspect.max_artifact_bytes"},
	} {
		rec := e.record(t, tc.target)
		if rec.State != meta.InspectionSkipped || rec.Detail == "" || !strings.Contains(rec.Detail, tc.detail) {
			t.Errorf("%s: record = %+v, want skipped with %q", name, rec, tc.detail)
		}
		if sbs := e.sboms(t, tc.target); len(sbs) != 0 {
			t.Errorf("%s: SBOMs = %+v", name, sbs)
		}
	}
	rec := e.record(t, late)
	if rec.State != meta.InspectionFailed || rec.Attempts != 1 || !strings.Contains(rec.Detail, blob.Sum(missing).String()) {
		t.Errorf("missing layer: record = %+v", rec)
	}

	// Not due again at once; due after the backoff, and then it succeeds
	// because a client has pulled the layer meanwhile.
	e.clk.add(time.Minute)
	if st := e.round(t); st != (RoundStats{Ran: true}) {
		t.Errorf("a minute later: %+v", st)
	}
	e.put(t, missing)
	e.clk.add(retryBase)
	if st := e.round(t); st != (RoundStats{Ran: true, Done: 1}) {
		t.Errorf("after the backoff: %+v", st)
	}
	if rec := e.record(t, late); rec.State != meta.InspectionDone || rec.Attempts != 0 {
		t.Errorf("record after the retry = %+v", rec)
	}
}

// TestInspectorScope: only the repositories the configuration names are
// read, secrets are not looked for when that is off, and a replica that
// does not get the lock does nothing.
func TestInspectorScope(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(c *config.Inspect) { c.Repositories, c.Secrets = []string{"wheels"}, false })
	whl := e.publish(t, "demo", "1.2.3", "demo-1.2.3.tar.gz", tarGz(t, map[string]string{
		"demo-1.2.3/PKG-INFO": "Metadata-Version: 2.1\nName: demo\nVersion: 1.2.3\n", "demo-1.2.3/key.pem": pemKey}))
	image := e.push(t, "team/app", e.manifestOf(t, imageConfig(), [][]byte{tarGz(t, map[string]string{"etc/os-release": osRelease})}))
	if got := e.insp.Repos(); len(got) != 1 || got[0] != (meta.SBOMRepo{Name: "wheels", Ecosystem: "pypi", Content: meta.SBOMContentHosted}) {
		t.Fatalf("repos = %+v", got)
	}

	unlock, ok, err := e.store.TryLock(ctx, meta.LockInspect)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if st := e.round(t); st.Ran {
		t.Errorf("round under another's lock = %+v", st)
	}
	unlock()

	if st := e.round(t); st != (RoundStats{Ran: true, Done: 1}) {
		t.Fatalf("round = %+v", st)
	}
	sbs := e.sboms(t, whl)
	if len(sbs) != 1 {
		t.Fatalf("SBOMs = %+v", sbs)
	}
	if rs, _ := e.store.ListScanResults(ctx, []int64{sbs[0].ID}); len(rs) != 0 {
		t.Errorf("secrets were looked for though inspect.secrets is off: %+v", rs)
	}
	if sbs := e.sboms(t, image); len(sbs) != 0 {
		t.Errorf("a repository that is not named was inspected: %+v", sbs)
	}
}

// TestInspectorReplaces: an artifact inspected again has one generated
// SBOM, the new one; an uploaded SBOM of the same artifact stays, and a
// parser that panics costs the artifact, not the replica.
func TestInspectorReplaces(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	whl := e.publish(t, "demo", "1.2.3", "demo-1.2.3-py3-none-any.whl", wheel(t))
	up := meta.SBOM{Coordinates: whl.Coordinates, ArtifactDigest: whl.Digest, Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.5",
		DocumentDigest: e.put(t, []byte("uploaded")).Digest, DocumentSize: 8, Source: meta.SBOMSourceUpload, CreatedAt: t0, CreatedBy: "ci"}
	up.Pin = testutil.PinBlob(t, e.store, up.DocumentDigest)
	if _, _, err := e.store.PutSBOM(ctx, up, []meta.SBOMComponent{}); err != nil {
		t.Fatal(err)
	}
	inventory := &inspect.Inventory{Components: []inspect.Component{{Name: "one", Version: "1", PURL: "pkg:pypi/one@1"}}}
	e.insp.inspect = func(context.Context, meta.InspectionTarget) (*inspect.Inventory, error) { return inventory, nil }
	if state, err := e.insp.one(ctx, whl); err != nil || state != meta.InspectionDone {
		t.Fatal(state, err)
	}
	first := generated(e.sboms(t, whl))
	if state, err := e.insp.one(ctx, whl); err != nil || state != meta.InspectionDone {
		t.Fatal(state, err)
	}
	if again := generated(e.sboms(t, whl)); len(again) != 1 || again[0].ID != first[0].ID {
		t.Errorf("the same inventory again: %+v, want the SBOM kept", again)
	}
	inventory = &inspect.Inventory{Components: []inspect.Component{{Name: "two", Version: "2", PURL: "pkg:pypi/two@2"}}}
	if state, err := e.insp.one(ctx, whl); err != nil || state != meta.InspectionDone {
		t.Fatal(state, err)
	}
	all := e.sboms(t, whl)
	if now := generated(all); len(all) != 2 || len(now) != 1 || now[0].ID == first[0].ID {
		t.Errorf("after another inventory: %+v, want the upload and one new generated SBOM", all)
	}

	e.insp.inspect = func(context.Context, meta.InspectionTarget) (*inspect.Inventory, error) { panic("parser bug") }
	if state, err := e.insp.one(ctx, whl); err != nil || state != meta.InspectionSkipped {
		t.Errorf("panic: %q, %v; want skipped", state, err)
	}
	e.insp.inspect = func(context.Context, meta.InspectionTarget) (*inspect.Inventory, error) {
		return nil, fmt.Errorf("read: %w", errors.New("store down"))
	}
	if state, err := e.insp.one(ctx, whl); err != nil || state != meta.InspectionFailed {
		t.Errorf("store error: %q, %v; want failed", state, err)
	}
	// A stopped replica records nothing: the next one takes the artifact up.
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	before := e.record(t, whl)
	if state, err := e.insp.one(stopped, whl); err != nil || state != "" {
		t.Errorf("stopped: %q, %v", state, err)
	}
	if after := e.record(t, whl); after != before {
		t.Errorf("a stopped inspection changed the record: %+v", after)
	}
}

func generated(list []meta.SBOM) []meta.SBOM {
	var out []meta.SBOM
	for _, sb := range list {
		if sb.Source == meta.SBOMSourceGenerated {
			out = append(out, sb)
		}
	}
	return out
}

// TestInspectorTimeout: an artifact that cannot be read within the timeout
// is skipped, not tried for ever.
func TestInspectorTimeout(t *testing.T) {
	e := newEnv(t, func(c *config.Inspect) { c.Timeout = config.Duration(20 * time.Millisecond) })
	whl := e.publish(t, "demo", "1.2.3", "demo-1.2.3-py3-none-any.whl", wheel(t))
	e.insp.inspect = func(ctx context.Context, _ meta.InspectionTarget) (*inspect.Inventory, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if st := e.round(t); st != (RoundStats{Ran: true, Skipped: 1}) {
		t.Fatalf("round = %+v", st)
	}
	if rec := e.record(t, whl); !strings.Contains(rec.Detail, "inspect.timeout") {
		t.Errorf("record = %+v", rec)
	}
}

func TestNew(t *testing.T) {
	e := newEnv(t, nil)
	for name, o := range map[string]Options{
		"no store":        {Config: e.cfg, Blobs: e.blobs, Repositories: func() []config.Repository { return nil }},
		"no blobs":        {Config: e.cfg, Store: e.store, Repositories: func() []config.Repository { return nil }},
		"no repositories": {Config: e.cfg, Store: e.store, Blobs: e.blobs},
		"zero config":     {Store: e.store, Blobs: e.blobs, Repositories: func() []config.Repository { return nil }},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
}
