package migrate

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

var (
	published = time.Date(2023, 3, 4, 5, 6, 7, 0, time.UTC)
	testNow   = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
)

type fixedResolver struct{}

func (fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

// target is an installation content is migrated to.
type target struct {
	t     testing.TB
	store meta.Store
	blobs *blob.FS
	cfg   *config.Config
	audit *bytes.Buffer
	rec   *audit.Recorder
	items []Item
}

const baseConfig = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /nonexistent}}
  metadata: {type: postgres, postgres: {dsn_env: X}}
audit: {output: stderr}
auth: {anonymous_read: true}
access: {enabled: true}
runtime_repositories: {enabled: true}
`

func newTarget(t testing.TB, store meta.Store, extra string) *target {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(baseConfig + extra))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, store)
	var buf bytes.Buffer
	rec, err := audit.New(audit.Options{Output: nopCloser{&buf}, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	return &target{t: t, store: store, blobs: fs, cfg: cfg, audit: &buf, rec: rec}
}

func noSleep(ctx context.Context, _ time.Duration) error { return ctx.Err() }

func (tg *target) options(src *fakeupstream.Legacy, nexus bool, c ClientOptions) Options {
	tg.t.Helper()
	c.URL = src.URL
	if c.Sleep == nil {
		c.Sleep = noSleep
	}
	cl, err := NewClient(c)
	if err != nil {
		tg.t.Fatal(err)
	}
	o := Options{Client: cl, Store: tg.store, Blobs: tg.blobs, Config: tg.cfg, Engines: bundle.PolicyEngines(tg.store, nil), Audit: tg.rec,
		PinTTL: time.Hour, Now: func() time.Time { return testNow }, Resolver: fixedResolver{},
		Detail: func(it Item) error { tg.items = append(tg.items, it); return nil }}
	if o.Source = NewArtifactory(cl); nexus {
		o.Source = NewNexus(cl)
	}
	return o
}

func (tg *target) run(o Options) *Report {
	tg.t.Helper()
	tg.items = nil
	rep, err := Run(tg.t.Context(), o)
	if err != nil {
		tg.t.Fatalf("run: %v", err)
	}
	return rep
}

func (r *Report) repo(t testing.TB, name string) *RepoReport {
	t.Helper()
	for _, rr := range r.Repositories {
		if rr.Source.Name == name {
			return rr
		}
	}
	t.Fatalf("no report of %q", name)
	return nil
}

func (tg *target) file(repo, path string) meta.HostedFile {
	tg.t.Helper()
	f, err := tg.store.GetHostedFile(tg.t.Context(), repo, path)
	if err != nil {
		tg.t.Fatalf("%s: %s: %v", repo, path, err)
	}
	return f
}

// world is a source with a hosted repository of every format.
type world struct {
	src    *fakeupstream.Legacy
	nexus  bool
	images fakeupstream.OCIImage
	deb    []byte
}

// signedRepos are the target's apt and rpm repositories, which only the
// file may define.
const signedRepos = `repositories:
  - {name: apt-hosted, format: apt, type: hosted, apt: {signing_key_env: K, distributions: [stable]}}
  - {name: yum-hosted, format: rpm, type: hosted, rpm: {signing_key_env: K}}
`

func newWorld(t testing.TB, nexus bool) *world {
	t.Helper()
	w := &world{nexus: nexus}
	hosted := "local"
	names := map[string]string{"npm": "npm", "pypi": "pypi", "go": "go", "cargo": "cargo", "helm": "helm", "conda": "conda", "docker": "docker",
		"mvn": "maven", "raw": "generic", "apt": "debian", "yum": "rpm", "nuget": "nuget"}
	if nexus {
		w.src = fakeupstream.NewNexus(t)
		hosted = "hosted"
		names["mvn"], names["raw"], names["apt"], names["yum"] = "maven2", "raw", "apt", "yum"
	} else {
		w.src = fakeupstream.NewArtifactory(t)
	}
	for name, format := range names {
		w.src.AddRepo(name+"-hosted", format, hosted, nil)
	}

	npm := fakeupstream.NewNPM(t)
	npm.Add(t, "leftpad", "1.0.0", nil, published)
	npm.Add(t, "leftpad", "1.1.0", nil, published.Add(time.Hour))
	npm.Add(t, "rightpad", "2.0.0", nil, published)
	w.src.PutNPM(t, "npm-hosted", npm)

	pypi := fakeupstream.NewPyPI(t)
	pypi.Add(t, "Acme.Tools", "1.0", nil, published)
	w.src.PutPyPI(t, "pypi-hosted", pypi)

	cargo := fakeupstream.NewCargo(t)
	cargo.Add(t, "acme-core", "0.1.0", nil, published)
	cargo.Add(t, "acme-util", "0.2.0", []fakeupstream.CargoDep{{Name: "acme-core", Req: "^0.1"}}, published)
	w.src.PutCargo(t, "cargo-hosted", cargo)

	gomod := fakeupstream.NewGo(t)
	gomod.Add(t, "acme.example/lib", "v1.0.0", map[string]string{"lib.go": "package lib\n"}, published)
	gomod.Add(t, "acme.example/lib", "v1.1.0", map[string]string{"lib.go": "package lib // 1.1\n"}, published)
	w.src.PutGo(t, "go-hosted", gomod)

	oci := fakeupstream.NewOCI(t)
	w.images = oci.AddImage(t, "team/app", "1.0", "linux/amd64", "linux/arm64")
	w.src.PutOCI(t, "docker-hosted", oci)

	file := func(path, body, name, version string) fakeupstream.LegacyFile {
		return fakeupstream.LegacyFile{Path: path, Body: []byte(body), Modified: published, By: "ci", Name: name, Version: version}
	}
	w.src.Put(t, "helm-hosted", file("web-1.2.3.tgz", string(fakeupstream.HelmChart(t, "web", "1.2.3", "")), "web", "1.2.3"),
		file("web-1.2.3.tgz.prov", "-----BEGIN PGP SIGNED MESSAGE-----\n", "web", "1.2.3"), file("index.yaml", "entries: {}\n", "", ""))
	w.src.Put(t, "conda-hosted", file("linux-64/web-1.0-0.conda", string(fakeupstream.CondaFile(t, fakeupstream.CondaPackage{Name: "web", Version: "1.0", Build: "0", Subdir: "linux-64"})), "web", "1.0"),
		file("noarch/old-tool-1.0-0.tar.bz2", string(fakeupstream.OldCondaPackage), "old-tool", "1.0"), file("noarch/repodata.json", "{}", "", ""))
	const mvn = "org/acme/lib/1.0/lib-1.0"
	w.src.Put(t, "mvn-hosted", file(mvn+".jar", "jar", "lib", "1.0"), file(mvn+".jar.sha1", "x", "lib", "1.0"), file(mvn+".pom", "<project/>", "lib", "1.0"),
		file("org/acme/lib/maven-metadata.xml", "<metadata/>", "", ""))
	raw := file("tools/a_b.txt", "hello", "tools/a_b.txt", "")
	raw.ContentType = "text/plain"
	w.src.Put(t, "raw-hosted", raw)
	w.deb = fakeupstream.MinimalDeb(t, "acme-cli", "1.0-1", "amd64")
	w.src.Put(t, "apt-hosted", file("pool/a/acme-cli/acme-cli_1.0-1_amd64.deb", string(w.deb), "acme-cli", "1.0-1"),
		file("dists/stable/Release", "x", "", ""), file("pool/a/acme-cli/acme-cli_1.0-1.dsc", "x", "", ""))
	w.src.Put(t, "yum-hosted", file("Packages/acme-cli-1.0-1.x86_64.rpm", string(fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "acme-cli", Version: "1.0", Release: "1", Arch: "x86_64", Epoch: -1})), "acme-cli", "1.0-1"),
		file("repodata/repomd.xml", "x", "", ""))
	w.src.Put(t, "nuget-hosted", file("acme/1.0.0", "x", "acme", "1.0.0"))
	return w
}

func eachProduct(t *testing.T, fn func(t *testing.T, nexus bool)) {
	for _, nexus := range []bool{true, false} {
		t.Run(map[bool]string{true: "nexus", false: "artifactory"}[nexus], func(t *testing.T) { fn(t, nexus) })
	}
}

// contents is how many files each repository of a world brings.
var contents = map[string]int64{"npm-hosted": 3, "pypi-hosted": 1, "cargo-hosted": 2, "go-hosted": 2, "helm-hosted": 2, "conda-hosted": 2, "docker-hosted": 4,
	"mvn-hosted": 2, "raw-hosted": 1, "apt-hosted": 1, "yum-hosted": 1}

// TestRunEveryFormat plans, applies and repeats the migration of a
// repository of every format from both products.
func TestRunEveryFormat(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		w := newWorld(t, nexus)
		testEveryFormat(t, w, newTarget(t, testutil.NewStore(), signedRepos))
	})
}

func testEveryFormat(t *testing.T, w *world, tg *target) {
	t.Helper()
	ctx := t.Context()
	o := tg.options(w.src, w.nexus, ClientOptions{})

	plan := tg.run(o)
	for name, n := range contents {
		if rr := plan.repo(t, name); rr.Content == nil || rr.Content.Planned != n || rr.Content.Failed+rr.Content.Conflicts+rr.Content.Copied != 0 {
			t.Errorf("plan of %s: %s %q %+v, want %d planned", name, rr.Action, rr.Reason, rr.Content, n)
		}
	}
	if rr := plan.repo(t, "nuget-hosted"); rr.Action != ActionSkip || !strings.Contains(rr.Reason, "NuGet") {
		t.Errorf("nuget: %s %q", rr.Action, rr.Reason)
	}
	if rs, _, err := tg.store.ListRuntimeRepositories(ctx); err != nil || len(rs) != 0 {
		t.Fatalf("the plan created repositories: %v %v", rs, err)
	}
	if u, err := tg.store.GetUsage(ctx, "apt-hosted"); err != nil || u.Files != 0 {
		t.Fatalf("the plan wrote content: %+v %v", u, err)
	}

	o.Apply = true
	rep := tg.run(o)
	for name, n := range contents {
		if rr := rep.repo(t, name); rr.Content == nil || rr.Content.Copied != n || rr.Content.Files != rr.Content.Copied+rr.Content.Unsupported {
			t.Errorf("%s: %s %q %+v, want %d copied", name, rr.Action, rr.Reason, rr.Content, n)
		}
	}
	if rep.Incomplete() {
		t.Errorf("items: %+v", rep.Items)
	}
	if c := rep.repo(t, "apt-hosted").Content; c.Unsupported != 1 || c.Generated != 1 {
		t.Errorf("apt: %+v, want the .dsc unsupported and Release generated", c)
	}

	f := tg.file("npm-hosted", "leftpad/-/leftpad-1.1.0.tgz")
	if product := rep.Product; !f.CreatedAt.Equal(published.Add(time.Hour)) || f.CreatedBy != "migrate:"+product+"/ci" {
		t.Errorf("npm file dated %v by %q", f.CreatedAt, f.CreatedBy)
	}
	if v, err := tg.store.GetHostedVersion(ctx, "npm-hosted", "leftpad", "1.1.0"); err != nil || !v.CreatedAt.Equal(published.Add(time.Hour)) || !strings.Contains(string(v.Metadata), "sha512-") {
		t.Errorf("npm version: %+v %v", v, err)
	}
	tags, err := tg.store.GetHostedDistTags(ctx, "npm-hosted", "leftpad")
	if err != nil || tags["latest"] != "1.1.0" {
		t.Errorf("dist-tags = %v, %v", tags, err)
	}
	tg.file("go-hosted", "acme.example/lib/@v/v1.0.0.mod")
	if f := tg.file("raw-hosted", "tools/a_b.txt"); f.ContentType != "text/plain" || !f.CreatedAt.Equal(published) {
		t.Errorf("raw file: %+v", f)
	}
	tg.file("mvn-hosted", "org/acme/lib/1.0/lib-1.0.pom")
	tg.file("helm-hosted", "charts/web/web-1.2.3.tgz.prov")
	tg.file("conda-hosted", "noarch/old-tool-1.0-0.tar.bz2")
	if v, err := tg.store.GetHostedVersion(ctx, "conda-hosted", "web", "1.0-0.linux-64"); err != nil || !strings.Contains(string(v.Metadata), "BSD-3-Clause") {
		t.Errorf("conda version: %+v %v", v, err)
	}
	d, err := tg.store.GetOCITag(ctx, "docker-hosted", "team/app", "1.0")
	if err != nil || d.String() != w.images.Index {
		t.Errorf("tag = %v, %v; want %s", d, err, w.images.Index)
	}
	for _, m := range w.images.Manifests {
		md, _ := blob.ParseDigest(m)
		if _, err := tg.store.GetOCIManifest(ctx, "docker-hosted", "team/app", md); err != nil {
			t.Errorf("platform manifest: %v", err)
		}
	}
	for _, b := range w.images.Blobs {
		bd, _ := blob.ParseDigest(b)
		if _, err := tg.store.GetOCIBlobLink(ctx, "docker-hosted", "team/app", bd); err != nil {
			t.Errorf("layer: %v", err)
		}
	}
	if !strings.Contains(tg.audit.String(), "migration") {
		t.Error("nothing was audited")
	}

	before := len(w.src.Requests())
	again := tg.run(o)
	for name, n := range contents {
		if rr := again.repo(t, name); rr.Action != ActionExists || rr.Content.Held != n || rr.Content.Copied != 0 {
			t.Errorf("again %s: %s %+v, want %d held", name, rr.Action, rr.Content, n)
		}
	}
	for _, r := range w.src.Requests()[before:] {
		if strings.HasSuffix(r, ".tgz") || strings.HasSuffix(r, ".zip") || strings.HasSuffix(r, ".jar") || strings.Contains(r, "/blobs/") {
			t.Errorf("a repeat downloads %s", r)
		}
	}
}
