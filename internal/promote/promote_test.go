package promote

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

// promoteGateType is a test rule type judged only at the promote stage:
// it refuses packages whose name contains "evil" and records the version
// facts it was shown.
const promoteGateType = "test-promote-gate"

var (
	registerGate sync.Once
	seenMu       sync.Mutex
	seen         []policy.VersionInfo
)

func promoteGate() config.Rule {
	registerGate.Do(func() {
		policy.RegisterRule(promoteGateType, policy.RuleType{
			New:    func(config.Rule, policy.RuleDeps) (policy.Rule, error) { return gate{}, nil },
			Stages: []policy.Stage{policy.StagePromote},
		})
	})
	return config.Rule{Name: "promote-gate", Type: promoteGateType, OnError: config.FailClosed}
}

type gate struct{}

func (gate) Evaluate(ctx context.Context, in *policy.Input) (policy.Outcome, error) {
	if err := ctx.Err(); err != nil {
		return policy.Outcome{}, err
	}
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return policy.Outcome{}, err
	}
	seenMu.Lock()
	seen = append(seen, info)
	seenMu.Unlock()
	if strings.Contains(in.Coordinates.Name, "evil") {
		return policy.Outcome{Verdict: policy.Deny, Reason: "evil " + info.ArtifactDigest}, nil
	}
	return policy.Outcome{Verdict: policy.Allow, Reason: "fine"}, nil
}

func (gate) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

func takeSeen() []policy.VersionInfo {
	seenMu.Lock()
	defer seenMu.Unlock()
	out := seen
	seen = nil
	return out
}

// faultyStore fails the operation named in fail, and can answer
// ListHostedFiles with stale files.
type faultyStore struct {
	*testutil.Store
	fail  string
	stale []meta.HostedFile
	// beforePromoteOCI runs once, between an OCI promotion's judgement
	// and its copy.
	beforePromoteOCI func()
	// goneManifest reports a manifest the store still lists as one repo
	// no longer holds.
	goneManifest func(repo string, d blob.Digest) bool
	// manifestErr fails every manifest read.
	manifestErr error
}

func (s *faultyStore) PromoteOCI(ctx context.Context, p meta.OCIPromotion) (meta.OCIPromoteResult, error) {
	if f := s.beforePromoteOCI; f != nil {
		s.beforePromoteOCI = nil
		f()
	}
	return s.Store.PromoteOCI(ctx, p)
}

func (s *faultyStore) GetOCIManifest(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIManifest, error) {
	if s.manifestErr != nil {
		return meta.OCIManifest{}, s.manifestErr
	}
	if s.goneManifest != nil && s.goneManifest(repo, d) {
		return meta.OCIManifest{}, fmt.Errorf("manifest %s of %s: %w", d, repo, meta.ErrNotFound)
	}
	return s.Store.GetOCIManifest(ctx, repo, name, d)
}

var errStore = errors.New("store down")

func (s *faultyStore) GetHostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, error) {
	if s.fail == "version" {
		return meta.HostedVersion{}, errStore
	}
	return s.Store.GetHostedVersion(ctx, repo, name, version)
}

func (s *faultyStore) ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	switch {
	case s.fail == "files":
		return nil, errStore
	case s.stale != nil:
		return s.stale, nil
	}
	return s.Store.ListHostedFiles(ctx, f)
}

func (s *faultyStore) PromoteHosted(ctx context.Context, p meta.HostedPromotion) (meta.HostedPromoteResult, error) {
	switch s.fail {
	case "promote":
		return meta.HostedPromoteResult{}, errStore
	case "gone":
		return meta.HostedPromoteResult{}, fmt.Errorf("source version: %w", meta.ErrNotFound)
	}
	return s.Store.PromoteHosted(ctx, p)
}

func (s *faultyStore) PromoteHostedFile(ctx context.Context, p meta.FilePromotion) (meta.FilePromoteResult, error) {
	if s.fail == "file" {
		return meta.FilePromoteResult{}, errStore
	}
	return s.Store.PromoteHostedFile(ctx, p)
}

func (s *faultyStore) ListPromotions(ctx context.Context, f meta.PromotionFilter) ([]meta.Promotion, error) {
	if s.fail == "list" {
		return nil, errStore
	}
	return s.Store.ListPromotions(ctx, f)
}

type repoMap map[string]Repository

func (m repoMap) Repository(name string) (Repository, bool) {
	r, ok := m[name]
	return r, ok
}

type env struct {
	t     *testing.T
	store *faultyStore
	repos repoMap
	out   *testutil.SyncBuffer
	svc   *Service
	rec   *audit.Recorder
	blobs *blob.FS
	now   time.Time
}

func hostedRepo(t *testing.T, store policy.Store, name, format, deployment string, dryRun bool, rules ...config.Rule) Repository {
	t.Helper()
	eng, err := policy.New(policy.Options{Repo: name, Rules: rules, Store: store, DryRun: dryRun, Now: func() time.Time { return t0.Add(time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	return Repository{Config: config.Repository{Name: name, Format: format, Type: config.TypeHosted,
		Hosted: &config.Hosted{Deployment: deployment}}, Policy: eng}
}

// replicaRepo is a read-only npm repository replicated from another
// installation (ADR 0045).
func replicaRepo(t *testing.T, store policy.Store) Repository {
	t.Helper()
	r := hostedRepo(t, store, "replica", config.FormatNPM, config.DeployReadOnly, false)
	r.Config.Replication = &config.Replication{SourceURL: "https://source.example"}
	return r
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, store: &faultyStore{Store: testutil.NewStore()}, out: &testutil.SyncBuffer{}, now: t0.Add(2 * time.Hour)}
	minAge := config.Rule{Name: "week", Type: "min-age", MinAge: config.Duration(7 * 24 * time.Hour), OnError: config.FailClosed}
	e.repos = repoMap{
		"staging":     hostedRepo(t, e.store, "staging", config.FormatNPM, config.DeployDisableRedeploy, false),
		"frozen":      hostedRepo(t, e.store, "frozen", config.FormatNPM, config.DeployReadOnly, false),
		"prod":        hostedRepo(t, e.store, "prod", config.FormatNPM, config.DeployReadOnly, false, promoteGate(), testutil.PublishGateRule()),
		"redeploy":    hostedRepo(t, e.store, "redeploy", config.FormatNPM, config.DeployAllowRedeploy, false),
		"dry":         hostedRepo(t, e.store, "dry", config.FormatNPM, config.DeployDisableRedeploy, true, promoteGate()),
		"aged":        hostedRepo(t, e.store, "aged", config.FormatNPM, config.DeployDisableRedeploy, false, minAge),
		"pypi-stage":  hostedRepo(t, e.store, "pypi-stage", config.FormatPyPI, config.DeployDisableRedeploy, false),
		"pypi-prod":   hostedRepo(t, e.store, "pypi-prod", config.FormatPyPI, config.DeployDisableRedeploy, false, promoteGate()),
		"files":       hostedRepo(t, e.store, "files", config.FormatGeneric, config.DeployDisableRedeploy, false),
		"files2":      hostedRepo(t, e.store, "files2", config.FormatGeneric, config.DeployDisableRedeploy, false),
		"npm-proxy":   {Config: config.Repository{Name: "npm-proxy", Format: config.FormatNPM, Type: config.TypeProxy}},
		"npm-group":   {Config: config.Repository{Name: "npm-group", Format: config.FormatNPM, Type: config.TypeGroup}},
		"no-settings": {Config: config.Repository{Name: "no-settings", Format: config.FormatNPM, Type: config.TypeHosted}},
		"replica":     replicaRepo(t, e.store),
	}
	rec, err := audit.New(audit.Options{Output: e.out, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	e.rec = rec
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, e.store)
	e.blobs = fs
	e.svc = New(Options{Repositories: e.repos, Store: e.store, Blobs: e.blobs, Audit: rec, Now: func() time.Time { return e.now }})
	takeSeen()
	return e
}

// publish publishes version of name to repo with one file per path (its
// content the path), at t0.
func (e *env) publish(repo, name, version string, files ...string) []meta.HostedFile {
	e.t.Helper()
	return e.publishMeta(repo, name, version, `{"name":"`+name+`"}`, files...)
}

// publishMeta is publish with the version's stored metadata.
func (e *env) publishMeta(repo, name, version, metadata string, files ...string) []meta.HostedFile {
	e.t.Helper()
	var fs []meta.HostedFile
	for _, p := range files {
		info, err := e.blobs.Put(context.Background(), strings.NewReader(p), blob.Sum([]byte(p)))
		if err != nil {
			e.t.Fatal(err)
		}
		sum := sha1.Sum([]byte(p)) //nolint:gosec // See the import.
		s512 := sha512.Sum512([]byte(p))
		fs = append(fs, meta.HostedFile{Path: p, Digest: blob.Sum([]byte(p)), Size: int64(len(p)), SHA1: sum[:], SHA512: s512[:],
			ContentType: "application/octet-stream", Pin: info.Pin})
	}
	if _, err := e.store.PutHosted(context.Background(), meta.HostedPublish{Repo: repo, Name: name,
		Version: &meta.HostedVersion{Version: version, Metadata: []byte(metadata)}, Files: fs,
		DistTags: map[string]string{"latest": version}, Claim: true, Actor: "ci", Time: t0}); err != nil {
		e.t.Fatal(err)
	}
	for i := range fs {
		fs[i].Pin = 0
	}
	return fs
}

func npmTarball(name, version string) string {
	return name + "/-/" + name[strings.LastIndexByte(name, '/')+1:] + "-" + version + ".tgz"
}

var admin = Caller{Principal: "alice", ClientIP: "192.0.2.1"}

// TestVersionInfosAndJudge: the exported pair judges a version as a
// promotion into the repository would, for a format promotion supports
// and for one it does not (judged by its SHA-256 with no licences).
func TestVersionInfosAndJudge(t *testing.T) {
	e := newEnv(t)
	files := e.publish("staging", "@acme/evil", "1.0.0", npmTarball("@acme/evil", "1.0.0"))
	v, err := e.store.GetHostedVersion(t.Context(), "staging", "@acme/evil", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	infos, err := VersionInfos(t.Context(), e.blobs, nil, config.Repository{Format: config.FormatNPM}, v, files)
	if err != nil || len(infos) != 1 || infos[0].Coordinates.Name != "@acme/evil" || !strings.HasPrefix(infos[0].ArtifactDigest, "sha512:") {
		t.Fatalf("npm infos = %+v, %v", infos, err)
	}
	prod := e.repos["prod"]
	if _, _, err := Judge(t.Context(), prod.Config, prod.Policy, infos); err == nil {
		t.Error("the promote gate allowed an evil package")
	}
	staging := e.repos["staging"]
	if _, _, err := Judge(t.Context(), staging.Config, staging.Policy, infos); err != nil {
		t.Errorf("staging judged: %v", err)
	}
	other, err := VersionInfos(t.Context(), e.blobs, nil, config.Repository{Format: "cargo"}, v, files)
	if err != nil || len(other) != 1 || other[0].Coordinates.Ecosystem != "cargo" || !strings.HasPrefix(other[0].ArtifactDigest, "sha256:") {
		t.Errorf("cargo infos = %+v, %v", other, err)
	}
}

// auditLines returns the audit lines with action.
func (e *env) auditLines(action string) []map[string]any {
	var out []map[string]any
	for _, l := range e.out.Lines(e.t) {
		if l["action"] == action {
			out = append(out, l)
		}
	}
	return out
}

func TestNew(t *testing.T) {
	func() {
		defer func() {
			if recover() == nil {
				t.Error("New without dependencies did not panic")
			}
		}()
		New(Options{})
	}()
	rec, err := audit.New(audit.Options{Output: &testutil.SyncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	bs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if s := New(Options{Repositories: repoMap{}, Store: testutil.NewStore(), Blobs: bs, Audit: rec}); s.log == nil || s.now == nil {
		t.Errorf("New = %+v", s)
	}
}

func TestPromoteNPM(t *testing.T) {
	e := newEnv(t)
	files := e.publish("staging", "@acme/lib", "1.0.0", npmTarball("@acme/lib", "1.0.0"))
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "prod", Package: "@acme/lib", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	p := res.Promotion
	if p.ID == 0 || p.From != "staging" || p.To != "prod" || p.Actor != "alice" || !p.Time.Equal(e.now) || p.Move || p.Replaced ||
		len(p.Files) != 1 || p.Files[0].Digest != files[0].Digest {
		t.Errorf("promotion = %+v", p)
	}
	if res.Coordinates != (coord.Coordinates{Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0"}) || len(res.DryRunFindings) != 0 {
		t.Errorf("result = %+v", res)
	}
	// A read-only target takes the promotion; the copy keeps the publish
	// time and the target claims the name.
	v, err := e.store.GetHostedVersion(t.Context(), "prod", "@acme/lib", "1.0.0")
	if err != nil || !v.CreatedAt.Equal(t0) || v.CreatedBy != "ci" {
		t.Errorf("promoted version = %+v, %v", v, err)
	}
	if _, err := e.store.GetHostedClaim(t.Context(), "prod", "@acme/lib"); err != nil {
		t.Errorf("claim: %v", err)
	}
	// The promote-stage rule saw the version with its publish time and
	// the tarball's digest.
	got := takeSeen()
	if len(got) != 1 || got[0].ArtifactDigest != "sha512:"+hex.EncodeToString(files[0].SHA512) || !got[0].Published.Equal(t0) ||
		got[0].Coordinates.String() != "npm:@acme/lib@1.0.0" {
		t.Errorf("promote stage saw %+v", got)
	}
	// Audited in both repositories.
	lines := e.auditLines(meta.ActionPromote)
	if len(lines) != 2 || lines[0]["repo"] != "prod" || lines[1]["repo"] != "staging" ||
		lines[0]["principal"] != "alice" || lines[0]["client_ip"] != "192.0.2.1" ||
		!strings.Contains(lines[0]["reason"].(string), "from staging") || !strings.Contains(lines[1]["reason"].(string), "to prod") {
		t.Errorf("audit = %v", lines)
	}
}

// TestPromoteNPMDistTags: dist_tags points the tags that name the
// version in the source at it in the target; without it none is copied,
// and another format refuses the flag.
func TestPromoteNPMDistTags(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.publish("staging", "other", "1.0.0", npmTarball("other", "1.0.0"))
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	e.publish("staging", "lib", "1.1.0", npmTarball("lib", "1.1.0"))
	if err := e.store.SetHostedDistTag(ctx, "staging", "lib", "stable", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	promote := func(pkg, ver string, tags bool) Result {
		t.Helper()
		res, err := e.svc.Promote(ctx, admin, Request{From: "staging", To: "prod", Package: pkg, Version: ver, DistTags: tags})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	tagsOf := func(pkg string) map[string]string {
		t.Helper()
		tags, err := e.store.GetHostedDistTags(ctx, "prod", pkg)
		if err != nil {
			t.Fatal(err)
		}
		return tags
	}
	if res := promote("other", "1.0.0", false); len(res.DistTags) != 0 || len(tagsOf("other")) != 0 {
		t.Errorf("a promotion without dist_tags copied %v, %v", res.DistTags, tagsOf("other"))
	}
	if res := promote("lib", "1.0.0", true); !slices.Equal(res.DistTags, []string{"stable"}) {
		t.Errorf("result tags = %v, want [stable] (latest names 1.1.0)", res.DistTags)
	}
	if tags := tagsOf("lib"); len(tags) != 1 || tags["stable"] != "1.0.0" {
		t.Errorf("target tags = %v", tags)
	}
	promote("lib", "1.1.0", true)
	if tags := tagsOf("lib"); len(tags) != 2 || tags["stable"] != "1.0.0" || tags["latest"] != "1.1.0" {
		t.Errorf("target tags = %v", tags)
	}
	_, err := e.svc.Promote(ctx, admin, Request{From: "pypi-stage", To: "pypi-prod", Package: "lib", Version: "1.0.0", DistTags: true})
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("dist_tags on pypi: %v, want ErrInvalid", err)
	}
}

func TestPromotePyPI(t *testing.T) {
	e := newEnv(t)
	files := e.publish("pypi-stage", "acme-lib", "1", "acme-lib/1.0.0/acme_lib-1.0.0-py3-none-any.whl", "acme-lib/1.0/acme-lib-1.0.tar.gz")
	// The request spells the project and version as a client would.
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "pypi-stage", To: "pypi-prod", Package: "Acme_Lib", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Promotion.Name != "acme-lib" || res.Promotion.Version != "1" || len(res.Promotion.Files) != 2 {
		t.Errorf("promotion = %+v", res.Promotion)
	}
	// Each file was judged by the version its name spells, normalized.
	got := takeSeen()
	var cs []string
	for _, i := range got {
		cs = append(cs, i.Coordinates.String()+" "+i.ArtifactDigest)
	}
	want := []string{"pypi:acme-lib@1.0.0 " + files[0].Digest.String(), "pypi:acme-lib@1.0 " + files[1].Digest.String()}
	if !slices.Equal(cs, want) {
		t.Errorf("judged %v, want %v", cs, want)
	}
}

// judgedFiles are the facts the promote gate saw, one string per file:
// coordinates, digest, file name and licences.
func judgedFiles() []string {
	var out []string
	for _, i := range takeSeen() {
		out = append(out, fmt.Sprintf("%s %s %s %q", i.Coordinates, i.ArtifactDigest, i.ArtifactName, i.Licences))
	}
	return out
}

// Maven promotes a release by "<groupId>:<artifactId>" and its version,
// every file judged by the version's coordinates, its SHA-256 and its
// name, as a deploy is; a SNAPSHOT is refused.
func TestPromoteMaven(t *testing.T) {
	e := newEnv(t)
	e.repos["mvn-stage"] = hostedRepo(t, e.store, "mvn-stage", config.FormatMaven, config.DeployDisableRedeploy, false)
	e.repos["mvn-prod"] = hostedRepo(t, e.store, "mvn-prod", config.FormatMaven, config.DeployReadOnly, false, promoteGate())
	files := e.publish("mvn-stage", "com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0.jar", "com/acme/lib/1.0/lib-1.0.pom")
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "mvn-stage", To: "mvn-prod", Package: "com.acme:lib", Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Coordinates != (coord.Coordinates{Ecosystem: "maven", Name: "com.acme:lib", Version: "1.0"}) || len(res.Promotion.Files) != 2 {
		t.Errorf("result = %+v", res)
	}
	want := []string{
		"maven:com.acme:lib@1.0 " + files[0].Digest.String() + " lib-1.0.jar []",
		"maven:com.acme:lib@1.0 " + files[1].Digest.String() + " lib-1.0.pom []",
	}
	if got := judgedFiles(); !slices.Equal(got, want) {
		t.Errorf("judged %q, want %q", got, want)
	}
	// A deploy claims its name, and so does the promotion.
	if _, err := e.store.GetHostedClaim(t.Context(), "mvn-prod", "com.acme:lib"); err != nil {
		t.Errorf("claim: %v", err)
	}

	e.publish("mvn-stage", "com.acme:lib", "1.1-SNAPSHOT", "com/acme/lib/1.1-SNAPSHOT/lib-1.1-20261201.120000-1.jar")
	_, err = e.svc.Promote(t.Context(), admin, Request{From: "mvn-stage", To: "mvn-prod", Package: "com.acme:lib", Version: "1.1-SNAPSHOT"})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "SNAPSHOT") {
		t.Fatalf("SNAPSHOT promotion: %v", err)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "mvn-prod", "com.acme:lib", "1.1-SNAPSHOT"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the SNAPSHOT reached prod: %v", err)
	}
	if lines := e.auditLines(meta.ActionPromoteRefuse); len(lines) != 1 || lines[0]["result"] != "invalid" {
		t.Errorf("SNAPSHOT refusal audit = %v", lines)
	}

	// Only a release is promoted, so nothing goes into a repository of
	// SNAPSHOTs.
	snaps := hostedRepo(t, e.store, "mvn-snapshots", config.FormatMaven, config.DeployReadOnly, false)
	snaps.Config.Maven = &config.MavenSettings{VersionPolicy: config.MavenSnapshot}
	e.repos["mvn-snapshots"] = snaps
	_, err = e.svc.Promote(t.Context(), admin, Request{From: "mvn-stage", To: "mvn-snapshots", Package: "com.acme:lib", Version: "1.0"})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "version_policy") {
		t.Fatalf("a release into a SNAPSHOT repository: %v", err)
	}
}

// apt promotes a package version as its control file spells it, epoch
// included, every architecture's file judged by name and digest; with
// no licence, as an upload is judged, and without claiming the name,
// which an upload does not.
func TestPromoteApt(t *testing.T) {
	e := newEnv(t)
	e.repos["apt-stage"] = hostedRepo(t, e.store, "apt-stage", config.FormatApt, config.DeployDisableRedeploy, false)
	e.repos["apt-prod"] = hostedRepo(t, e.store, "apt-prod", config.FormatApt, config.DeployReadOnly, false, promoteGate())
	files := e.publishMeta("apt-stage", "hello", "1:2.10-3", `{"control":"Package: hello\nVersion: 1:2.10-3\n"}`,
		"pool/main/h/hello/hello_2.10-3_amd64.deb", "pool/main/h/hello/hello_2.10-3_arm64.deb")
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "apt-stage", To: "apt-prod", Package: "hello", Version: "1:2.10-3"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"apt:hello@1:2.10-3 " + files[0].Digest.String() + " hello_2.10-3_amd64.deb []",
		"apt:hello@1:2.10-3 " + files[1].Digest.String() + " hello_2.10-3_arm64.deb []",
	}
	if got := judgedFiles(); !slices.Equal(got, want) {
		t.Errorf("judged %q, want %q", got, want)
	}
	if c, err := e.store.GetHostedClaim(t.Context(), "apt-prod", "hello"); err != nil || c.ClaimedBy == "" {
		t.Errorf("an apt promotion did not claim its name: %+v, %v", c, err)
	}
}

// go and cargo (ADR 0053) promote a version by the name and version its
// publish stored: a module's zip and go.mod judged without a licence, a
// crate by the licence its publish read; both claim the name in the
// target, as a publish does.
func TestPromoteGoAndCargo(t *testing.T) {
	e := newEnv(t)
	e.repos["go-stage"] = hostedRepo(t, e.store, "go-stage", config.FormatGo, config.DeployDisableRedeploy, false)
	e.repos["go-prod"] = hostedRepo(t, e.store, "go-prod", config.FormatGo, config.DeployReadOnly, false, promoteGate())
	const mod = "example.com/team/Lib"
	files := e.publishMeta("go-stage", mod, "v1.2.3", `{"h1":"h1:x","gomod_h1":"h1:y"}`,
		"example.com/team/!lib/@v/v1.2.3.mod", "example.com/team/!lib/@v/v1.2.3.zip")
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "go-stage", To: "go-prod", Package: mod, Version: "v1.2.3"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"go:" + mod + "@v1.2.3 " + files[0].Digest.String() + "  []",
		"go:" + mod + "@v1.2.3 " + files[1].Digest.String() + "  []",
	}
	if got := judgedFiles(); !slices.Equal(got, want) {
		t.Errorf("go judged %q, want %q", got, want)
	}
	if _, err := e.store.GetHostedClaim(t.Context(), "go-prod", mod); err != nil {
		t.Errorf("a go promotion did not claim its name: %v", err)
	}
	if _, err := e.store.GetHostedFile(t.Context(), "go-prod", "example.com/team/!lib/@v/v1.2.3.zip"); err != nil {
		t.Errorf("the promoted zip: %v", err)
	}

	e.repos["crates-stage"] = hostedRepo(t, e.store, "crates-stage", config.FormatCargo, config.DeployDisableRedeploy, false)
	e.repos["crates-prod"] = hostedRepo(t, e.store, "crates-prod", config.FormatCargo, config.DeployReadOnly, false, promoteGate(), licenceRule(config.OnUnknownDeny))
	line := func(name, lic string) string {
		return `{"index":{"name":"` + name + `","vers":"1.0.0","deps":[],"cksum":"00","features":{},"yanked":false,"links":null,"v":1},"licences":["` + lic + `"]}`
	}
	files = e.publishMeta("crates-stage", "Acme_Lib", "1.0.0", line("Acme_Lib", "MIT"), "acme-lib/1.0.0.crate")
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "crates-stage", To: "crates-prod", Package: "Acme_Lib", Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if got, want := judgedFiles(), []string{"cargo:Acme_Lib@1.0.0 " + files[0].Digest.String() + `  ["MIT"]`}; !slices.Equal(got, want) {
		t.Errorf("cargo judged %q, want %q", got, want)
	}
	if _, err := e.store.GetHostedClaim(t.Context(), "crates-prod", "Acme_Lib"); err != nil {
		t.Errorf("a cargo promotion did not claim its name: %v", err)
	}
	e.publishMeta("crates-stage", "gpl-tool", "1.0.0", line("gpl-tool", "GPL-3.0-or-later"), "gpl-tool/1.0.0.crate")
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "crates-stage", To: "crates-prod", Package: "gpl-tool", Version: "1.0.0"})
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != "no-gpl" || !strings.Contains(re.Reason, "GPL-3.0") {
		t.Fatalf("GPL crate promotion: %v", err)
	}
}

// rpm promotes a package by name and its [epoch:]version-release.arch,
// "0:" spelled or not, judged by the licence its header declared.
func TestPromoteRPM(t *testing.T) {
	e := newEnv(t)
	e.repos["rpm-stage"] = hostedRepo(t, e.store, "rpm-stage", config.FormatRPM, config.DeployDisableRedeploy, false)
	e.repos["rpm-prod"] = hostedRepo(t, e.store, "rpm-prod", config.FormatRPM, config.DeployReadOnly, false, promoteGate(), licenceRule(config.OnUnknownDeny))
	header := func(lic string) string { return `{"summary":"s","license":"` + lic + `","sourcerpm":"x.src.rpm"}` }
	files := e.publishMeta("rpm-stage", "hello", "2.12-1.el9.noarch", header("MIT"), "Packages/h/hello-2.12-1.el9.noarch.rpm")
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "rpm-stage", To: "rpm-prod", Package: "hello", Version: "0:2.12-1.el9.noarch"}); err != nil {
		t.Fatal(err)
	}
	if got, want := judgedFiles(), []string{"rpm:hello@2.12-1.el9.noarch " + files[0].Digest.String() + ` hello-2.12-1.el9.noarch.rpm ["MIT"]`}; !slices.Equal(got, want) {
		t.Errorf("judged %q, want %q", got, want)
	}
	if _, err := e.store.GetHostedClaim(t.Context(), "rpm-prod", "hello"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("an rpm promotion claimed its name: %v", err)
	}

	e.publishMeta("rpm-stage", "gpl-tool", "1:1.0-1.x86_64", header("GPL-3.0-or-later"), "Packages/g/gpl-tool-1.0-1.x86_64.rpm")
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "rpm-stage", To: "rpm-prod", Package: "gpl-tool", Version: "1:1.0-1.x86_64"})
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != "no-gpl" || re.Stage != StagePromote || !strings.Contains(re.Reason, "GPL-3.0") {
		t.Fatalf("GPL promotion: %v", err)
	}
}

// A hosted rpm repository's uploaded updateinfo (ADR 0050's amendment) is
// stored as the version "current" of a package named by its path, so it
// promotes like one: its file is copied to the target, where the next
// metadata build lists it. It is not a package, so, as on upload and on
// import, the target's rules do not judge it and its deployment policy
// does not keep it from replacing the target's document; it is held to
// what an upload is instead.
func TestPromoteRPMMetadataDocument(t *testing.T) {
	e := newEnv(t)
	e.repos["rpm-stage"] = hostedRepo(t, e.store, "rpm-stage", config.FormatRPM, config.DeployAllowRedeploy, false)
	e.repos["rpm-prod"] = hostedRepo(t, e.store, "rpm-prod", config.FormatRPM, config.DeployDisableRedeploy, false, promoteGate())
	e.repos["rpm-strict"] = hostedRepo(t, e.store, "rpm-strict", config.FormatRPM, config.DeployReadOnly, false,
		promoteGate(), testutil.PublishGateRule(), licenceRule(config.OnUnknownDeny))
	const doc, current = config.RPMUpdateinfoFile, config.RPMMetadataVersion
	if !config.IsRPMMetadataVersion(config.FormatRPM, doc, current) {
		t.Fatal("not a metadata document")
	}
	// put stores content as rpm-stage's document, as an upload or an
	// import does.
	put := func(name, content string) meta.HostedFile {
		t.Helper()
		info, err := e.blobs.Put(t.Context(), strings.NewReader(content), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
		f := meta.HostedFile{Path: name, Digest: info.Digest, Size: info.Size, SHA1: sum[:], ContentType: "application/xml", Pin: info.Pin}
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpm-stage", Name: name,
			Version: &meta.HostedVersion{Version: current}, Files: []meta.HostedFile{f}, Redeploy: true, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
		return f
	}
	promote := func(to, name string) error {
		_, err := e.svc.Promote(t.Context(), admin, Request{From: "rpm-stage", To: to, Package: name, Version: current})
		return err
	}
	held := func(repo string, f meta.HostedFile) {
		t.Helper()
		if got, err := e.store.GetHostedFile(t.Context(), repo, f.Path); err != nil || got.Digest != f.Digest || got.Version != current {
			t.Errorf("the document of %s = %+v, %v; want %s", repo, got, err, f.Digest)
		}
	}
	first := put(doc, "<updates></updates>")
	for _, to := range []string{"rpm-prod", "rpm-strict"} {
		if err := promote(to, doc); err != nil {
			t.Fatalf("into %s: %v", to, err)
		}
		held(to, first)
	}
	// No rule was asked: not the promote stage's, nor the publish
	// stage's, nor a licence rule that denies an unknown licence.
	if got := judgedFiles(); len(got) != 0 {
		t.Errorf("judged %q, want nothing: a document is not a package", got)
	}
	// The next promotion replaces the target's document, whatever its
	// deployment: advisories grow with the repository.
	second := put(doc, "<updates><update/></updates>")
	for _, to := range []string{"rpm-prod", "rpm-strict"} {
		if err := promote(to, doc); err != nil {
			t.Fatalf("replacing the document of %s: %v", to, err)
		}
		held(to, second)
	}
	// What no upload would be accepted as is not promoted: here a group
	// file under the advisories' path, and bytes that are not XML.
	for what, content := range map[string]string{"another document": "<comps></comps>", "not XML": "\x1f\x8b\x08"} {
		put(doc, content)
		if err := promote("rpm-prod", doc); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), doc) {
			t.Errorf("%s: %v, want a conflict naming the document", what, err)
		}
		held("rpm-prod", second)
	}
	// A package is judged and kept from replacing as before, and so is a
	// version named like a document that carries a package's file.
	e.publish("rpm-stage", "hello", "1.0-1.noarch", "Packages/h/hello-1.0-1.noarch.rpm")
	var re *RefusedError
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "rpm-stage", To: "rpm-strict", Package: "hello", Version: "1.0-1.noarch"}); !errors.As(err, &re) || re.Rule != "no-gpl" {
		t.Errorf("a package without a licence into rpm-strict: %v", err)
	}
	e.publish("rpm-stage", config.RPMCompsFile, current, "Packages/e/evil-1.0-1.noarch.rpm")
	if err := promote("rpm-strict", config.RPMCompsFile); !errors.As(err, &re) {
		t.Errorf("a package file under a document's name into rpm-strict: %v, want it judged and refused", err)
	}
	takeSeen()
	if err := promote("rpm-prod", config.RPMCompsFile); err != nil {
		t.Fatal(err)
	}
	if got := judgedFiles(); len(got) != 1 {
		t.Errorf("a package file under a document's name: judged %q, want it judged like a package", got)
	}
	if err := promote("rpm-prod", config.RPMCompsFile); !errors.Is(err, ErrConflict) {
		t.Errorf("a package file under a document's name over the target's, without allow_redeploy: %v", err)
	}
}

// licenceRule is a licence rule refusing GPL-3.0, with onUnknown.
func licenceRule(onUnknown string) config.Rule {
	return config.Rule{Name: "no-gpl", Type: config.RuleLicence, OnError: config.FailClosed,
		Params: &config.LicenceParams{Deny: []string{"GPL-3.0-only", "GPL-3.0-or-later"}, OnUnknown: onUnknown}}
}

// promoteLicensed publishes version 1.0.0 of name (stored as the format
// keys it: PyPI "1"), whose stored metadata
// is metadata, to from and promotes it to to.
func (e *env) promoteLicensed(from, to, name, metadata, file string) error {
	e.t.Helper()
	e.publishMeta(from, name, formats[e.repos[from].Config.Format].version("1.0.0"), metadata, file)
	_, err := e.svc.Promote(e.t.Context(), admin, Request{From: from, To: to, Package: name, Version: "1.0.0"})
	return err
}

// A licence rule on the target judges a promotion by the licence the
// version declared when it was published: its stored npm manifest.
func TestPromoteNPMLicence(t *testing.T) {
	e := newEnv(t)
	e.repos["no-gpl"] = hostedRepo(t, e.store, "no-gpl", config.FormatNPM, config.DeployDisableRedeploy, false, licenceRule(config.OnUnknownAllow))
	e.repos["known-only"] = hostedRepo(t, e.store, "known-only", config.FormatNPM, config.DeployDisableRedeploy, false, licenceRule(config.OnUnknownDeny))
	manifest := func(name, lic string) string {
		return `{"name":"` + name + `","version":"1.0.0","license":"` + lic + `"}`
	}

	err := e.promoteLicensed("staging", "no-gpl", "gpl-lib", manifest("gpl-lib", "GPL-3.0"), npmTarball("gpl-lib", "1.0.0"))
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != "no-gpl" || re.Repo != "no-gpl" || !strings.Contains(re.Reason, "GPL-3.0") {
		t.Fatalf("GPL-3.0 promotion: %v", err)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "no-gpl", "gpl-lib", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("refused version reached the target: %v", err)
	}
	if err := e.promoteLicensed("staging", "no-gpl", "mit-lib", manifest("mit-lib", "MIT"), npmTarball("mit-lib", "1.0.0")); err != nil {
		t.Errorf("MIT promotion: %v", err)
	}
	// on_unknown: deny allows the MIT version, so its licence reached the
	// rule; a version declaring none is still unknown and refused.
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "known-only", Package: "mit-lib", Version: "1.0.0"}); err != nil {
		t.Errorf("MIT promotion under on_unknown deny: %v", err)
	}
	err = e.promoteLicensed("staging", "known-only", "bare-lib", `{"name":"bare-lib"}`, npmTarball("bare-lib", "1.0.0"))
	if !errors.As(err, &re) || re.Rule != "no-gpl" {
		t.Errorf("promotion without a licence under on_unknown deny: %v", err)
	}
}

// "Block promotion, only warn on download" and "this rule is for acme-*
// only" (ADR 0113), on the target of promotions.
func TestPromoteRuleScope(t *testing.T) {
	e := newEnv(t)
	block, warn := licenceRule(config.OnUnknownAllow), licenceRule(config.OnUnknownAllow)
	block.Name, block.Stages = "block", []string{config.RuleStagePromote}
	warn.Name, warn.Stages, warn.DryRun = "warn", []string{config.RuleStageDownload}, true
	acme := block
	acme.Name, acme.Packages = "acme", []string{"acme-*"}
	downloads := licenceRule(config.OnUnknownAllow)
	downloads.Name, downloads.Stages = "downloads", []string{config.RuleStageDownload}
	publishes := licenceRule(config.OnUnknownAllow)
	publishes.Name, publishes.Stages = "publishes", []string{config.RuleStagePublish}
	for _, tc := range []struct {
		target, pkg string
		rules       []config.Rule
		rule, stage string // of the refusal, "" for none
	}{
		{"both", "gpl-lib", []config.Rule{warn, block}, "block", StagePromote},
		{"acme-only", "gpl-lib", []config.Rule{acme}, "", ""},
		{"acme-only", "acme-lib", []config.Rule{acme}, "acme", StagePromote},
		{"downloads-only", "gpl-lib", []config.Rule{downloads}, "", ""},
		// A promotion is a publish to its target as well.
		{"publish-only", "gpl-lib", []config.Rule{publishes}, "publishes", StagePublish},
	} {
		e.repos[tc.target] = hostedRepo(t, e.store, tc.target, config.FormatNPM, config.DeployDisableRedeploy, false, tc.rules...)
		if _, err := e.store.GetHostedVersion(t.Context(), "staging", tc.pkg, "1.0.0"); errors.Is(err, meta.ErrNotFound) {
			e.publishMeta("staging", tc.pkg, "1.0.0", `{"name":"`+tc.pkg+`","version":"1.0.0","license":"GPL-3.0"}`, npmTarball(tc.pkg, "1.0.0"))
		}
		_, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: tc.target, Package: tc.pkg, Version: "1.0.0"})
		var re *RefusedError
		switch refused := errors.As(err, &re); {
		case tc.rule == "" && err != nil:
			t.Errorf("%s to %s: %v", tc.pkg, tc.target, err)
		case tc.rule != "" && (!refused || re.Rule != tc.rule || re.Stage != tc.stage):
			t.Errorf("%s to %s: %v, want a refusal by %s at %s", tc.pkg, tc.target, err, tc.rule, tc.stage)
		}
	}
}

// The same for PyPI: the licence is the release's stored core metadata.
func TestPromotePyPILicence(t *testing.T) {
	e := newEnv(t)
	e.repos["pypi-no-gpl"] = hostedRepo(t, e.store, "pypi-no-gpl", config.FormatPyPI, config.DeployDisableRedeploy, false, licenceRule(config.OnUnknownDeny))
	coreMeta := func(name, lic string) string {
		return `{"name":"` + name + `","version":"1.0.0","license_expression":"` + lic + `"}`
	}

	err := e.promoteLicensed("pypi-stage", "pypi-no-gpl", "gpl-lib", coreMeta("gpl-lib", "GPL-3.0-or-later"), "gpl-lib/1.0.0/gpl_lib-1.0.0-py3-none-any.whl")
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != "no-gpl" || !strings.Contains(re.Reason, "GPL-3.0") {
		t.Fatalf("GPL promotion: %v", err)
	}
	if err := e.promoteLicensed("pypi-stage", "pypi-no-gpl", "mit-lib", coreMeta("mit-lib", "MIT"), "mit-lib/1.0.0/mit_lib-1.0.0-py3-none-any.whl"); err != nil {
		t.Errorf("MIT promotion under on_unknown deny: %v", err)
	}
	// A release that declares its licence by classifier only declares one
	// too.
	classified := `{"name":"cls-lib","classifiers":["License :: OSI Approved :: MIT License"]}`
	if err := e.promoteLicensed("pypi-stage", "pypi-no-gpl", "cls-lib", classified, "cls-lib/1.0.0/cls_lib-1.0.0-py3-none-any.whl"); err != nil {
		t.Errorf("classifier-licensed promotion: %v", err)
	}
}

func TestPromoteMoveAndRedeploy(t *testing.T) {
	e := newEnv(t)
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "redeploy", Package: "lib", Version: "1.0.0", Move: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Promotion.Move || len(res.Removed) != 1 {
		t.Errorf("move = %+v", res)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "staging", "lib", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("moved version still in staging: %v", err)
	}
	if l := e.auditLines(meta.ActionPromote); len(l) != 2 || !strings.HasPrefix(l[0]["reason"].(string), "moved") {
		t.Errorf("audit = %v", l)
	}
	// Promoted again over the copy, into a repository that redeploys: the
	// decision the target cached for the copy it replaces goes with it.
	c := coord.Coordinates{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}
	hash := e.repos["redeploy"].Policy.RuleSetHash()
	if err := e.store.PutDecision(t.Context(), meta.Decision{Coordinates: c, RuleSetHash: hash, Verdict: "deny",
		DecidedAt: t0, ExpiresAt: t0.Add(1000 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"), "lib/-/extra.tgz")
	res, err = e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "redeploy", Package: "lib", Version: "1.0.0"})
	if err != nil || !res.Promotion.Replaced {
		t.Fatalf("redeploy = %+v, %v", res, err)
	}
	if _, err := e.store.GetDecision(t.Context(), c, hash, t0.Add(time.Hour)); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the replaced copy's decision survived: %v", err)
	}
}

// TestPromoteNPMWithoutSHA512 checks that an npm file stored without its
// SHA-512 is judged by the SHA-512 of its blob, and that a blob that
// cannot be read fails the promotion rather than judging no digest.
func TestPromoteNPMWithoutSHA512(t *testing.T) {
	e := newEnv(t)
	path := npmTarball("lib", "1.0.0")
	put := func(version string, withBlob bool) {
		p := npmTarball("lib", version)
		if withBlob {
			if _, err := e.blobs.Put(t.Context(), strings.NewReader(p), blob.Sum([]byte(p))); err != nil {
				t.Fatal(err)
			}
		}
		sha := sha1.Sum([]byte(p)) //nolint:gosec // See the import.
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "staging", Name: "lib",
			Version: &meta.HostedVersion{Version: version}, Files: []meta.HostedFile{{Path: p, Digest: blob.Sum([]byte(p)), Size: int64(len(p)), SHA1: sha[:],
				Pin: testutil.PinBlob(t, e.store, blob.Sum([]byte(p)))}},
			Claim: true, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	put("1.0.0", true)
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512([]byte(path))
	if got := takeSeen(); len(got) != 1 || got[0].ArtifactDigest != "sha512:"+hex.EncodeToString(sum[:]) {
		t.Errorf("promote stage saw %+v", got)
	}
	put("2.0.0", false)
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "prod", Package: "lib", Version: "2.0.0"})
	if !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("missing blob = %v", err)
	}
	if got := takeSeen(); len(got) != 0 {
		t.Errorf("a file without a digest was judged: %+v", got)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "prod", "lib", "2.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("promoted without a digest: %v", err)
	}
}

func TestPromoteDryRun(t *testing.T) {
	e := newEnv(t)
	e.publish("staging", "evil-lib", "1.0.0", npmTarball("evil-lib", "1.0.0"))
	res, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "dry", Package: "evil-lib", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.DryRunFindings, []string{"promote-gate"}) || !strings.Contains(res.PolicyReason, "evil") {
		t.Errorf("findings = %v %q", res.DryRunFindings, res.PolicyReason)
	}
	if l := e.auditLines(meta.ActionPromote); len(l) != 2 || l[0]["dry_run_findings"] == nil {
		t.Errorf("audit = %v", l)
	}
}

func TestPromoteMinAge(t *testing.T) {
	e := newEnv(t)
	e.publish("staging", "young", "1.0.0", npmTarball("young", "1.0.0"))
	_, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "aged", Package: "young", Version: "1.0.0"})
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != "week" || re.Stage != StagePromote {
		t.Fatalf("young = %v", err)
	}
}

// deny is an Authorize that refuses one action on one repository.
func deny(repo string, action auth.Action) func(string, auth.Action, string) error {
	return func(r string, a auth.Action, path string) error {
		if r == repo && a == action {
			return fmt.Errorf("may not %s %s in %s", a, path, r)
		}
		return nil
	}
}

func TestPromoteRefusals(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name   string
		caller Caller
		req    Request
		setup  func(e *env)
		check  func(err error) bool
		audits bool
		want   string
	}{
		{name: "missing fields", req: Request{From: " "}, check: is(ErrInvalid), want: "from, to, package, version required"},
		{name: "same repository", req: Request{From: "prod", To: "prod", Package: "x", Version: "1"}, check: is(ErrInvalid), want: "same repository"},
		{name: "no read on source", caller: Caller{Principal: "ci", Authorize: deny("staging", auth.ActionRead)},
			req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"}, audits: true, want: "may not read lib in staging"},
		{name: "no write on target", caller: Caller{Principal: "ci", Authorize: deny("prod", auth.ActionWrite)},
			req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"}, audits: true, want: "may not write lib in prod"},
		{name: "no delete for a move", caller: Caller{Principal: "ci", Authorize: deny("staging", auth.ActionDelete)},
			req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0", Move: true}, audits: true, want: "may not delete"},
		{name: "denied before an unknown repository is reported", caller: Caller{Principal: "ci", Authorize: deny("nowhere", auth.ActionWrite)},
			req: Request{From: "staging", To: "nowhere", Package: "lib", Version: "1.0.0"}, want: "may not write lib in nowhere", audits: true},
		{name: "unknown source", req: Request{From: "nowhere", To: "prod", Package: "lib", Version: "1.0.0"}, check: is(ErrNotFound), audits: true, want: "no repository nowhere"},
		{name: "unknown target", req: Request{From: "staging", To: "nowhere", Package: "lib", Version: "1.0.0"}, check: is(ErrNotFound), audits: true, want: "no repository nowhere"},
		{name: "into a proxy", req: Request{From: "staging", To: "npm-proxy", Package: "lib", Version: "1.0.0"}, check: is(ErrInvalid), audits: true, want: "only a hosted repository takes promotions"},
		{name: "into a group", req: Request{From: "staging", To: "npm-group", Package: "lib", Version: "1.0.0"}, check: is(ErrInvalid), audits: true, want: "group repository"},
		{name: "from a proxy served without its handler", req: Request{From: "npm-proxy", To: "prod", Package: "lib", Version: "1.0.0"}, audits: true, want: "without its handler or policy engine"},
		{name: "move from a proxy", req: Request{From: "npm-proxy", To: "prod", Package: "lib", Version: "1.0.0", Move: true}, check: is(ErrInvalid), audits: true, want: "cannot be a move"},
		{name: "from a group", req: Request{From: "npm-group", To: "prod", Package: "lib", Version: "1.0.0"}, check: is(ErrInvalid), audits: true, want: "hosted member"},
		{name: "across formats", req: Request{From: "pypi-stage", To: "prod", Package: "lib", Version: "1.0.0"}, check: is(ErrInvalid), audits: true, want: "within one format"},
		{name: "generic", req: Request{From: "files", To: "files2", Package: "a/b.bin", Version: "1"}, check: is(ErrInvalid), audits: true, want: "generic repositories is not supported"},
		{name: "served without settings", req: Request{From: "staging", To: "no-settings", Package: "lib", Version: "1.0.0"}, audits: true, want: "without its hosted settings"},
		{name: "into a replica", req: Request{From: "staging", To: "replica", Package: "lib", Version: "1.0.0"}, check: is(ErrConflict), audits: true, want: "is a replica"},
		{name: "move from read-only", req: Request{From: "frozen", To: "prod", Package: "lib", Version: "1.0.0", Move: true}, check: is(ErrConflict), audits: true, want: "read-only"},
		{name: "missing version", req: Request{From: "staging", To: "prod", Package: "lib", Version: "9.9.9"}, check: is(ErrNotFound), audits: true, want: "no version 9.9.9 of lib"},
		{name: "refused at the promote stage", req: Request{From: "staging", To: "prod", Package: "evil", Version: "1.0.0"},
			setup: func(e *env) { e.publish("staging", "evil", "1.0.0", npmTarball("evil", "1.0.0")) },
			check: refusedAt(StagePromote, "promote-gate"), audits: true, want: "rule promote-gate: evil sha512:"},
		{name: "refused at the publish stage", req: Request{From: "staging", To: "prod", Package: "blocked", Version: "1.0.0"},
			setup: func(e *env) { e.publish("staging", "blocked", "1.0.0", npmTarball("blocked", "1.0.0")) },
			check: refusedAt(StagePublish, "gate"), audits: true, want: "rule gate: test gate refuses blocked"},
		{name: "a version without files is judged once", req: Request{From: "staging", To: "prod", Package: "evil-empty", Version: "1.0.0"},
			setup: func(e *env) { e.publish("staging", "evil-empty", "1.0.0") },
			check: refusedAt(StagePromote, "promote-gate"), audits: true, want: "evil-empty"},
		{name: "exists without redeploy", req: Request{From: "staging", To: "frozen", Package: "lib", Version: "1.0.0"},
			setup: func(e *env) { e.publish("frozen", "lib", "1.0.0", npmTarball("lib", "1.0.0")) },
			check: is(ErrConflict), audits: true, want: "already holds lib 1.0.0"},
		{name: "source changed", req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"},
			setup: func(e *env) {
				e.store.stale = []meta.HostedFile{{Path: npmTarball("lib", "1.0.0"), Version: "1.0.0", SHA512: []byte{1}}}
			},
			check: is(ErrConflict), audits: true, want: "changed during the promotion"},
		{name: "version read fails", req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"},
			setup: func(e *env) { e.store.fail = "version" }, check: is(errStore), audits: true},
		{name: "file listing fails", req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"},
			setup: func(e *env) { e.store.fail = "files" }, check: is(errStore), audits: true},
		{name: "store write fails", req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"},
			setup: func(e *env) { e.store.fail = "promote" }, check: is(errStore), audits: true},
		{name: "source deleted before the write", req: Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"},
			setup: func(e *env) { e.store.fail = "gone" }, check: is(ErrNotFound), audits: true, want: "no version 1.0.0 of lib"},
		{name: "unjudgeable name is not audited", req: Request{From: "staging", To: "prod", Package: "bad name", Version: "1.0.0"},
			check: is(ErrNotFound), want: "no version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
			e.publish("frozen", "lib", "0.1.0", npmTarball("lib", "0.1.0"))
			if tc.setup != nil {
				tc.setup(e)
			}
			c := tc.caller
			if c.Principal == "" {
				c = admin
			}
			_, err := e.svc.Promote(ctx, c, tc.req)
			if err == nil || (tc.check != nil && !tc.check(err)) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one containing %q", err, tc.want)
			}
			if ps, _ := e.store.Store.ListPromotions(ctx, meta.PromotionFilter{}); len(ps) != 0 {
				t.Errorf("a refused promotion was logged: %+v", ps)
			}
			lines := e.auditLines(meta.ActionPromoteRefuse)
			if tc.audits != (len(lines) == 1) {
				t.Fatalf("refusal audit = %v, want audited: %v", lines, tc.audits)
			}
			if tc.audits && (lines[0]["repo"] != tc.req.To || lines[0]["result"] != outcome(err)) {
				t.Errorf("refusal audit = %v", lines[0])
			}
			// A policy refusal's stored event names the rule, once in the
			// log line too.
			if re, ok := errors.AsType[*RefusedError](err); ok {
				if err := e.rec.Flush(ctx); err != nil {
					t.Fatal(err)
				}
				rows, err := e.store.ListAudit(ctx, meta.AuditFilter{Repo: tc.req.To, Action: meta.ActionPromoteRefuse})
				if err != nil || len(rows) != 1 || rows[0].Rule != re.Rule || rows[0].Coordinates != re.Coordinates {
					t.Errorf("stored refusal = %+v, %v; want rule %q", rows, err, re.Rule)
				}
				if lines[0]["rule"] != re.Rule || strings.Count(e.out.String(), `"rule":`) != strings.Count(e.out.String(), `"action":`) {
					t.Errorf("refusal line = %v, want rule %q once per line", lines[0], re.Rule)
				}
			}
		})
	}
}

func is(target error) func(error) bool { return func(err error) bool { return errors.Is(err, target) } }

func refusedAt(stage, rule string) func(error) bool {
	return func(err error) bool {
		var re *RefusedError
		return errors.As(err, &re) && re.Stage == stage && re.Rule == rule && re.Repo == "prod"
	}
}

func TestOutcome(t *testing.T) {
	for err, want := range map[error]string{
		&auth.DeniedError{}:                            "denied",
		&RefusedError{}:                                "refused",
		fmt.Errorf("x: %w", ErrInvalid):                "invalid",
		fmt.Errorf("x: %w", ErrNotFound):               "not_found",
		fmt.Errorf("x: %w", ErrConflict):               "conflict",
		errors.New("anything else"):                    "error",
		fmt.Errorf("wrapped: %w", &auth.DeniedError{}): "denied",
	} {
		if got := outcome(err); got != want {
			t.Errorf("outcome(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestPolicyErrors(t *testing.T) {
	e := newEnv(t)
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	// An evaluation that cannot run (the context ended) is an error, not
	// a refusal, at either stage.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := e.svc.Promote(ctx, admin, Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"})
	var re *RefusedError
	if err == nil || errors.As(err, &re) || !strings.Contains(err.Error(), "policy") {
		t.Errorf("canceled = %v", err)
	}
	// The publish stage alone failing.
	pub := hostedRepo(t, e.store, "pub", config.FormatNPM, config.DeployDisableRedeploy, false, ctxPublishRule())
	_, _, err = judge(ctx, pub, []policy.VersionInfo{{Coordinates: formats["npm"].coords("x", "1", meta.HostedFile{})}})
	if err == nil || !strings.Contains(err.Error(), "publish policy") {
		t.Errorf("publish stage failing = %v", err)
	}
	// Coordinates the engine cannot judge (a stored name no client could
	// have published) fail the promote stage.
	if _, _, err := judge(t.Context(), pub, []policy.VersionInfo{{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "bad name", Version: "1"}}}); err == nil ||
		!strings.Contains(err.Error(), "promote policy") {
		t.Errorf("invalid coordinates = %v", err)
	}
}

// ctxPublishType is a test rule type judged only at the publish stage
// that fails once its context has ended.
const ctxPublishType = "test-ctx-publish"

var registerCtxPublish sync.Once

func ctxPublishRule() config.Rule {
	registerCtxPublish.Do(func() {
		policy.RegisterRule(ctxPublishType, policy.RuleType{
			New: func(config.Rule, policy.RuleDeps) (policy.Rule, error) {
				return ruleFunc(func(ctx context.Context) error { return ctx.Err() }), nil
			},
			Stages: []policy.Stage{policy.StagePublish},
		})
	})
	return config.Rule{Name: "ctx", Type: ctxPublishType, OnError: config.FailClosed}
}

type ruleFunc func(ctx context.Context) error

func (f ruleFunc) Evaluate(ctx context.Context, _ *policy.Input) (policy.Outcome, error) {
	return policy.Outcome{Verdict: policy.Allow, Reason: "ok"}, f(ctx)
}

func (ruleFunc) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

func TestVersionFilesPages(t *testing.T) {
	e := newEnv(t)
	// More files than one page, in another version, before the version's
	// own file in path order.
	var many []string
	for i := range meta.DefaultArtifactLimit + 5 {
		many = append(many, fmt.Sprintf("lib/-/a-%05d.tgz", i))
	}
	e.publish("staging", "lib", "0.1.0", many...)
	want := e.publish("staging", "lib", "1.0.0", "lib/-/z-1.0.0.tgz")
	got, err := e.svc.versionFiles(t.Context(), "staging", "lib", "1.0.0")
	if err != nil || len(got) != 1 || got[0].Path != want[0].Path {
		t.Errorf("files = %v, %v", got, err)
	}
}

func TestList(t *testing.T) {
	e := newEnv(t)
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	e.publish("staging", "other", "1.0.0", npmTarball("other", "1.0.0"))
	for _, req := range []Request{
		{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"},
		{From: "staging", To: "redeploy", Package: "other", Version: "1.0.0"},
	} {
		if _, err := e.svc.Promote(t.Context(), admin, req); err != nil {
			t.Fatal(err)
		}
	}
	all, next, err := e.svc.List(t.Context(), admin, meta.PromotionFilter{})
	if err != nil || len(all) != 2 || all[0].Name != "other" || next != 0 {
		t.Fatalf("all = %+v, %d, %v", all, next, err)
	}
	// A caller sees the promotions into what it may read.
	got, _, err := e.svc.List(t.Context(), Caller{Principal: "ci", Authorize: deny("redeploy", auth.ActionRead)}, meta.PromotionFilter{})
	if err != nil || len(got) != 1 || got[0].To != "prod" {
		t.Errorf("filtered = %+v, %v", got, err)
	}
	// A short page ends the log; a full one has a cursor (its next page
	// may be empty).
	if got, next, _ := e.svc.List(t.Context(), admin, meta.PromotionFilter{Limit: 3}); len(got) != 2 || next != 0 {
		t.Errorf("short last page = %d rows, next %d", len(got), next)
	}
	if got, next, _ := e.svc.List(t.Context(), admin, meta.PromotionFilter{Limit: 1}); len(got) != 1 || next != got[0].ID {
		t.Errorf("first page of 1 = %+v, next %d", got, next)
	}
	e.store.fail = "list"
	if _, _, err := e.svc.List(t.Context(), admin, meta.PromotionFilter{}); !errors.Is(err, errStore) {
		t.Errorf("store failure = %v", err)
	}
}

// TestListScansPastUnreadable checks that List pages past rows the caller
// may not read: a caller allowed one package among many sees its row,
// following the cursor, and a scan bounded by maxListPages returns a
// cursor to go on from.
func TestListScansPastUnreadable(t *testing.T) {
	e := newEnv(t)
	e.publish("staging", "x", "1.0.0", npmTarball("x", "1.0.0"))
	if _, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "prod", Package: "x", Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		v := fmt.Sprintf("1.0.%d", i)
		e.publish("staging", "other", v, npmTarball("other", v))
		if _, err := e.svc.Promote(t.Context(), admin, Request{From: "staging", To: "prod", Package: "other", Version: v}); err != nil {
			t.Fatal(err)
		}
	}
	scoped := Caller{Principal: "ci", Authorize: func(_ string, _ auth.Action, path string) error {
		if path != "x" {
			return auth.ErrForbidden
		}
		return nil
	}}
	var seen []meta.Promotion
	f := meta.PromotionFilter{Limit: 10}
	for page := 0; ; page++ {
		got, next, err := e.svc.List(t.Context(), scoped, f)
		if err != nil || page > 10 {
			t.Fatalf("page %d: %v", page, err)
		}
		seen = append(seen, got...)
		if next == 0 {
			break
		}
		f.BeforeID = next
	}
	if len(seen) != 1 || seen[0].Name != "x" {
		t.Errorf("scoped caller saw %+v", seen)
	}
	// With a page of 2 the 61 rows take 31 pages: past the bound, List
	// returns nothing yet, with the cursor after the last row scanned.
	got, next, err := e.svc.List(t.Context(), scoped, meta.PromotionFilter{Limit: 2})
	if err != nil || len(got) != 0 || next == 0 {
		t.Fatalf("bounded scan = %+v, %d, %v", got, next, err)
	}
	if got, _, _ := e.svc.List(t.Context(), scoped, meta.PromotionFilter{Limit: 2, BeforeID: next}); len(got) != 1 || got[0].Name != "x" {
		t.Errorf("after the bounded scan = %+v", got)
	}
}

func TestFormats(t *testing.T) {
	for in, want := range map[string]string{"1.0.0": "1", "2.0rc1": "2rc1", "1.0.1": "1.0.1", "0": "0", "not-pep440!": "not-pep440!", "V1.0": "1"} {
		if got := pypiRelease(in); got != want {
			t.Errorf("pypiRelease(%q) = %q, want %q", in, got, want)
		}
	}
	if got := pypiName("Foo.Bar__baz"); got != "foo-bar-baz" {
		t.Errorf("pypiName = %q", got)
	}
	for in, want := range map[string]string{"0:1.0-1.noarch": "1.0-1.noarch", "1.0-1.noarch": "1.0-1.noarch", "2:1.0-1.x86_64": "2:1.0-1.x86_64"} {
		if got := rpmVersion(in); got != want {
			t.Errorf("rpmVersion(%q) = %q, want %q", in, got, want)
		}
	}
	if refuseSnapshot("1.0") != nil || !errors.Is(refuseSnapshot("1.0-SNAPSHOT"), ErrInvalid) {
		t.Error("refuseSnapshot")
	}
	for _, f := range []string{config.FormatNPM, config.FormatPyPI, config.FormatMaven, config.FormatApt, config.FormatRPM, config.FormatGo, config.FormatCargo, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatAPK} {
		if !Supported(f) {
			t.Errorf("%s promotion not supported", f)
		}
	}
	for path, want := range map[string]string{
		"p/1.0.0/p-1.0.0.whl": "1.0.0",
		"p/1.0/p-1.0.tar.gz":  "1.0",
		"p/V2.0/p.whl":        "2.0",
		"p/odd!/p.whl":        "odd!",
		"":                    "1",
		"p//x":                "1",
		"weird":               "1",
	} {
		if got := pypiCoords("p", "1", meta.HostedFile{Path: path}).Version; got != want {
			t.Errorf("pypiCoords(%q) = %q, want %q", path, got, want)
		}
	}
	// formatOf falls back to the source's format, then to names as given.
	pypi := Repository{Config: config.Repository{Format: config.FormatPyPI}}
	if f := formatOf(pypi, true, Repository{}, false); f.name("A_B") != "a-b" {
		t.Error("formatOf did not use the source's format")
	}
	if f := formatOf(Repository{}, false, Repository{Config: config.Repository{Format: config.FormatGeneric}}, true); f.name("A_B") != "A_B" || f.coords != nil {
		t.Error("formatOf of an unsupported format")
	}
	// A format without stored licences judges every version as unknown.
	if got := (format{}).licencesOf(meta.HostedVersion{Metadata: []byte(`{"license":"MIT"}`)}); got != nil {
		t.Errorf("licencesOf without a reader = %q", got)
	}
	if cmpOr("", "") != "" || cmpOr("", "b") != "b" {
		t.Error("cmpOr")
	}
	// The digest rules see is in the algorithm the ecosystem signs.
	f := meta.HostedFile{Digest: blob.Sum([]byte("x")), SHA512: []byte{0xab, 0xcd}}
	if got := artifactDigest(config.FormatNPM, f); got != "sha512:abcd" {
		t.Errorf("npm digest = %q", got)
	}
	if got := artifactDigest(config.FormatNPM, meta.HostedFile{Digest: f.Digest}); got != "" {
		t.Errorf("npm digest without a SHA-512 = %q", got)
	}
	if got := artifactDigest(config.FormatPyPI, f); got != f.Digest.String() {
		t.Errorf("pypi digest = %q", got)
	}
}

// TestPromoteSameVersion: a version that clients take for one the target has
// is no more promoted than published.
func TestPromoteSameVersion(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct {
		format, name        string
		held, same, another string
	}{
		{config.FormatRubyGems, "web", "1.0.0", "1.0", "1.0-java"},
		{config.FormatComposer, "acme/web", "1.0.0", "v1.0", "1.0.1"},
	} {
		from, to := c.format+"-stage", c.format+"-prod"
		e.repos[from] = hostedRepo(t, e.store, from, c.format, config.DeployDisableRedeploy, false)
		e.repos[to] = hostedRepo(t, e.store, to, c.format, config.DeployAllowRedeploy, false)
		promote := func(vers string) error {
			_, err := e.svc.Promote(t.Context(), admin, Request{From: from, To: to, Package: c.name, Version: vers})
			return err
		}
		for _, v := range []string{c.held, c.same, c.another} {
			e.publish(from, c.name, v, "file-"+v)
		}
		if err := errors.Join(promote(c.held), promote(c.another), promote(c.held)); err != nil {
			t.Errorf("%s: %v", c.format, err)
		}
		if err := promote(c.same); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), c.held) {
			t.Errorf("%s: %s beside %s: %v, want a conflict that names it", c.format, c.same, c.held, err)
		}
	}
}

// A Maven version is promoted by the licence its POM declares, or that of
// a parent, which the target must have.
func TestPromoteMavenLicence(t *testing.T) {
	e := newEnv(t)
	rule := licenceRule(config.OnUnknownDeny)
	rule.Params.(*config.LicenceParams).Sources = []string{config.LicenceSourcePOM}
	e.repos["mvn-stage"] = hostedRepo(t, e.store, "mvn-stage", config.FormatMaven, config.DeployDisableRedeploy, false)
	e.repos["mvn-prod"] = hostedRepo(t, e.store, "mvn-prod", config.FormatMaven, config.DeployDisableRedeploy, false, rule)
	put := func(artifact, pom string) {
		t.Helper()
		var fs []meta.HostedFile
		for suffix, body := range map[string]string{".pom": "<project>" + pom + "</project>", ".jar": "jar of " + artifact} {
			info, err := e.blobs.Put(t.Context(), strings.NewReader(body), blob.Sum([]byte(body)))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha1.Sum([]byte(body)) //nolint:gosec // See the import.
			fs = append(fs, meta.HostedFile{SHA1: sum[:], Path: "com/acme/" + artifact + "/1.0/" + artifact + "-1.0" + suffix, Digest: blob.Sum([]byte(body)), Size: int64(len(body)),
				ContentType: "application/octet-stream", Pin: info.Pin})
		}
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "mvn-stage", Name: "com.acme:" + artifact, Version: &meta.HostedVersion{Version: "1.0"}, Files: fs, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	promote := func(artifact string) error {
		_, err := e.svc.Promote(t.Context(), admin, Request{From: "mvn-stage", To: "mvn-prod", Package: "com.acme:" + artifact, Version: "1.0"})
		return err
	}
	refused := func(artifact, why string) {
		t.Helper()
		var re *RefusedError
		if err := promote(artifact); !errors.As(err, &re) || re.Stage != StagePromote || !strings.Contains(re.Reason, why) {
			t.Errorf("%s: %v, want a refusal with %q", artifact, err, why)
		}
	}
	put("gpl", "<licenses><license><name>GNU General Public License v3.0</name></license></licenses>")
	put("bare", "")
	put("parent", "<licenses><license><name>The MIT License</name></license></licenses>")
	put("child", "<parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0</version></parent>")
	refused("gpl", `licence "GPL-3.0-only" in its POM refused`)
	refused("bare", "its POM declares none and has no parent")
	// The source has the parent; a build that uses the target would not.
	refused("child", "its parent com.acme:parent:1.0 is not in this repository")
	for _, a := range []string{"parent", "child"} {
		if err := promote(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}
