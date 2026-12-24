package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/testutil/wasmtest"
	"github.com/stowhouse/stowhouse/internal/wasmpolicy"
)

// pluginFile writes m to a temporary file and returns its path and hash.
func pluginFile(t *testing.T, m wasmtest.Module) (string, string) {
	t.Helper()
	b := m.Bytes()
	path := filepath.Join(t.TempDir(), "plugin.wasm")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return path, hex.EncodeToString(s[:])
}

// pluginRuleFor is a wasm rule named p running a plugin that always answers output.
func pluginRuleFor(t *testing.T, output string, onError string, conf any) config.Rule {
	t.Helper()
	path, h := pluginFile(t, wasmtest.Output(output))
	return config.Rule{Name: "p", Type: config.RuleWASM, OnError: onError,
		Params: &config.WASMParams{Module: path, SHA256: h, Config: conf, Timeout: config.Duration(5 * time.Second)}}
}

func TestPluginRuleVerdicts(t *testing.T) {
	ctx := context.Background()
	c := npm("internal-tools", "1.0.0")
	until := t0.Add(time.Hour)
	for _, tc := range []struct {
		output string
		want   Verdict
		reason string
	}{
		{`{"verdict":"deny","reason":"internal name","valid_until":"` + until.Format(time.RFC3339) + `"}`, Deny, "internal name"},
		{`{"verdict":"hold","reason":"wait"}`, Hold, "wait"},
		{`{"verdict":"allow"}`, Allow, "allowed; p: plugin "},
	} {
		e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 24*time.Hour, pluginRuleFor(t, tc.output, config.FailClosed, nil))
		res, err := e.Evaluate(ctx, c, nil)
		if err != nil || res.Verdict != tc.want || !strings.Contains(res.Reason, tc.reason) {
			t.Errorf("%s: %+v, %v", tc.output, res, err)
		}
		if tc.want == Deny && !res.ExpiresAt.Equal(until) {
			t.Errorf("deny expires at %v, want the plugin's valid_until %v", res.ExpiresAt, until)
		}
	}
}

// TestPluginRuleErrorsUseOnError checks a plugin failure is a rule error:
// on_error decides, and the decision is not cached.
func TestPluginRuleErrorsUseOnError(t *testing.T) {
	ctx := context.Background()
	c := npm("x", "1.0.0")
	for _, onError := range []string{config.FailOpen, config.FailClosed} {
		store := newFakeStore()
		e, _ := newTestEngine(t, store, &clock{t: t0}, time.Hour, pluginRuleFor(t, `{"verdict":"maybe"}`, onError, nil))
		res, err := e.Evaluate(ctx, c, nil)
		want := map[string]Verdict{config.FailOpen: Allow, config.FailClosed: Deny}[onError]
		if err != nil || res.Verdict != want || !strings.Contains(res.Reason, `verdict "maybe" is not allow, deny or hold`) {
			t.Errorf("%s: %+v, %v", onError, res, err)
		}
		if len(store.decisions) != 0 {
			t.Errorf("%s: a failed evaluation was cached", onError)
		}
	}
}

func TestPluginRuleProviderFailure(t *testing.T) {
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, pluginRuleFor(t, `{"verdict":"allow"}`, config.FailClosed, nil))
	boom := ProviderFunc(func(context.Context, coord.Coordinates) (VersionInfo, error) {
		return VersionInfo{}, errors.New("upstream down")
	})
	res, err := e.Evaluate(context.Background(), npm("x", "1.0.0"), boom)
	if err != nil || res.Verdict != Deny || !strings.Contains(res.Reason, "version facts: upstream down") {
		t.Errorf("%+v, %v", res, err)
	}
}

func TestPluginRuleAppliesAtEveryStage(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, pluginRuleFor(t, `{"verdict":"deny","reason":"no"}`, config.FailClosed, nil))
	if !e.stageKeyed {
		t.Error("a wasm rule must key decisions by stage")
	}
	pub, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "generic", Name: "f"}})
	if err != nil || pub.Verdict != Deny {
		t.Errorf("publish: %+v, %v", pub, err)
	}
	prom, err := e.EvaluatePromote(ctx, npm("x", "1.0.0"), nil)
	if err != nil || prom.Verdict != Deny {
		t.Errorf("promote: %+v, %v", prom, err)
	}
	up, err := e.EvaluateUpload(ctx, npm("x", "1.0.0"), "x.tgz", t0)
	if err != nil || up.Verdict != Allow || len(up.Rules) != 0 {
		t.Errorf("upload: %+v, %v (the wasm rule does not judge files by upload time)", up, err)
	}
}

// TestPluginRuleStateToken checks the token is the module hash plus the
// config hash, so either change misses the decision cache.
func TestPluginRuleStateToken(t *testing.T) {
	ctx := context.Background()
	c := npm("x", "1.0.0")
	a := pluginRuleFor(t, `{"verdict":"allow"}`, config.FailClosed, map[string]any{"deny": []any{"a*"}})
	ea, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, a)
	tok, err := ea.rules[0].impl.StateToken(ctx, c)
	h := a.Params.(*config.WASMParams).SHA256
	confSum := sha256.Sum256([]byte(`{"deny":["a*"]}`))
	if want := "module=sha256:" + h + ";config=sha256:" + hex.EncodeToString(confSum[:]); err != nil || tok != want {
		t.Errorf("token = %q, %v; want %q", tok, err, want)
	}
	b := a
	bp := *a.Params.(*config.WASMParams)
	bp.Config = map[string]any{"deny": []any{"b*"}}
	b.Params = &bp
	eb, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, b)
	ka, _ := ea.cacheKey(ctx, c, StageArtifact, nil)
	kb, _ := eb.cacheKey(ctx, c, StageArtifact, nil)
	if ka == kb {
		t.Error("a config change kept the cache key")
	}
}

// TestPluginPoolPerRepositoryRuleAndConfig checks the instance pool is named
// by the repository, the rule and the config, so two repositories (or two
// configs) with the same module never share an instance; wasmpolicy's
// TestPoolsAreSeparate shows distinct names give distinct instances.
func TestPluginPoolPerRepositoryRuleAndConfig(t *testing.T) {
	base := pluginPool("npm", "p", "c1")
	for _, other := range []string{pluginPool("pypi", "p", "c1"), pluginPool("npm", "q", "c1"), pluginPool("npm", "p", "c2"), pluginPool("np", "mp", "c1")} {
		if other == base {
			t.Errorf("pool %q is shared", other)
		}
	}
	if pluginPool("npm", "p", "c1") != base {
		t.Error("the same rule of the same repository gets another pool")
	}
	// Engines for two repositories load the same rule into separate pools,
	// and both work.
	rule := pluginRuleFor(t, `{"verdict":"deny","reason":"no"}`, config.FailClosed, nil)
	for _, repo := range []string{"repo-a", "repo-b"} {
		e, err := New(Options{Repo: repo, Rules: []config.Rule{rule}, Store: newFakeStore(), Now: (&clock{t: t0}).now})
		if err != nil {
			t.Fatal(err)
		}
		if res, err := e.Evaluate(context.Background(), npm("x", "1.0.0"), nil); err != nil || res.Verdict != Deny {
			t.Errorf("%s: %+v, %v", repo, res, err)
		}
	}
}

// TestEngineCloseReleasesPools checks a replaced engine releases its wasm
// rule's instance pool: replaced by an engine with the same rule, the pool
// carries over (the new engine is built before the old is closed);
// replaced with a changed config, the old pool closes.
func TestEngineCloseReleasesPools(t *testing.T) {
	newEngine := func(rule config.Rule) *Engine {
		t.Helper()
		e, err := New(Options{Repo: "swap", Rules: []config.Rule{rule}, Store: newFakeStore(), Now: (&clock{t: t0}).now})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	// Each config's pool is counted by its name: pools of engines other
	// tests dropped close whenever the garbage collector runs.
	open := func() (v1, v2 int) { return openPools("swap", `{"v":1}`), openPools("swap", `{"v":2}`) }
	rule := pluginRuleFor(t, `{"verdict":"allow"}`, config.FailClosed, map[string]any{"v": 1})
	first := newEngine(rule)
	if v1, _ := open(); v1 != 1 {
		t.Fatalf("%d pools open, want 1", v1)
	}
	same := newEngine(rule)
	first.Close()
	first.Close() // idempotent
	if v1, _ := open(); v1 != 1 {
		t.Errorf("same rule: %d pools open, want the one pool reused", v1)
	}

	changed := rule
	p := *rule.Params.(*config.WASMParams)
	p.Config = map[string]any{"v": 2}
	changed.Params = &p
	next := newEngine(changed)
	if v1, v2 := open(); v1 != 1 || v2 != 1 {
		t.Errorf("changed config: %d and %d pools open, want 1 and 1", v1, v2)
	}
	same.Close()
	if v1, v2 := open(); v1 != 0 || v2 != 1 {
		t.Errorf("after closing the old engine: %d and %d pools open, want 0 and 1", v1, v2)
	}
	// A closed engine still answers, on instances it does not keep.
	if res, err := same.Evaluate(context.Background(), npm("x", "1.0.0"), nil); err != nil || res.Verdict != Allow {
		t.Errorf("closed engine: %+v, %v", res, err)
	}
	next.Close()
	if v1, v2 := open(); v1 != 0 || v2 != 0 {
		t.Errorf("all closed: %d and %d pools open, want none", v1, v2)
	}
}

// TestNewReleasesBuiltRulesOnError checks a rule that fails to build does
// not leave the wasm rules built before it holding their pools.
func TestNewReleasesBuiltRulesOnError(t *testing.T) {
	good := pluginRuleFor(t, `{"verdict":"allow"}`, config.FailClosed, map[string]any{"err": true})
	bad := config.Rule{Name: "bad", Type: "no-such-type", OnError: config.FailClosed}
	if _, err := New(Options{Repo: "r", Rules: []config.Rule{good, bad}, Store: newFakeStore()}); err == nil {
		t.Fatal("New accepted an unknown type")
	}
	if n := openPools("r", `{"err":true}`); n != 0 {
		t.Errorf("%d pools open after a failed New, want none", n)
	}
}

// openPools counts the open pools of the wasm rule p of repo with the
// config whose JSON is conf.
func openPools(repo, conf string) int {
	sum := sha256.Sum256([]byte(conf))
	return wasmpolicy.OpenPoolsNamed(pluginPool(repo, "p", hex.EncodeToString(sum[:])))
}

func TestPluginInput(t *testing.T) {
	in := &Input{Coordinates: npm("x", "1.0.0"), Now: t0.In(time.FixedZone("x", 3600)), Stage: StageMetadata}
	pi := pluginInput(in, VersionInfo{}, nil)
	if pi.Stage != "metadata" || pi.Now.Location() != time.UTC || pi.Published != nil || pi.Licences != nil || pi.Config != nil ||
		pi.Coordinates.Name != "x" || pi.Coordinates.Version != "1.0.0" || pi.Coordinates.Ecosystem != "npm" {
		t.Errorf("without facts: %+v", pi)
	}
	pub := t0.Add(-time.Hour).In(time.FixedZone("y", -7200))
	pi = pluginInput(in, VersionInfo{Published: pub, Licences: []string{"MIT"}}, []byte(`{"a":1}`))
	if pi.Published == nil || !pi.Published.Equal(pub) || pi.Published.Location() != time.UTC || pi.Licences[0] != "MIT" || string(pi.Config) != `{"a":1}` {
		t.Errorf("with facts: %+v", pi)
	}
}

func TestPluginRuleLoadFailures(t *testing.T) {
	path, h := pluginFile(t, wasmtest.Output(`{"verdict":"allow"}`))
	for name, tc := range map[string]struct {
		params any
		want   string
	}{
		"no block":      {nil, "no wasm block"},
		"hash mismatch": {&config.WASMParams{Module: path, SHA256: strings.Repeat("a", 64)}, "but the configuration pins aaaa"},
	} {
		_, err := New(Options{Repo: "r", Store: newFakeStore(), Rules: []config.Rule{{Name: "p", Type: config.RuleWASM, OnError: config.FailClosed, Params: tc.params}}})
		if err == nil || !strings.Contains(err.Error(), `policy: rule "p": `) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it to contain %q", name, err, tc.want)
		}
	}
	// A module that is not a plugin fails at load, naming what it lacks.
	bad, badHash := pluginFile(t, wasmtest.Module{MemMin: 1})
	_, err := New(Options{Repo: "r", Store: newFakeStore(), Rules: []config.Rule{{Name: "p", Type: config.RuleWASM, OnError: config.FailClosed,
		Params: &config.WASMParams{Module: bad, SHA256: badHash}}}})
	if err == nil || !strings.Contains(err.Error(), "does not export function stowhouse_abi_v1") {
		t.Errorf("not a plugin: %v", err)
	}
	// Validation and CloneRule refuse such a config before New gets here.
	if _, err := newPluginRule(config.Rule{Params: &config.WASMParams{Module: path, SHA256: h, Config: math.NaN()}}, RuleDeps{}); err == nil ||
		!strings.Contains(err.Error(), "wasm config has no JSON form") {
		t.Errorf("config without JSON: %v", err)
	}
}

// echoPlugin is wasmpolicy's test plugin, built once per test binary.
// keep holds it compiled for as long: compiling it is most of the time of
// this package under the race detector, and wasmpolicy frees a module
// no engine uses any more.
var echoPlugin struct {
	keep       *wasmpolicy.Module
	once       sync.Once
	dir        string
	path, hash string
	err        error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if echoPlugin.dir != "" {
		_ = os.RemoveAll(echoPlugin.dir)
	}
	os.Exit(code)
}

// echoPluginRule is a wasm rule named p running wasmpolicy's test plugin
// in echo mode, which allows with the input it was given as its reason.
// set adjusts the wasm block.
func echoPluginRule(t *testing.T, set func(*config.WASMParams)) config.Rule {
	t.Helper()
	echoPlugin.once.Do(func() {
		if echoPlugin.dir, echoPlugin.err = os.MkdirTemp("", "policy-plugin-"); echoPlugin.err != nil {
			return
		}
		path := filepath.Join(echoPlugin.dir, "echo.wasm")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-buildmode=c-shared", "-o", path, "./testdata/plugin")
		cmd.Dir = filepath.Join("..", "wasmpolicy")
		// GOFIPS140 may be set for this test run (make test-fips); a WASI guest
		// built with it panics at its start.
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0", "GOFLAGS=", "GOFIPS140=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			echoPlugin.err = fmt.Errorf("go build: %w\n%s", err, b)
			return
		}
		b, err := os.ReadFile(path)
		if err != nil {
			echoPlugin.err = err
			return
		}
		sum := sha256.Sum256(b)
		echoPlugin.path, echoPlugin.hash = path, hex.EncodeToString(sum[:])
		echoPlugin.keep, echoPlugin.err = wasmpolicy.Load(context.Background(), path, echoPlugin.hash, wasmpolicy.Options{Pool: "keep"})
	})
	if echoPlugin.err != nil {
		t.Fatal(echoPlugin.err)
	}
	p := &config.WASMParams{Module: echoPlugin.path, SHA256: echoPlugin.hash, Config: map[string]any{"mode": "echo"}, Timeout: config.Duration(5 * time.Second)}
	if set != nil {
		set(p)
	}
	return config.Rule{Name: "p", Type: config.RuleWASM, OnError: config.FailClosed, Params: p}
}

// TestPluginRuleStageInvariant checks a wasm rule declared stage-invariant
// lets a listing's cached decision serve the download, and is judged at
// the artifact stage as at the metadata stage, so that one decision is
// right for both; publish and promote keep their own stage.
func TestPluginRuleStageInvariant(t *testing.T) {
	ctx := context.Background()
	c := npm("x", "1.0.0")
	invariant := echoPluginRule(t, func(p *config.WASMParams) { p.StageInvariant = true })

	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, invariant)
	if e.stageKeyed {
		t.Fatal("a repository whose only rule is an invariant wasm rule keys decisions by stage")
	}
	listed, err := e.EvaluateMany(ctx, []coord.Coordinates{c}, nil)
	if err != nil || !strings.Contains(listed[0].Reason, `"stage":"metadata"`) {
		t.Fatalf("metadata: %+v, %v", listed, err)
	}
	got, err := e.Evaluate(ctx, c, nil)
	if err != nil || !got.FromCache || got.Reason != listed[0].Reason {
		t.Errorf("artifact after the listing: %+v, %v; want the listing's cached decision", got, err)
	}

	// Uncached, the artifact stage is still judged as the metadata stage.
	e, _ = newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, invariant)
	for name, eval := range map[string]func() (Result, error){
		`"stage":"metadata"`: func() (Result, error) { return e.Evaluate(ctx, c, nil) },
		`"stage":"promote"`:  func() (Result, error) { return e.EvaluatePromote(ctx, c, nil) },
		`"stage":"publish"`:  func() (Result, error) { return e.EvaluatePublish(ctx, VersionInfo{Coordinates: c}) },
	} {
		if res, err := eval(); err != nil || res.FromCache || !strings.Contains(res.Reason, name) {
			t.Errorf("want %s: %+v, %v", name, res, err)
		}
	}

	// Without the declaration the plugin sees the artifact stage, and the
	// stages are cached apart.
	e, _ = newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, echoPluginRule(t, nil))
	if !e.stageKeyed {
		t.Error("a wasm rule not declared invariant must key decisions by stage")
	}
	if _, err := e.EvaluateMany(ctx, []coord.Coordinates{c}, nil); err != nil {
		t.Fatal(err)
	}
	if res, err := e.Evaluate(ctx, c, nil); err != nil || res.FromCache || !strings.Contains(res.Reason, `"stage":"artifact"`) {
		t.Errorf("artifact: %+v, %v", res, err)
	}
}

// invariantRule is a rule that declares itself stage-invariant.
type invariantRule struct{ Rule }

func (invariantRule) StageInvariant() bool { return true }

// TestStageInvariantRuleNeedsBothStages checks a rule's own declaration
// counts only when its type applies at both the metadata and the artifact
// stage, as RegisterRule requires of a type's.
func TestStageInvariantRuleNeedsBothStages(t *testing.T) {
	for _, tc := range []struct {
		stages []Stage
		want   bool
	}{
		{nil, true},
		{[]Stage{StageMetadata, StageArtifact}, true},
		{[]Stage{StageArtifact, StagePublish}, false},
		{[]Stage{StageMetadata}, false},
	} {
		r := boundRule{impl: invariantRule{}, typ: RuleType{Stages: tc.stages}}
		if got := r.stageInvariant(); got != tc.want {
			t.Errorf("stages %v: invariant %v, want %v", tc.stages, got, tc.want)
		}
	}
	if (boundRule{impl: minAge{}, typ: RuleType{}}).stageInvariant() {
		t.Error("a rule that does not declare invariance counted as invariant")
	}
}

// scanFacts is stored facts with a scan generation, as the server's facts
// are when scanning is on.
type scanFacts struct {
	fakeFacts
	gen    int64
	genErr error
}

func (f *scanFacts) ScanGeneration(context.Context) (int64, error) { return f.gen, f.genErr }

// TestPluginRuleScanInput checks a wasm rule with inputs: [scan] hands the
// plugin the stored scan results at the artifact, publish and promote
// stages and never at the metadata stage, and that every input carries
// the attestation hint.
func TestPluginRuleScanInput(t *testing.T) {
	ctx := context.Background()
	c := npm("x", "1.0.0")
	scans := func(p *config.WASMParams) { p.Inputs = []string{config.WASMInputScan} }
	facts := &scanFacts{gen: 7, fakeFacts: fakeFacts{fact: []Fact{{Kind: FactScan, Digest: "sha256:ab", Source: "trivy", RecordedAt: t0,
		Data: []byte(`{"sbom_id":1,"scanner":"trivy","driver":"trivy","db_version":"2","findings":[{"id":"CVE-1","package":"p","severity":"high"}]}`)}}}}
	info := ProviderFunc(func(_ context.Context, c coord.Coordinates) (VersionInfo, error) {
		return VersionInfo{Coordinates: c, ArtifactDigest: "sha256:ab", AttestationHint: AttestationPresent}, nil
	})
	newEngine := func(f Facts, rule config.Rule) *Engine {
		t.Helper()
		e, err := New(Options{Repo: "r", Rules: []config.Rule{rule}, Store: newFakeStore(), Facts: f, Now: (&clock{t: t0}).now})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := newEngine(facts, echoPluginRule(t, scans))
	result := `"scan":{"results":[{"scanner":"trivy","db_version":"2","artifact_digest":"sha256:ab","scanned_at":"` + t0.Format(time.RFC3339) +
		`","findings":[{"id":"CVE-1","aliases":[],"package":"p","version":"","purl":"","severity":"high","fixed_versions":[]}]}]}`
	res, err := e.Evaluate(ctx, c, info)
	if err != nil || !strings.Contains(res.Reason, result) || !strings.Contains(res.Reason, `"attestation":{"hint":"present"}`) {
		t.Errorf("artifact: %+v, %v; want %s", res, err, result)
	}
	if want := []string{"scan " + c.String() + " sha256:ab"}; !slices.Equal(facts.got, want) {
		t.Errorf("facts asked %q, want %q", facts.got, want)
	}
	if res, err := e.EvaluatePromote(ctx, c, info); err != nil || !strings.Contains(res.Reason, result) {
		t.Errorf("promote: %+v, %v", res, err)
	}
	// A listing never reads scans.
	facts.got = nil
	many, err := e.EvaluateMany(ctx, []coord.Coordinates{c}, info)
	if err != nil || !strings.Contains(many[0].Reason, `"scan":{}`) || facts.got != nil {
		t.Errorf("metadata: %+v, %v; facts asked %q", many, err, facts.got)
	}
	// A generic file at publish has no version and so no SBOM.
	if res, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "generic", Name: "f"}}); err != nil ||
		!strings.Contains(res.Reason, `"scan":{"results":[]}`) || !strings.Contains(res.Reason, `"attestation":{"hint":"unknown"}`) {
		t.Errorf("publish: %+v, %v", res, err)
	}
	// Results that cannot be read are a rule error.
	facts.err = errors.New("store down")
	if res, err := e.Evaluate(ctx, npm("x", "1.0.1"), info); err != nil || res.Verdict != Deny || !strings.Contains(res.Reason, "scan results: store down") {
		t.Errorf("facts failing: %+v, %v", res, err)
	}
	facts.err = nil

	// Without the input, or declared invariant at the artifact stage, the
	// plugin gets no scan results and none are read.
	facts.got = nil
	for name, rule := range map[string]config.Rule{
		"no input":  echoPluginRule(t, nil),
		"invariant": echoPluginRule(t, func(p *config.WASMParams) { scans(p); p.StageInvariant = true }),
	} {
		if res, err := newEngine(facts, rule).Evaluate(ctx, c, info); err != nil || !strings.Contains(res.Reason, `"scan":{}`) || facts.got != nil {
			t.Errorf("%s: %+v, %v; facts asked %q", name, res, err, facts.got)
		}
	}

	// A server without scan results refuses the rule.
	for name, f := range map[string]Facts{"no facts": nil, "facts without scans": &fakeFacts{}} {
		_, err := New(Options{Repo: "r", Rules: []config.Rule{echoPluginRule(t, scans)}, Store: newFakeStore(), Facts: f})
		if err == nil || !strings.Contains(err.Error(), `policy: rule "p": inputs: [scan] needs scan results (scan.enabled)`) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestPluginRuleScanStateToken checks a rule that reads scans folds the
// scan generation into its state token, rereading it only after the TTL,
// and that one that does not, does not.
func TestPluginRuleScanStateToken(t *testing.T) {
	ctx := context.Background()
	c := npm("x", "1.0.0")
	clk := &clock{t: t0}
	facts := &scanFacts{gen: 7}
	e, err := New(Options{Repo: "r", Store: newFakeStore(), Facts: facts, Now: clk.now,
		Rules: []config.Rule{echoPluginRule(t, func(p *config.WASMParams) { p.Inputs = []string{config.WASMInputScan} })}})
	if err != nil {
		t.Fatal(err)
	}
	r := e.rules[0].impl
	base := r.(*pluginRule).token
	if tok, err := r.StateToken(ctx, c); err != nil || tok != base+";scan=7" {
		t.Errorf("token = %q, %v", tok, err)
	}
	facts.gen = 8
	if tok, _ := r.StateToken(ctx, c); tok != base+";scan=7" {
		t.Errorf("within the TTL: %q, want the generation read before", tok)
	}
	clk.t = clk.t.Add(pluginScanGenerationTTL)
	if tok, _ := r.StateToken(ctx, c); tok != base+";scan=8" {
		t.Errorf("after the TTL: %q", tok)
	}
	clk.t = clk.t.Add(pluginScanGenerationTTL)
	facts.genErr = errors.New("store down")
	if _, err := r.StateToken(ctx, c); err == nil || !strings.Contains(err.Error(), "scan generation: store down") {
		t.Errorf("generation failing: %v", err)
	}

	plain, _ := newTestEngine(t, newFakeStore(), clk, 0, echoPluginRule(t, nil))
	if tok, err := plain.rules[0].impl.StateToken(ctx, c); err != nil || strings.Contains(tok, "scan=") {
		t.Errorf("a rule without the scan input: %q, %v", tok, err)
	}
}
