package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/wasmpolicy"
)

// pluginScanGenerationTTL is how long a wasm rule that reads scans reuses
// the scan generation in its state token, as the vulnerability rule does.
const pluginScanGenerationTTL = 30 * time.Second

// scanGenerations is the part of the scan results (scan.Evidence) a wasm
// rule with inputs: [scan] needs beyond Facts: the scan generation, which
// moves when any scan's findings change.
type scanGenerations interface {
	ScanGeneration(ctx context.Context) (int64, error)
}

// The wasm rule type runs a WebAssembly policy plugin (ADR 0033). It is
// one more rule: its on_error decides when the plugin traps, runs out of
// time or memory, or answers with output that is not ABI v1, and its
// verdicts are cached, staged and dry-run like any other rule's.
//
// It applies at every stage and sees the stage in its input, so it is not
// stage-invariant unless its configuration says so (stage_invariant): a
// repository with a wasm rule caches metadata and artifact decisions under
// different keys. A rule declared invariant is judged at the artifact
// stage as at the metadata stage, so the declaration holds whatever the
// plugin does. It does not judge single files by upload time
// (EvaluateUpload), which is min-age's concern.
func init() {
	RegisterRule(config.RuleWASM, RuleType{New: newPluginRule})
}

// pluginRule is a configured wasm rule.
type pluginRule struct {
	mod    *wasmpolicy.Module
	config json.RawMessage
	token  string
	// invariant is the rule's stage_invariant.
	invariant bool
	// scanGen is set when the rule reads scans (inputs: [scan]).
	scanGen *scanGenCache
}

// newPluginRule loads the rule's module. A module that is missing, does
// not match its pinned sha256 or is not an ABI v1 plugin fails here, so the
// server refuses to start (or a configuration change to apply) rather than
// failing every request through on_error.
//
// The rule's instances are its own: the pool is keyed by the repository,
// the rule's name and its config hash (and, inside wasmpolicy, the module
// hash, memory limit and instance cap), so no instance ever serves two
// repositories or two configs. The pool lives while an engine holds the
// rule: an engine rebuilt with the same rule before the old one is closed
// finds it warm, and the last Engine.Close closes it.
func newPluginRule(cfg config.Rule, deps RuleDeps) (Rule, error) {
	p, ok := cfg.Params.(*config.WASMParams)
	if !ok || p == nil {
		return nil, errors.New("no wasm block")
	}
	conf, err := p.ConfigJSON()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(conf)
	confHash := hex.EncodeToString(sum[:])
	var scanGen *scanGenCache
	if p.WantsInput(config.WASMInputScan) {
		g, ok := deps.Facts.(scanGenerations)
		if !ok {
			return nil, errors.New("inputs: [scan] needs scan results (scan.enabled), which this server does not provide")
		}
		scanGen = &scanGenCache{src: g, now: deps.Now}
	}
	mod, err := wasmpolicy.Load(context.Background(), p.Module, p.SHA256, wasmpolicy.Options{
		Timeout:        p.Timeout.Std(),
		MaxMemoryPages: p.MaxMemoryPages,
		MaxInstances:   p.MaxInstances,
		Pool:           pluginPool(deps.Repo, cfg.Name, confHash),
	})
	if err != nil {
		return nil, err
	}
	return &pluginRule{
		mod:       mod,
		config:    conf,
		token:     "module=sha256:" + mod.Hash() + ";config=sha256:" + confHash,
		invariant: p.StageInvariant,
		scanGen:   scanGen,
	}, nil
}

// pluginPool names the instance pool of rule in repo with the config whose
// hash is confHash. Each part is length-prefixed, so distinct triples give
// distinct names whatever bytes the names hold.
func pluginPool(repo, rule, confHash string) string {
	return fmt.Sprintf("%d:%s%d:%s%s", len(repo), repo, len(rule), rule, confHash)
}

// Close gives back the rule's share of its instance pool (Engine.Close).
func (r *pluginRule) Close() error {
	r.mod.Close()
	return nil
}

// StageInvariant implements StageInvariantRule: the rule's
// stage_invariant.
func (r *pluginRule) StageInvariant() bool { return r.invariant }

// stage is the stage the plugin is told: in's, except that a rule declared
// stage-invariant is judged at the artifact stage as at the metadata
// stage, so that the one decision cached for both is the one it would
// have made at either.
func (r *pluginRule) stage(in *Input) Stage {
	if r.invariant && in.Stage == StageArtifact {
		return StageMetadata
	}
	return in.Stage
}

// Evaluate hands the plugin the ABI v1 input for in and returns its
// answer. Version facts the caller cannot supply (no Provider) are null
// in the input; a Provider that fails fails the rule.
func (r *pluginRule) Evaluate(ctx context.Context, in *Input) (Outcome, error) {
	info, err := in.VersionInfo(ctx)
	switch {
	case errors.Is(err, ErrNoProvider):
		info = VersionInfo{}
	case err != nil:
		return Outcome{}, fmt.Errorf("version facts: %w", err)
	}
	pi := pluginInput(in, info, r.config)
	stage := r.stage(in)
	pi.Stage = string(stage)
	if r.scanGen != nil && stage != StageMetadata {
		if pi.Scan.Results, err = scanResults(ctx, in, info.ArtifactDigest); err != nil {
			return Outcome{}, err
		}
	}
	out, err := r.mod.Evaluate(ctx, pi)
	if err != nil {
		return Outcome{}, err
	}
	reason := out.Reason
	if reason == "" {
		reason = fmt.Sprintf("plugin %.12s answered %s", r.mod.Hash(), out.Verdict)
	}
	return Outcome{Verdict: Verdict(out.Verdict), Reason: reason, ValidUntil: out.ValidUntil}, nil
}

// pluginInput is the ABI v1 input for in, with the version facts info.
func pluginInput(in *Input, info VersionInfo, conf json.RawMessage) wasmpolicy.Input {
	pi := wasmpolicy.Input{
		Stage: string(in.Stage),
		Now:   in.Now.UTC(),
		Coordinates: wasmpolicy.Coordinates{
			Ecosystem: in.Coordinates.Ecosystem,
			Name:      in.Coordinates.Name,
			Version:   in.Coordinates.Version,
		},
		Licences:    info.Licences,
		Attestation: wasmpolicy.AttestationSummary{Hint: string(info.AttestationHint)},
		Config:      conf,
	}
	if !info.Published.IsZero() {
		pub := info.Published.UTC()
		pi.Published = &pub
	}
	return pi
}

// scanResults reads the stored scan results of in's version (of the
// artifact with digest, when known) as the plugin's scan input: never
// nil, so the plugin can tell "none" from "not read". A version-less
// coordinate (a generic file at publish) has no SBOM and so none.
func scanResults(ctx context.Context, in *Input, digest string) ([]wasmpolicy.ScanResult, error) {
	out := []wasmpolicy.ScanResult{}
	if in.Coordinates.Version == "" {
		return out, nil
	}
	facts, err := in.StoredFacts(ctx, FactScan, digest)
	if err != nil {
		return nil, fmt.Errorf("scan results: %w", err)
	}
	for _, f := range facts {
		var d struct {
			Scanner   string             `json:"scanner"`
			DBVersion string             `json:"db_version"`
			Findings  []meta.ScanFinding `json:"findings"`
		}
		if err := json.Unmarshal(f.Data, &d); err != nil {
			return nil, fmt.Errorf("scan results: %s: %w", f.Source, err)
		}
		res := wasmpolicy.ScanResult{Scanner: d.Scanner, DBVersion: d.DBVersion, ArtifactDigest: f.Digest, ScannedAt: f.RecordedAt.UTC(),
			Findings: make([]wasmpolicy.ScanFinding, len(d.Findings))}
		for i, x := range d.Findings {
			res.Findings[i] = wasmpolicy.ScanFinding{ID: x.ID, Aliases: nonNil(x.Aliases), Package: x.Package, Version: x.Version,
				PURL: x.PURL, Severity: x.Severity, FixedVersions: nonNil(x.FixedVersions)}
		}
		out = append(out, res)
	}
	return out, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// StateToken is the module's hash and the hash of its config, and for a
// rule that reads scans the scan generation, so that a scan that changes
// findings misses the decisions it could affect. The hashes are also in
// the rule set hash (they are rule parameters); the token states what the
// plugin's answers depend on.
func (r *pluginRule) StateToken(ctx context.Context, _ coord.Coordinates) (string, error) {
	if r.scanGen == nil {
		return r.token, nil
	}
	g, err := r.scanGen.get(ctx)
	if err != nil {
		return "", err
	}
	return r.token + ";scan=" + strconv.FormatInt(g, 10), nil
}

// scanGenCache keeps the scan generation for pluginScanGenerationTTL.
// Failed reads are not kept.
type scanGenCache struct {
	src scanGenerations
	now func() time.Time

	mu  sync.Mutex
	gen int64
	at  time.Time
	ok  bool
}

func (c *scanGenCache) get(ctx context.Context) (int64, error) {
	now := c.now()
	c.mu.Lock()
	if c.ok && now.Sub(c.at) < pluginScanGenerationTTL && !now.Before(c.at) {
		g := c.gen
		c.mu.Unlock()
		return g, nil
	}
	c.mu.Unlock()
	g, err := c.src.ScanGeneration(ctx)
	if err != nil {
		return 0, fmt.Errorf("scan generation: %w", err)
	}
	c.mu.Lock()
	c.gen, c.at, c.ok = g, now, true
	c.mu.Unlock()
	return g, nil
}
