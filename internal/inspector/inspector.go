// Package inspector runs content inspection (ADR 0140): it finds what the
// repositories hold that has not been looked inside, reads it with package
// inspect, and stores what that found: the inventory as an SBOM of source
// "generated", through the same path an uploaded SBOM takes, and the
// secrets as a scan result of the scanner config.ScannerSecrets on that
// SBOM. From there on both are ordinary: the component search, the licence
// report, the rescan loop and the findings pages read them as they read
// what CI sent.
//
// The loop runs on every replica and one at a time holds its lock. What
// has been inspected is a row per artifact in the store, so a replica that
// takes over carries on where the last one stopped, and content that was
// stored before inspection was turned on is simply a longer queue.
package inspector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/inspect"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
)

// Actor is who the SBOMs and audit events of content inspection are by.
const Actor = "stowhouse"

// The audit actions of content inspection. Coordinates are the version
// and Reason says what was stored; never a secret.
const (
	// ActionSBOMGenerate records an SBOM stowhouse generated.
	ActionSBOMGenerate = "sbom_generate"
	// ActionSecretDetect records secrets found in an artifact: how many,
	// and by which rules.
	ActionSecretDetect = "secret_detect"
)

// How a failed attempt is made again: after retryBase, then twice as long
// each time, maxAttempts times in all (about a day).
const (
	retryBase   = 5 * time.Minute
	maxAttempts = 9
)

// maxManifestBytes is the largest image manifest read, as the registry
// accepts.
const maxManifestBytes = 4 << 20

// Store is the part of the metadata store the Inspector uses.
type Store interface {
	meta.Inspections
	meta.SBOMs
	meta.Locker
	PutScanResult(ctx context.Context, r meta.ScanResult) (meta.ScanResult, error)
}

// Auditor records what an inspection stored. *audit.Recorder is one.
type Auditor interface {
	Activity(ctx context.Context, req audit.Request, a audit.Activity) error
}

// Options configure an Inspector.
type Options struct {
	// Config is the inspect block, which must have passed config.Validate.
	Config config.Inspect
	// Repositories returns the repositories as they are now; those
	// Config.Inspects are read. Required.
	Repositories func() []config.Repository
	// Store and Blobs hold the content and what is found. Required.
	Store Store
	Blobs blob.Store
	// Audit records generated SBOMs and found secrets. Nil records none.
	Audit Auditor
	// Limits bound one inspection; the zero value is
	// inspect.DefaultLimits. MaxUnpackedBytes is Config's.
	Limits inspect.Limits
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives one line per round that inspected something and one
	// per failure. Nil discards. No line has a secret.
	Logger *slog.Logger
	// Metrics records inspections and rounds. Nil records nothing.
	Metrics *Metrics
	// Jobs records each run (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
}

// Inspector inspects stored content. It is safe for concurrent use; Run is
// meant to run on every replica.
type Inspector struct {
	o        Options
	now      func() time.Time
	log      *slog.Logger
	ingester *sbom.Ingester
	// inspect is what reads an artifact; tests replace it.
	inspect func(ctx context.Context, t meta.InspectionTarget) (*inspect.Inventory, error)
}

// New checks o and returns an Inspector.
func New(o Options) (*Inspector, error) {
	if o.Store == nil || o.Blobs == nil || o.Repositories == nil {
		return nil, errors.New("inspector: Options.Store, Options.Blobs and Options.Repositories are required")
	}
	if o.Config.PollInterval <= 0 || o.Config.Concurrency <= 0 || o.Config.Timeout <= 0 {
		return nil, errors.New("inspector: poll interval, concurrency and timeout must be positive")
	}
	if o.Limits == (inspect.Limits{}) {
		o.Limits = inspect.DefaultLimits()
	}
	if o.Config.MaxUnpackedBytes > 0 {
		o.Limits.MaxUnpackedBytes = o.Config.MaxUnpackedBytes
	}
	i := &Inspector{o: o, now: o.Now, log: o.Logger}
	if i.now == nil {
		i.now = time.Now
	}
	if i.log == nil {
		i.log = slog.New(slog.DiscardHandler)
	}
	i.ingester = sbom.NewIngester(o.Store, o.Blobs, i.now)
	i.inspect = i.read
	return i, nil
}

// Run runs a round now and then every PollInterval until ctx ends.
func (i *Inspector) Run(ctx context.Context) {
	t := time.NewTicker(i.o.Config.PollInterval.Std())
	defer t.Stop()
	for {
		if _, err := i.Round(ctx); err != nil && ctx.Err() == nil {
			i.log.LogAttrs(ctx, slog.LevelWarn, "inspect: round failed", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RoundStats counts what a round did.
type RoundStats struct {
	// Ran is false when another replica held the lock.
	Ran bool
	// Done, Skipped and Failed count the artifacts by outcome.
	Done, Skipped, Failed int
}

// Repos returns the repositories inspection reads now, as the store's
// queue takes them.
func (i *Inspector) Repos() []meta.SBOMRepo {
	var out []meta.SBOMRepo
	for _, r := range i.o.Repositories() {
		if !i.o.Config.Inspects(r) {
			continue
		}
		content := meta.SBOMContentHosted
		switch {
		case r.Format == config.FormatOCI && r.Type == config.TypeHosted:
			content = meta.SBOMContentOCI
		case r.Format == config.FormatOCI:
			content = meta.SBOMContentCachedOCI
		}
		out = append(out, meta.SBOMRepo{Name: r.Name, Ecosystem: r.Ecosystem(), Content: content})
	}
	return out
}

// Round takes the inspection lock and, if it gets it, inspects what is
// due, a page at a time, until nothing is or the lock is lost. Every
// artifact a round takes up gets a record, whatever comes of it, so the
// queue only shrinks; the error returned is a store or lock failure that
// stopped the round.
func (i *Inspector) Round(ctx context.Context) (stats RoundStats, err error) {
	lockCtx, unlock, ok, err := meta.TryLockContext(ctx, i.o.Store, meta.LockInspect)
	if err != nil {
		return RoundStats{}, fmt.Errorf("inspect: lock: %w", err)
	}
	if !ok {
		return RoundStats{}, nil
	}
	defer unlock()
	start := time.Now()
	defer func() {
		i.o.Metrics.round(err == nil, i.now())
		i.o.Jobs.Done(ctx, jobs.ContentInspect, start, err)
	}()
	stats.Ran = true
	for lockCtx.Err() == nil {
		page, err := i.o.Store.InspectionQueue(lockCtx, meta.InspectionQueueQuery{
			Repos: i.Repos(), Extractor: inspect.Extractor, Now: i.now(), RetryBase: retryBase, MaxAttempts: maxAttempts,
			Limit: max(2*i.o.Config.Concurrency, 8),
		})
		if err != nil {
			return stats, fmt.Errorf("inspect: queue: %w", err)
		}
		if len(page) == 0 {
			break
		}
		if err := i.page(lockCtx, page, &stats); err != nil {
			return stats, err
		}
	}
	if n := stats.Done + stats.Skipped + stats.Failed; n > 0 {
		i.log.LogAttrs(ctx, slog.LevelInfo, "inspect: round", slog.Int("done", stats.Done), slog.Int("skipped", stats.Skipped),
			slog.Int("failed", stats.Failed))
	}
	if err := context.Cause(lockCtx); err != nil && ctx.Err() == nil {
		return stats, fmt.Errorf("inspect: round stopped: %w", err)
	}
	return stats, nil
}

// page inspects page, Concurrency at a time. It returns the first failure
// to record an outcome, after the inspections already started have ended:
// without the record the artifact would be due again at once.
func (i *Inspector) page(ctx context.Context, page []meta.InspectionTarget, stats *RoundStats) error {
	sem := make(chan struct{}, i.o.Config.Concurrency)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, t := range page {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			state, err := i.one(ctx, t)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				errs = append(errs, err)
			case state == meta.InspectionDone:
				stats.Done++
			case state == meta.InspectionSkipped:
				stats.Skipped++
			case state == meta.InspectionFailed:
				stats.Failed++
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// outcome is what came of one inspection.
type outcome struct {
	state      string
	detail     string
	components int
	rules      []string
}

func skipped(format string, a ...any) outcome {
	return outcome{state: meta.InspectionSkipped, detail: fmt.Sprintf(format, a...)}
}

func failed(format string, a ...any) outcome {
	return outcome{state: meta.InspectionFailed, detail: fmt.Sprintf(format, a...)}
}

// one inspects t and records the outcome, which it returns; "" when ctx
// ended first, which records nothing. The error is the store's refusal of
// the record.
func (i *Inspector) one(ctx context.Context, t meta.InspectionTarget) (string, error) {
	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, i.o.Config.Timeout.Std())
	out := i.attempt(runCtx, t)
	cancel()
	if ctx.Err() != nil {
		return "", nil //nolint:nilerr // The round ends; the artifact is inspected by the next.
	}
	if len(out.detail) > meta.MaxInspectionDetailBytes {
		out.detail = strings.ToValidUTF8(out.detail[:meta.MaxInspectionDetailBytes], "")
	}
	out.detail = strings.ToValidUTF8(strings.ReplaceAll(out.detail, "\x00", ""), "?")
	rec := meta.Inspection{Coordinates: t.Coordinates, ArtifactDigest: t.Digest, State: out.state, Extractor: inspect.Extractor,
		Detail: out.detail, Components: out.components, Secrets: len(out.rules), InspectedAt: i.now()}
	if err := i.o.Store.PutInspection(ctx, rec); err != nil {
		if ctx.Err() != nil {
			return "", nil //nolint:nilerr // As above.
		}
		return "", fmt.Errorf("inspect: record %s: %w", t.Coordinates, err)
	}
	i.o.Metrics.inspected(out.state, time.Since(start), out.rules)
	if out.state != meta.InspectionDone {
		i.log.LogAttrs(ctx, slog.LevelWarn, "inspect: artifact not inspected", slog.String("repo", t.Repo),
			slog.String("coordinates", t.Coordinates.String()), slog.String("digest", t.Digest.String()),
			slog.String("state", out.state), slog.String("detail", out.detail))
	}
	return out.state, nil
}

// attempt inspects t and stores what it finds. A panic in a parser is the
// artifact's outcome, not the replica's end: the bytes are a publisher's.
func (i *Inspector) attempt(ctx context.Context, t meta.InspectionTarget) (out outcome) {
	defer func() {
		if r := recover(); r != nil {
			i.log.LogAttrs(ctx, slog.LevelError, "inspect: panic while inspecting", slog.String("coordinates", t.Coordinates.String()),
				slog.String("digest", t.Digest.String()), slog.Any("panic", r), slog.String("stack", string(debug.Stack())))
			out = skipped("the inspection broke on this artifact (a bug in stowhouse; see the log)")
		}
	}()
	inv, err := i.inspect(ctx, t)
	if err != nil {
		return i.classify(ctx, err)
	}
	doc, err := inspect.CycloneDX(inv, inspect.Subject{Name: t.Coordinates.Name, Version: t.Coordinates.Version, Image: t.Content != meta.SBOMContentHosted},
		strconv.Itoa(inspect.Extractor))
	if err != nil {
		return skipped("the inventory cannot be written as an SBOM: %v", err)
	}
	if len(doc) > meta.MaxSBOMDocumentBytes {
		return skipped("the SBOM of %d components is %d bytes, more than the %d an SBOM may be", len(inv.Components), len(doc), meta.MaxSBOMDocumentBytes)
	}
	row, created, err := i.ingester.IngestKind(ctx, sbom.Subject{Coordinates: t.Coordinates, ArtifactDigest: t.Digest,
		Source: meta.SBOMSourceGenerated, Actor: Actor}, sbom.Kind{Format: meta.SBOMFormatCycloneDX}, bytes.NewReader(doc))
	switch {
	case errors.Is(err, sbom.ErrInvalid) || errors.Is(err, meta.ErrInvalid):
		// The version's SBOMs are at their cap, or the inventory has
		// something an SBOM may not: trying again changes neither.
		return skipped("the generated SBOM was refused: %v", err)
	case err != nil:
		return i.classify(ctx, err)
	}
	if _, err := i.o.Store.DeleteGeneratedSBOMs(ctx, t.Coordinates, t.Digest, row.DocumentDigest); err != nil {
		return i.classify(ctx, err)
	}
	out = outcome{state: meta.InspectionDone, components: len(inv.Components)}
	if i.o.Config.Secrets {
		findings := secretFindings(inv.Secrets)
		if _, err := i.o.Store.PutScanResult(ctx, meta.ScanResult{SBOMID: row.ID, Scanner: config.ScannerSecrets, Driver: meta.ScanDriverSecrets,
			ScannerVersion: strconv.Itoa(inspect.Extractor), Findings: findings, ScannedAt: i.now()}); err != nil {
			return i.classify(ctx, err)
		}
		for _, f := range findings {
			out.rules = append(out.rules, strings.TrimPrefix(f.ID, SecretIDPrefix))
		}
	}
	i.audit(ctx, t, row, created, len(inv.Components), out.rules)
	return out
}

// classify turns an error into an outcome: what the artifact itself is to
// blame for is skipped, since it will be the same next time; anything
// else is failed and tried again.
func (i *Inspector) classify(ctx context.Context, err error) outcome {
	var s skip
	switch {
	case errors.As(err, &s):
		return skipped("%s", string(s))
	case errors.Is(err, inspect.ErrLimit) || errors.Is(err, inspect.ErrFormat):
		return skipped("%v", err)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return skipped("not inspected within inspect.timeout (%s)", i.o.Config.Timeout)
	case errors.Is(err, blob.ErrNotFound):
		return failed("a part of the artifact is not stored (a proxy caches a layer when a client pulls it): %v", err)
	}
	return failed("%v", err)
}

// audit records what an inspection stored. An SBOM that was there already
// (the artifact was inspected again and nothing changed) is no event.
func (i *Inspector) audit(ctx context.Context, t meta.InspectionTarget, row meta.SBOM, created bool, components int, rules []string) {
	if i.o.Audit == nil || !created {
		return
	}
	req := audit.Request{Repo: t.Repo, Principal: meta.AuditPrincipalSystem}
	_ = i.o.Audit.Activity(ctx, req, audit.Activity{Action: ActionSBOMGenerate, Coordinates: t.Coordinates,
		Reason: fmt.Sprintf("generated SBOM %s of %s: %d components", row.DocumentDigest, t.Digest, components)})
	if len(rules) > 0 {
		kinds := slices.Compact(slices.Sorted(slices.Values(rules)))
		_ = i.o.Audit.Activity(ctx, req, audit.Activity{Action: ActionSecretDetect, Coordinates: t.Coordinates,
			Reason: fmt.Sprintf("%d secrets in %s: %s", len(rules), t.Digest, strings.Join(kinds, ", "))})
	}
}

// SecretIDPrefix starts the ID of a secret finding; the rule follows.
const SecretIDPrefix = "secret:"

// secretFindings writes secrets as scan findings: the rule as the ID, the
// file as the package. Nothing of the secret is in one (inspect.Secret).
func secretFindings(secrets []inspect.Secret) []meta.ScanFinding {
	out := make([]meta.ScanFinding, 0, len(secrets))
	for _, s := range secrets {
		path := s.Path
		if len(path) > meta.MaxScanStringBytes {
			path = strings.ToValidUTF8(path[:meta.MaxScanStringBytes], "")
		}
		if path == "" {
			path = "."
		}
		out = append(out, meta.ScanFinding{ID: SecretIDPrefix + s.Rule, Package: path, Severity: meta.SeverityHigh,
			Kind: meta.FindingKindSecret, Layer: s.Layer, Line: s.Line, Excerpt: s.Excerpt})
	}
	return out
}

// skip is the reason an artifact is not inspected, as an error.
type skip string

func (s skip) Error() string { return string(s) }

func skipf(format string, a ...any) error { return skip(fmt.Sprintf(format, a...)) }

// read is the inspection of t's bytes.
func (i *Inspector) read(ctx context.Context, t meta.InspectionTarget) (*inspect.Inventory, error) {
	opt := inspect.Options{Limits: i.o.Limits, Secrets: i.o.Config.Secrets, TempDir: i.o.Config.TempDir}
	if t.Content != meta.SBOMContentHosted {
		return i.image(ctx, opt, t)
	}
	rc, info, err := i.o.Blobs.Get(ctx, t.Digest)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	if info.Size > i.o.Config.MaxArtifactBytes {
		return nil, skipf("the file is %d bytes, more than inspect.max_artifact_bytes (%d)", info.Size, i.o.Config.MaxArtifactBytes)
	}
	return inspect.Archive(ctx, opt, t.Path, rc, info.Size)
}

// manifest is what inspection reads of an image manifest. It is read
// leniently: the registry checked a hosted manifest when it was pushed,
// and a proxied one is the upstream's.
type manifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Manifests     json.RawMessage `json:"manifests"`
	FSLayers      json.RawMessage `json:"fsLayers"`
	Config        *struct {
		MediaType string `json:"mediaType"`
	} `json:"config"`
	Layers []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"layers"`
}

// The config media types of a container image. A manifest with another is
// an artifact of some other kind (a signature, a chart, an SBOM).
var imageConfigs = []string{"application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json"}

// maxLayers is the most layers an image inspected may have; the registry
// formats themselves stop at 127 for a runnable image.
const maxLayers = 1024

// image inspects the image whose manifest t is.
func (i *Inspector) image(ctx context.Context, opt inspect.Options, t meta.InspectionTarget) (*inspect.Inventory, error) {
	rc, info, err := i.o.Blobs.Get(ctx, t.Digest)
	if err != nil {
		return nil, err
	}
	if info.Size > maxManifestBytes {
		_ = rc.Close()
		return nil, skipf("the manifest is %d bytes", info.Size)
	}
	body, err := io.ReadAll(io.LimitReader(rc, maxManifestBytes+1))
	_ = rc.Close()
	if err != nil {
		return nil, err
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, skipf("the manifest is not JSON")
	}
	switch {
	case len(m.Manifests) > 0 || strings.Contains(m.MediaType, "manifest.list") || strings.Contains(m.MediaType, "image.index"):
		return nil, skipf("an image index: each image it lists is inspected by itself")
	case len(m.FSLayers) > 0 || m.SchemaVersion == 1:
		return nil, skipf("a Docker schema 1 manifest, which is not read")
	case m.Config == nil || !slices.Contains(imageConfigs, m.Config.MediaType):
		return nil, skipf("not a container image (a signature, a chart or another artifact)")
	case len(m.Layers) > maxLayers:
		return nil, skipf("%d layers, more than %d", len(m.Layers), maxLayers)
	}
	// total is what the manifest says the layers are, and stored what the
	// ones opened so far turned out to be: the limit is on both, since the
	// manifest's word is a publisher's.
	var total, stored int64
	layers := make([]inspect.Layer, 0, len(m.Layers))
	for _, l := range m.Layers {
		d, err := blob.ParseDigest(l.Digest)
		if err != nil {
			return nil, skipf("layer digest %.100q is not a sha256 digest", l.Digest)
		}
		if l.Size < 0 || l.Size > i.o.Config.MaxArtifactBytes || total+l.Size > i.o.Config.MaxArtifactBytes {
			return nil, skipf("the layers are more than inspect.max_artifact_bytes (%d)", i.o.Config.MaxArtifactBytes)
		}
		total += l.Size
		layers = append(layers, inspect.Layer{Digest: d.String(), Open: func(ctx context.Context) (io.ReadCloser, error) {
			rc, info, err := i.o.Blobs.Get(ctx, d)
			if err != nil {
				return nil, fmt.Errorf("layer %s: %w", d, err)
			}
			// Layers are opened one after another, lowest first.
			if stored += info.Size; stored > i.o.Config.MaxArtifactBytes {
				_ = rc.Close()
				return nil, skipf("the layers are more than inspect.max_artifact_bytes (%d)", i.o.Config.MaxArtifactBytes)
			}
			return rc, nil
		}})
	}
	return inspect.Image(ctx, opt, layers)
}
