package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"

	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/replication"
)

// replicationResponseHeaderTimeout bounds how long a target waits for its
// source to start answering; bodies are bounded by the request context.
const replicationResponseHeaderTimeout = time.Minute

// mountReplication mounts the source side of replication (ADR 0045): the
// change feed, as a built-in endpoint, and blobs, which may be large and
// so get no write deadline. Both need the replicate scope. Unless
// replication.source is set neither is mounted (404), so no credential
// can turn the feed on.
func (s *Server) mountReplication(mux *http.ServeMux) {
	if !s.cfg.Replication.Source {
		return
	}
	s.sourceMetrics = replication.NewSourceMetrics(s.registry)
	s.tombstones = s.tombstonePruner()
	src := &replication.Source{Store: s.meta, Blobs: s.blobs, Auth: s.authn, Logger: s.log, Metrics: s.sourceMetrics, Signer: s.feedSigner,
		AcceptAccess: s.cfg.Replication.AcceptAccess, AccessResolution: s.cfg.Access.Resolution.Std(),
		Repository: func(name string) (config.Repository, bool) {
			route := s.router.snapshot()[name]
			if route == nil {
				return config.Repository{}, false
			}
			return route.repo, true
		}}
	if s.cfg.Replication.ServeConfig {
		src.Config, src.Takes = s.meta, s.cfg.Replication.Config
	}
	s.notifier = replication.NewNotifier(replication.NotifierOptions{Targets: s.cfg.Replication.Notify, Store: s.meta, Logger: s.log,
		Metrics: s.sourceMetrics, Getenv: os.Getenv, ReadFile: os.ReadFile,
		InstallID: func(ctx context.Context) (string, error) {
			st, err := s.meta.GCState(ctx)
			return st.InstallID, err
		}})
	src.Mount(func(pattern string, h http.Handler) {
		h = s.authn.Uncounted(h)
		if pattern == replication.BlobRoute {
			s.endpoints = append(s.endpoints, pattern)
			mux.Handle(pattern, s.metrics.InstrumentHTTP("", h))
			return
		}
		s.endpoint(mux, pattern, h)
	})
}

// mountNotify mounts the target side of change notifications (ADR 0143):
// only when a replicated repository has a notify secret. The route takes
// no token; the signature is its credential.
func (s *Server) mountNotify(mux *http.ServeMux) {
	rc := &replication.Receiver{Pullers: s.pullers, Store: s.meta, Logger: s.log, Metrics: s.replMetrics}
	if rc.Enabled() {
		s.endpoint(mux, replication.NotifyRoute, rc)
	}
}

// notifyChanged wraps a hosted repository's handler on a source that
// tells targets of its changes (ADR 0143): a request that may have
// written is followed by a look at the feed's position. A read costs
// nothing, and a write that changed nothing costs the look alone.
func (s *Server) notifyChanged(repo string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			s.notifier.Changed(repo)
		}
	})
}

// replicationAPI is the API's view of replication (api.Replication).
type replicationAPI struct{ s *Server }

// Status implements api.Replication from the stored states, which every
// replica's rounds write.
func (a replicationAPI) Status(ctx context.Context, now time.Time) (api.ReplicationStatus, error) {
	var out api.ReplicationStatus
	for _, p := range a.s.pullers {
		rp := p.Config()
		t := api.ReplicationTarget{Repository: p.Repo(), SourceURL: rp.SourceURL, SourceRepo: rp.Source(p.Repo()),
			Notified: rp.Notified(), IntervalSeconds: p.Interval().Seconds()}
		st, err := a.s.meta.GetReplicationState(ctx, p.Repo())
		switch {
		case errors.Is(err, meta.ErrNotFound):
		case err != nil:
			return out, err
		default:
			t.Started, t.Cursor, t.SourceHead = st.Started(), st.Cursor, st.SourceHead
			t.LastSuccess, t.Failing, t.LastError = st.LastSuccess, st.LastError != "", st.LastError
			since, behind, known := st.Lag(now)
			t.Behind = behind
			if known {
				secs := since.Seconds()
				t.CaughtUpAt, t.LagSeconds = st.CaughtUpAt, &secs
			}
		}
		out.Targets = append(out.Targets, t)
	}
	for _, n := range a.s.cfg.Replication.Notify {
		out.Notify = append(out.Notify, api.ReplicationNotified{Name: n.Name, Repositories: slices.Clone(n.Repositories)})
	}
	return out, nil
}

// Push implements api.Replication.
func (a replicationAPI) Push(ctx context.Context, repos []string, wait time.Duration) ([]api.ReplicationPush, error) {
	res, err := a.s.notifier.NotifyNow(ctx, repos, wait)
	if errors.Is(err, replication.ErrNotNotified) {
		return nil, fmt.Errorf("%w: %w", api.ErrNoReplicationTarget, err)
	}
	if err != nil {
		return nil, err
	}
	out := make([]api.ReplicationPush, 0, len(res))
	for _, r := range res {
		p := api.ReplicationPush{Target: r.Target, Repository: r.Repository, Head: r.Head, Caught: r.Caught(), Error: r.Error,
			Repositories: make([]api.ReplicationPushedRepo, 0, len(r.Repositories))}
		for _, t := range r.Repositories {
			p.Repositories = append(p.Repositories, api.ReplicationPushedRepo{Repository: t.Repository, Cursor: t.Cursor, State: t.State})
		}
		out = append(out, p)
	}
	return out, nil
}

// newFeedSigner returns the signer of the source's feed pages (ADR
// 0058) from the variables replication.signing_key_envs names, or nil
// when it names none. A variable that holds no key is an error: a source
// asked to sign never serves an unsigned feed for want of a key.
func (s *Server) newFeedSigner() (*replication.Signer, error) {
	signer, err := replication.SignerFromEnv(s.cfg.Replication.SigningKeyEnvs, os.Getenv)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if signer != nil {
		s.log.Info("replication: signing feed pages", "key_ids", signer.KeyIDs())
	}
	return signer, nil
}

// tombstonePruner returns the source's tombstone pruner (ADR 0045 section
// 4), or nil unless the installation is a source with
// replication.tombstone_retention set.
func (s *Server) tombstonePruner() *replication.Pruner {
	d := s.cfg.Replication.TombstoneRetention.Std()
	if !s.cfg.Replication.Source || d <= 0 {
		return nil
	}
	return &replication.Pruner{Store: s.meta, Retention: d, Logger: s.log, Metrics: s.sourceMetrics, Jobs: s.jobRuns}
}

// newPullers builds the target side of every replicated repository in the
// file. Their pages are written by applier, or, when nil, by the node's
// own pageApplier: bundle import's apply path.
func (s *Server) newPullers(applier replication.Applier, client *http.Client) ([]*replication.Puller, error) {
	var out []*replication.Puller
	var m *replication.Metrics
	if applier == nil {
		applier = pageApplier{s}
	}
	for _, r := range s.cfg.Repositories {
		if r.Replication == nil {
			continue
		}
		if m == nil {
			m = replication.NewMetrics(s.registry)
			s.replMetrics = m
		}
		p, err := replication.NewPuller(replication.PullerOptions{Repo: r, Store: s.meta, Blobs: s.blobs, Applier: applier,
			Client: client, Metrics: m, Logger: s.log, PinTTL: s.cfg.GC.PinTTL.Std(), Jobs: s.jobRuns})
		if err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		out = append(out, p)
	}
	return out, nil
}

// newConfigPuller returns what takes over the runtime configuration of
// another installation (ADR 0125), or nil without replication.config.
func (s *Server) newConfigPuller(client *http.Client) (*replication.ConfigPuller, error) {
	if s.cfg.Replication.Config == nil {
		return nil, nil //nolint:nilnil // Not configured: nothing to run.
	}
	p, err := replication.NewConfigPuller(replication.ConfigPullerOptions{Config: s.cfg.Replication.Config, Store: s.meta, Applier: s.admin,
		Client: client, Metrics: replication.NewConfigMetrics(s.registry), Logger: s.log})
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	return p, nil
}

// pageApplier is a node's replication.Applier (ADR 0045 section 7):
// bundle import's apply path (bundle.ApplyPage) over the node's stores
// and configuration, judged by its policy engines and quotas, audited to
// its audit log. The puller keeps and retries what it refuses.
type pageApplier struct{ s *Server }

// Apply implements replication.Applier.
func (a pageApplier) Apply(ctx context.Context, b replication.Batch) (replication.ApplyReport, error) {
	s := a.s
	return PageApplier(bundle.PageOptions{Store: s.meta, Blobs: s.blobs, Config: s.cfg,
		Engines: bundle.PolicyEngines(s.meta, s.policyFacts(), s.sbomLicences), Audit: s.audit, Logger: s.log}).Apply(ctx, b)
}

// PageApplier returns the replication.Applier that writes pages with
// bundle import's apply path (bundle.ApplyPage) over o: a node's own, and
// that of `stowhouse replication reseed`, which runs outside a node.
func PageApplier(o bundle.PageOptions) replication.Applier { return bundleApplier{o} }

// ReplicationClient returns the HTTP client a puller outside a node
// sends its requests with: a node's own, with its response header
// timeout.
func ReplicationClient() *http.Client { return replicationClient(nil) }

type bundleApplier struct{ o bundle.PageOptions }

// Apply implements replication.Applier.
func (a bundleApplier) Apply(ctx context.Context, b replication.Batch) (replication.ApplyReport, error) {
	rep, err := bundle.ApplyPage(ctx, a.o,
		bundle.Page{Repo: b.Repo, Lines: b.Lines, Pins: b.Pins, Actor: b.Actor, SkipPublishPolicy: b.SkipPublishPolicy,
			Retried: b.Retried})
	if err != nil {
		return replication.ApplyReport{}, err
	}
	return replication.ApplyReport{Refused: refusals(rep.Refusals), Kept: refusals(rep.Kept)}, nil
}

// refusals maps a page's refused puts to the puller's refusals, one to
// one, with the stage and rule that refused each in its reason.
func refusals(issues []bundle.Issue) []replication.Refusal {
	var out []replication.Refusal
	for _, i := range issues {
		out = append(out, replication.Refusal{Kind: i.Kind, Key: i.Key, Reason: i.RefusalReason()})
	}
	return out
}

// replicationClient returns the client pullers send requests with: o's,
// or one of their own with a response header timeout.
func replicationClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	t, _ := http.DefaultTransport.(*http.Transport)
	t = t.Clone()
	t.ResponseHeaderTimeout = replicationResponseHeaderTimeout
	return &http.Client{Transport: t}
}
