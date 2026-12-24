package replication

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// The runtime configuration of a source (ADR 0125): its runtime rules and
// repositories, whole, as the record lines a bundle has. There is no cursor
// and nothing is recorded for it: what a snapshot does not list, the source
// does not have.

const (
	// ConfigRoute is the source's runtime configuration. It needs the
	// replicate scope on every repository.
	ConfigRoute = "GET " + configPath
	configPath  = api.Prefix + "replication/config"

	// HeaderGeneration is the generation of the snapshot, which grows with
	// every change of the source's runtime configuration.
	HeaderGeneration = "Stowhouse-Config-Generation"
	// HeaderRecords is how many records the snapshot has, so that a target
	// never takes a cut one for a shorter configuration.
	HeaderRecords = "Stowhouse-Config-Records"

	// configContext is signContext of a snapshot's signature: a feed page
	// is never read as a snapshot, or the reverse.
	configContext = "stowhouse-config-snapshot-v1\n"
	// configWriter stands for the people who made the source's objects:
	// their names stay there.
	configWriter = "source"
)

// maxConfigBody bounds a snapshot, on both sides; a variable for the tests.
var maxConfigBody = 32 << 20

// ErrConfigRolledBack is wrapped by the error of a round whose snapshot is
// older than one the target has read: an earlier answer sent again, or a
// source restored from a backup.
var ErrConfigRolledBack = errors.New("replication: the source's configuration is older than what this installation has read of it")

// ReasonRolledBack is the metric reason of such a round.
const ReasonRolledBack = "rolled_back"

// ConfigStore is what ConfigRoute reads.
type ConfigStore interface {
	RuntimeSnapshot(ctx context.Context) (meta.RuntimeState, error)
	GCState(ctx context.Context) (meta.GCState, error)
}

// ConfigStatement is what a source signs about one snapshot.
type ConfigStatement struct {
	V          int    `json:"v"`
	InstallID  string `json:"install_id"`
	Nonce      string `json:"nonce"`
	Generation int64  `json:"generation"`
	Records    int    `json:"records"`
	BodySHA256 string `json:"body_sha256"`
}

// serveConfig answers ConfigRoute. The answer is the same for every
// credential that may have it: one filtered by what a credential may see
// would read as deletes.
func (s *Source) serveConfig(w http.ResponseWriter, r *http.Request) {
	id, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if s.Auth != nil {
		if err := s.Auth.Authorize(id, config.WildcardRepositories, auth.ActionReplicate, ""); err != nil {
			s.Auth.Deny(w, r, config.WildcardRepositories, err)
			return
		}
	}
	nonce, msg := nonceArg(r)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	fail := func(err error) {
		s.Logger.ErrorContext(r.Context(), "replication: runtime configuration", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
	}
	gc, err := s.Config.GCState(r.Context())
	if err != nil {
		fail(err)
		return
	}
	state, err := s.Config.RuntimeSnapshot(r.Context())
	if err != nil {
		fail(err)
		return
	}
	body, n, err := s.renderConfig(state)
	if err != nil {
		fail(err)
		return
	}
	h := w.Header()
	if s.Signer != nil {
		sum := sha256.Sum256(body)
		v, err := s.Signer.sign(configContext, ConfigStatement{V: StatementVersion, InstallID: gc.InstallID, Nonce: nonce,
			Generation: state.Generation, Records: n, BodySHA256: hex.EncodeToString(sum[:])})
		if err != nil {
			fail(err)
			return
		}
		h.Set(HeaderSignature, v)
	}
	h.Set("Content-Type", ContentTypeFeed)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set(HeaderInstallID, gc.InstallID)
	h.Set(HeaderGeneration, strconv.FormatInt(state.Generation, 10))
	h.Set(HeaderRecords, strconv.Itoa(n))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// renderConfig returns the record lines of state, rules first. What this
// installation has from a source of its own is left out: two that follow
// each other would otherwise keep alive what neither has any more.
func (s *Source) renderConfig(state meta.RuntimeState) (body []byte, records int, err error) {
	var buf bytes.Buffer
	add := func(rec record.Record) error {
		line, err := record.Encode(rec)
		if err != nil {
			return err
		}
		records++
		buf.Write(line)
		if buf.Len() > maxConfigBody {
			return fmt.Errorf("replication: the runtime configuration is larger than %d bytes", maxConfigBody)
		}
		return nil
	}
	for _, r := range state.Rules {
		if r.Replicated && s.Takes.FollowsRule(r.Name) {
			continue
		}
		r.CreatedBy, r.UpdatedBy = configWriter, configWriter
		if err := add(record.FromRuntimeRule(r)); err != nil {
			return nil, 0, err
		}
	}
	for _, r := range state.Repositories {
		if r.Replicated && s.Takes.FollowsRepository(r.Name) {
			continue
		}
		r.CreatedBy, r.UpdatedBy = configWriter, configWriter
		if err := add(record.FromRuntimeRepository(r)); err != nil {
			return nil, 0, err
		}
	}
	return buf.Bytes(), records, nil
}

// ConfigApplier writes a source's configuration; *admin.Service is one.
type ConfigApplier interface {
	ApplyReplicated(ctx context.Context, actor string, src admin.ReplicatedConfig) (admin.ReplicatedReport, error)
	AuditReplicationRefusal(ctx context.Context, actor string, r meta.ConfigRefusal)
}

// ConfigPullerOptions configures a ConfigPuller. Client, Logger,
// IdleTimeout, Now, Getenv and ReadFile are as PullerOptions'.
type ConfigPullerOptions struct {
	// Config is replication.config. Required, as are Store and Applier.
	Config *config.RuntimeReplication
	Store  interface {
		meta.ConfigReplication
		meta.Locker
	}
	Applier     ConfigApplier
	Client      *http.Client
	Metrics     *ConfigMetrics
	Logger      *slog.Logger
	IdleTimeout time.Duration
	Now         func() time.Time
	Getenv      func(string) string
	ReadFile    func(string) ([]byte, error)
}

// ConfigPuller is the target side: it reads the source's whole runtime
// configuration every interval and hands it to the Applier.
type ConfigPuller struct {
	o        ConfigPullerOptions
	client   sourceClient
	verifier *Verifier // nil without trusted_keys
}

// NewConfigPuller returns the ConfigPuller of o.
func NewConfigPuller(o ConfigPullerOptions) (*ConfigPuller, error) {
	if o.Config == nil || o.Store == nil || o.Applier == nil {
		return nil, errors.New("replication: a configuration puller needs a configuration, a store and an applier")
	}
	if o.Client == nil {
		o.Client = http.DefaultClient
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = DefaultIdleTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.ReadFile == nil {
		o.ReadFile = os.ReadFile
	}
	verifier, err := LoadVerifier(o.Config.TrustedKeys, o.ReadFile)
	if err != nil {
		return nil, fmt.Errorf("replication.config: %w", err)
	}
	return &ConfigPuller{o: o, verifier: verifier, client: sourceClient{url: o.Config.SourceURL, tokenFile: o.Config.TokenFile, tokenEnv: o.Config.TokenEnv,
		client: o.Client, getenv: o.Getenv, readFile: o.ReadFile, idleTimeout: o.IdleTimeout}}, nil
}

// Run runs a round every interval until ctx ends.
func (p *ConfigPuller) Run(ctx context.Context) {
	for {
		if err := p.Round(ctx); err != nil && ctx.Err() == nil {
			p.o.Logger.ErrorContext(ctx, "replication: configuration round failed", "source", p.o.Config.SourceURL, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(p.o.Config.Interval.Std()):
		}
	}
}

// Round takes the lock and, when it gets it, makes the configuration here
// what the source has now.
func (p *ConfigPuller) Round(ctx context.Context) error {
	ctx, unlock, ok, err := meta.TryLockContext(ctx, p.o.Store, meta.LockConfigReplication)
	if err != nil || !ok {
		return err
	}
	defer unlock()
	st, err := p.o.Store.GetConfigReplicationState(ctx)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		p.o.Metrics.failed(ReasonState)
		return err
	}
	st.SourceURL = p.o.Config.SourceURL
	reason, err := p.round(ctx, &st)
	st.UpdatedAt, st.LastError = p.o.Now(), ""
	if err != nil {
		p.o.Metrics.failed(reason)
		st.LastError = truncate(err.Error(), 4096)
	}
	if perr := p.o.Store.PutConfigReplicationState(ctx, st); perr != nil {
		if err == nil {
			p.o.Metrics.failed(ReasonState)
		}
		return errors.Join(err, perr)
	}
	if err == nil {
		p.o.Metrics.succeeded(st)
	}
	return err
}

// round is Round's work on st, with the metric reason of an error.
func (p *ConfigPuller) round(ctx context.Context, st *meta.ConfigReplicationState) (reason string, err error) {
	snap, reason, err := p.fetch(ctx)
	if err != nil {
		return reason, err
	}
	const reset = "if that is meant, delete the row of the table config_replication to start from this source as it is (docs/operations.md, Taking over the runtime configuration)"
	switch {
	case st.SourceInstallID != "" && snap.installID != st.SourceInstallID:
		return ReasonSourceChanged, fmt.Errorf("%w: %s answers as installation %s, what is here is from %s; %s",
			ErrSourceChanged, p.o.Config.SourceURL, snap.installID, st.SourceInstallID, reset)
	case snap.generation < st.Generation:
		return ReasonRolledBack, fmt.Errorf("%w: generation %d after %d; %s", ErrConfigRolledBack, snap.generation, st.Generation, reset)
	}
	// Stored whatever becomes of the round: part of the snapshot may be
	// written when it fails, and an older one must not follow it.
	st.SourceInstallID, st.Generation = snap.installID, snap.generation
	actor := "replication:config:" + p.o.Config.SourceURL
	rep, err := p.o.Applier.ApplyReplicated(ctx, actor, snap.config)
	for _, c := range rep.Changes {
		p.o.Metrics.changed(c.Kind, c.Action)
	}
	if err != nil {
		return ReasonApply, err
	}
	known := map[string]meta.ConfigRefusal{}
	for _, r := range st.Refusals {
		known[r.Kind+"/"+r.Name] = r
	}
	for i, r := range rep.Refused {
		old, ok := known[r.Kind+"/"+r.Name]
		if ok && old.Reason == r.Reason {
			rep.Refused[i].Since = old.Since
		}
		if !ok || old.Reason != r.Reason || old.Message != r.Message {
			p.o.Logger.WarnContext(ctx, "replication: the source's object is not taken over", "kind", r.Kind, "name", r.Name, "reason", r.Reason, "message", r.Message)
			p.o.Applier.AuditReplicationRefusal(ctx, actor, r)
		}
	}
	st.Refusals, st.LastSuccess = rep.Refused, p.o.Now()
	return "", nil
}

// configSnapshot is a snapshot read whole and checked.
type configSnapshot struct {
	installID  string
	generation int64
	config     admin.ReplicatedConfig
}

func (p *ConfigPuller) fetch(ctx context.Context) (*configSnapshot, string, error) {
	q, nonce := url.Values{}, ""
	if p.verifier != nil {
		nonce = newNonce()
		q.Set(ParamNonce, nonce)
	}
	resp, err := p.client.get(ctx, configPath, q)
	if isNotFound(err) {
		return nil, ReasonFetch, fmt.Errorf("the source does not serve its configuration (replication.serve_config, or a release without it): %w", err)
	}
	if err != nil {
		return nil, ReasonFetch, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxConfigBody)+1))
	if err != nil {
		return nil, ReasonFetch, fmt.Errorf("replication: reading the source's configuration: %w", err)
	}
	if len(body) > maxConfigBody {
		return nil, ReasonDecode, fmt.Errorf("replication: the source's configuration is larger than %d bytes", maxConfigBody)
	}
	snap := &configSnapshot{installID: resp.Header.Get(HeaderInstallID)}
	var gerr, rerr error
	snap.generation, gerr = strconv.ParseInt(resp.Header.Get(HeaderGeneration), 10, 64)
	records, rerr := strconv.Atoi(resp.Header.Get(HeaderRecords))
	if p.verifier != nil {
		st, err := p.verifier.openConfig(resp.Header.Get(HeaderSignature), nonce, body)
		if err != nil {
			return nil, ReasonSignature, err
		}
		// Nothing a relay could have changed is read.
		snap.installID, snap.generation, records, gerr, rerr = st.InstallID, st.Generation, st.Records, nil, nil
	}
	if snap.installID == "" || !utf8.ValidString(snap.installID) || gerr != nil || rerr != nil || snap.generation < 0 {
		return nil, ReasonFetch, fmt.Errorf("replication: GET %s: the answer has no install id, or a bad generation or number of records", configPath)
	}
	if err := snap.decode(body, records); err != nil {
		return nil, ReasonDecode, err
	}
	return snap, "", nil
}

// openConfig checks that a trusted key signed body as the answer to the
// request with nonce.
func (v *Verifier) openConfig(header, nonce string, body []byte) (ConfigStatement, error) {
	raw, keyID, err := v.open(configContext, header)
	if err != nil {
		return ConfigStatement{}, err
	}
	var st ConfigStatement
	if err := decodeStrict(raw, &st); err != nil {
		return ConfigStatement{}, fmt.Errorf("%w: statement: %w", ErrSignature, err)
	}
	if err := checkStatement(st.V, st.BodySHA256); err != nil {
		return ConfigStatement{}, err
	}
	sum := sha256.Sum256(body)
	switch {
	case st.Nonce != nonce:
		return ConfigStatement{}, fmt.Errorf("%w: the configuration is the answer to another request (key %s): an earlier answer was sent again", ErrSignature, keyID)
	case hex.EncodeToString(sum[:]) != st.BodySHA256:
		return ConfigStatement{}, fmt.Errorf("%w: the configuration is not what the source signed (key %s): it was changed on the way", ErrSignature, keyID)
	}
	return st, nil
}

// decode reads the records of body, all of them or none: a line this
// release cannot read, and so perhaps cannot judge, refuses the snapshot.
func (c *configSnapshot) decode(body []byte, records int) error {
	br := bufio.NewReader(bytes.NewReader(body))
	seen := map[string]bool{}
	for n := 1; ; n++ {
		line, err := readLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("replication: configuration, line %d: %w", n, err)
		}
		l, err := record.Decode(line, record.OpPut)
		if err != nil {
			return fmt.Errorf("replication: configuration, line %d: %w; a source on a newer release needs this one upgraded first", n, err)
		}
		key := l.Kind + "/" + strings.Join(l.Rec.Key(), "/")
		if seen[key] {
			return fmt.Errorf("replication: configuration, line %d: %w: a second %s", n, record.ErrInvalid, key)
		}
		seen[key] = true
		switch r := l.Rec.(type) {
		case *record.RuntimeRule:
			c.config.Rules = append(c.config.Rules, admin.ReplicatedObject{Name: r.Name, Spec: r.Spec})
		case *record.RuntimeRepository:
			c.config.Repositories = append(c.config.Repositories, admin.ReplicatedObject{Name: r.Name, Spec: r.Spec})
		default:
			return fmt.Errorf("replication: configuration, line %d: %w: a %s is no part of it", n, record.ErrInvalid, l.Kind)
		}
	}
	if len(seen) != records {
		return fmt.Errorf("replication: the source's configuration has %d records, the source says %d", len(seen), records)
	}
	return nil
}

// ConfigMetrics are the target side's metrics. A nil *ConfigMetrics
// records nothing.
type ConfigMetrics struct {
	lastSuccess *metrics.GaugeVec
	errors      *metrics.CounterVec
	changes     *metrics.CounterVec
	refused     *metrics.GaugeVec
}

// NewConfigMetrics registers the metrics in r.
func NewConfigMetrics(r *metrics.Registry) *ConfigMetrics {
	m := &ConfigMetrics{
		lastSuccess: r.NewGaugeVec("stowhouse_replication_config_last_success_timestamp_seconds",
			"Unix time of the last round that took over the source's runtime configuration."),
		errors: r.NewCounterVec("stowhouse_replication_config_errors_total",
			"Failed rounds of taking over the source's runtime configuration, by reason.", "reason"),
		changes: r.NewCounterVec("stowhouse_replication_config_changes_total",
			"Runtime rules and repositories written from the source, by kind and action.", "kind", "action"),
		refused: r.NewGaugeVec("stowhouse_replication_config_refused",
			"Runtime rules and repositories of the source not taken over, as of the last round, by reason.", "reason"),
	}
	for _, reason := range admin.RefusalReasons {
		m.refused.With(reason).Set(0)
	}
	return m
}

func (m *ConfigMetrics) failed(reason string) {
	if m != nil {
		m.errors.With(reason).Inc()
	}
}

func (m *ConfigMetrics) changed(kind, action string) {
	if m != nil {
		m.changes.With(kind, action).Inc()
	}
}

func (m *ConfigMetrics) succeeded(st meta.ConfigReplicationState) {
	if m == nil {
		return
	}
	m.lastSuccess.With().Set(float64(st.LastSuccess.UnixNano()) / 1e9)
	n := map[string]int{}
	for _, r := range st.Refusals {
		n[r.Reason]++
	}
	for _, reason := range admin.RefusalReasons {
		m.refused.With(reason).Set(float64(n[reason]))
	}
}
