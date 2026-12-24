package sigstore

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/stowhouse/stowhouse/internal/config"
)

// publicGoodJSON is the sigstore public-good trusted root, fetched through
// TUF and committed by `make sigstore-trusted-root` at release time, so an
// install verifies public-good signatures with no network access.
//
//go:embed trusted_root.json
var publicGoodJSON []byte

// PublicGoodJSON returns the embedded public-good trusted_root.json.
func PublicGoodJSON() []byte { return append([]byte(nil), publicGoodJSON...) }

// TrustedRootTarget is the TUF target name of a sigstore trusted root.
const TrustedRootTarget = "trusted_root.json"

// TrustedRoot is a parsed sigstore trusted root: the certificate
// authorities, transparency logs, CT logs and timestamp authorities a
// signature may chain to.
type TrustedRoot struct {
	// ID is "sha256:" and the lowercase hex SHA-256 of the root's JSON
	// as loaded. Verification results record it, so any change to the
	// root, however small, re-verifies.
	ID       string
	material *root.TrustedRoot
}

// ParseTrustedRoot parses a trusted_root.json.
func ParseTrustedRoot(data []byte) (*TrustedRoot, error) {
	tr, err := root.NewTrustedRootFromJSON(data)
	if err != nil {
		return nil, fmt.Errorf("sigstore: trusted root: %w", err)
	}
	sum := sha256.Sum256(data)
	return &TrustedRoot{ID: "sha256:" + hex.EncodeToString(sum[:]), material: tr}, nil
}

// Current returns t, so that a fixed root is a RootSource.
func (t *TrustedRoot) Current() *TrustedRoot { return t }

// HasCTLogs reports whether t names a CT log, so keyless verification
// requires an SCT.
func (t *TrustedRoot) HasCTLogs() bool { return len(t.material.CTLogs()) > 0 }

// HasRekorLogs reports whether t names a Rekor log, so keyless verification
// requires a transparency log entry.
func (t *TrustedRoot) HasRekorLogs() bool { return len(t.material.RekorLogs()) > 0 }

// RootSource gives the trusted root to verify against now.
type RootSource interface {
	Current() *TrustedRoot
}

// Roots is the trusted root a node verifies against: the configured file or
// the embedded public-good snapshot, replaced by the TUF repository's root
// at startup and every refresh interval when tuf_refresh is on. It is safe
// for concurrent use.
type Roots struct {
	cur      atomic.Pointer[TrustedRoot]
	tuf      *TUFClient
	tufURL   string
	interval time.Duration
	log      *slog.Logger
	// refreshMu serialises refreshes: each checks the new root against the
	// current one and commits the TUF state only when it is accepted.
	refreshMu sync.Mutex
}

// Load builds the Roots cfg describes. A trusted_root_file or tuf_root_file
// that cannot be read or parsed is an error. With tuf_refresh on, a failed
// first fetch is logged and the file or embedded root serves until a
// refresh succeeds: an unreachable TUF mirror must not stop a node whose
// operator already gave it a root.
func Load(cfg config.Sigstore, log *slog.Logger) (*Roots, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	data, source := publicGoodJSON, "embedded public-good snapshot"
	if cfg.TrustedRootFile != "" {
		b, err := os.ReadFile(cfg.TrustedRootFile)
		if err != nil {
			return nil, fmt.Errorf("sigstore: trusted_root_file: %w", err)
		}
		data, source = b, cfg.TrustedRootFile
	}
	tr, err := ParseTrustedRoot(data)
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, source)
	}
	r := &Roots{log: log}
	r.cur.Store(tr)
	if cfg.TUFRefresh {
		o := TUFOptions{URL: cfg.TUFURL}
		if cfg.TUFRootFile != "" {
			if o.Root, err = os.ReadFile(cfg.TUFRootFile); err != nil {
				return nil, fmt.Errorf("sigstore: tuf_root_file: %w", err)
			}
		}
		r.tuf, r.tufURL, r.interval = NewTUFClient(o), o.URL, cfg.TUFRefreshInterval.Std()
		if err := r.refresh(); err != nil {
			log.Warn("sigstore: TUF refresh failed; verifying against the configured trusted root until it succeeds",
				slog.String("tuf_url", o.URL), slog.String("trusted_root", tr.ID), slog.Any("error", err))
		}
	}
	cur := r.Current()
	log.Info("sigstore: trusted root loaded", slog.String("source", source), slog.String("trusted_root", cur.ID),
		slog.Bool("tuf_refresh", cfg.TUFRefresh))
	warnWeak(log, cur)
	return r, nil
}

// warnWeak logs that keyless verification skips SCT or transparency log
// checks under t, which names no CT log or no Rekor log.
func warnWeak(log *slog.Logger, t *TrustedRoot) {
	if !t.HasCTLogs() {
		log.Warn("sigstore: the trusted root names no CT log; keyless signatures are accepted without an SCT",
			slog.String("trusted_root", t.ID))
	}
	if !t.HasRekorLogs() {
		log.Warn("sigstore: the trusted root names no Rekor log; keyless signatures are accepted without a transparency log entry",
			slog.String("trusted_root", t.ID))
	}
}

// Current implements RootSource.
func (r *Roots) Current() *TrustedRoot { return r.cur.Load() }

// refresh fetches the TUF repository's root and makes it current, unless
// it would weaken verification: a root that names no CT log, or no Rekor
// log, where the current one does, is refused, as TUF metadata older than
// what the client trusts already is (TUFClient).
func (r *Roots) refresh() error {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	f, err := r.tuf.fetch()
	if err != nil {
		return err
	}
	tr, err := ParseTrustedRoot(f.trustedRoot)
	if err != nil {
		return fmt.Errorf("sigstore: tuf %s: %w", r.tufURL, err)
	}
	old := r.Current()
	switch {
	case old.HasCTLogs() && !tr.HasCTLogs():
		return fmt.Errorf("sigstore: tuf %s: refusing trusted root %s: it drops every CT log of %s", r.tufURL, tr.ID, old.ID)
	case old.HasRekorLogs() && !tr.HasRekorLogs():
		return fmt.Errorf("sigstore: tuf %s: refusing trusted root %s: it drops every Rekor log of %s", r.tufURL, tr.ID, old.ID)
	}
	r.tuf.commit(f)
	if r.cur.Swap(tr).ID != tr.ID {
		r.log.Info("sigstore: trusted root updated from TUF", slog.String("from", old.ID), slog.String("to", tr.ID))
	}
	return nil
}

// Run refreshes the root from TUF every interval until ctx is done. It
// returns at once when tuf_refresh is off. A failed or refused refresh
// keeps the current root and is logged as an error.
func (r *Roots) Run(ctx context.Context) {
	if r.tuf == nil {
		return
	}
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.refresh(); err != nil {
				r.log.Error("sigstore: TUF refresh failed or was refused; keeping the current trusted root",
					slog.String("tuf_url", r.tufURL), slog.String("trusted_root", r.Current().ID), slog.Any("error", err))
			}
		}
	}
}
