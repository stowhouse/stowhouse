package policy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/version"
)

// minAge refuses versions published less than min ago, or, for
// EvaluateUpload, files uploaded less than min ago. For a version whose
// facts are CountFromFirstSeen it counts from the later of the publish
// time and the time repo first saw the version, recording that time the
// first time it asks (ADR 0011 as amended). A refusal is valid until the
// version reaches the minimum age; an allow is permanent.
type minAge struct {
	min  time.Duration
	repo string
	seen meta.FirstSeen
}

func (r minAge) Evaluate(ctx context.Context, in *Input) (Outcome, error) {
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("version facts: %w", err)
	}
	what := "published"
	if in.File != "" {
		what = "file " + in.File + " uploaded"
	}
	pub := info.Published.UTC()
	if info.CountFromFirstSeen && in.File == "" {
		first := r.seen.FirstSeen
		if inquiry.Active(ctx) {
			// Asking about a version does not start its clock.
			first = r.seen.PeekFirstSeen
		}
		seen := in.facts.seen
		if seen.IsZero() {
			if seen, err = first(ctx, r.repo, in.Coordinates, in.Now); err != nil {
				return Outcome{}, fmt.Errorf("first-seen time: %w", err)
			}
		}
		if seen = seen.UTC(); info.Published.IsZero() || seen.After(pub) {
			what = "first seen"
			if !info.Published.IsZero() {
				what = fmt.Sprintf("published %s upstream, first seen", pub.Format(time.RFC3339))
			}
			pub = seen
		}
	} else if info.Published.IsZero() {
		if in.File != "" {
			return Outcome{}, fmt.Errorf("%w for file %s of %s", ErrNoPublishTime, in.File, in.Coordinates)
		}
		return Outcome{}, fmt.Errorf("%w for %s", ErrNoPublishTime, in.Coordinates)
	}
	ready := pub.Add(r.min)
	if !in.Now.Before(ready) {
		return Outcome{
			Verdict: Allow,
			Reason:  fmt.Sprintf("%s %s, at least the minimum age %s", what, pub.Format(time.RFC3339), formatDuration(r.min)),
		}, nil
	}
	age := in.Now.Sub(pub)
	return Outcome{
		Verdict: Deny,
		Reason: fmt.Sprintf("%s %s, %s ago, under the minimum age %s; allowed from %s",
			what, pub.Format(time.RFC3339), formatDuration(age), formatDuration(r.min), ready.Format(time.RFC3339)),
		ValidUntil: ready,
	}, nil
}

func (minAge) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

// formatDuration writes d as days, hours, minutes and seconds ("7d",
// "1d2h3m", "45s", "-2h" for a publish time in the future), to the second.
func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d == 0 {
		return "0s"
	}
	var b strings.Builder
	if d < 0 {
		b.WriteByte('-')
		d = -d
	}
	for _, u := range []struct {
		unit time.Duration
		name string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if n := d / u.unit; n > 0 {
			b.WriteString(strconv.FormatInt(int64(n), 10) + u.name)
			d -= n * u.unit
		}
	}
	return b.String()
}

// osvMalicious refuses versions an OSV malicious-package advisory covers.
type osvMalicious struct {
	store meta.Malicious
	feeds *feedCache
}

func (r *osvMalicious) Evaluate(ctx context.Context, in *Input) (Outcome, error) {
	eco := config.OSVEcosystem(in.Coordinates.Ecosystem)
	if eco == "" {
		return Outcome{}, fmt.Errorf("%w: OSV has no ecosystem for %q", osv.ErrUnsupported, in.Coordinates.Ecosystem)
	}
	st, err := r.feeds.get(ctx, eco)
	if err != nil {
		return Outcome{}, err
	}
	if st.LastSuccess.IsZero() {
		return Outcome{}, fmt.Errorf("%w: %s", ErrFeedNotSynced, eco)
	}
	recs, err := in.facts.malicious.get(ctx, r.store, st, eco, osv.NormalizeName(eco, in.Coordinates.Name))
	if err != nil {
		return Outcome{}, fmt.Errorf("look up OSV advisories: %w", err)
	}
	var hits []string
	var errs []error
	for _, rec := range recs {
		ok, err := affected(eco, rec, judgedVersions(in.Coordinates))
		switch {
		case ok:
			hit := rec.ID
			if rec.Summary != "" {
				hit += " (" + rec.Summary + ")"
			}
			hits = append(hits, hit)
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", rec.ID, err))
		}
	}
	if len(hits) > 0 {
		return Outcome{Verdict: Deny, Reason: "malicious package: " + strings.Join(hits, ", ")}, nil
	}
	if len(errs) > 0 {
		return Outcome{}, fmt.Errorf("cannot match %s against OSV advisories: %w", in.Coordinates, errors.Join(errs...))
	}
	return Outcome{
		Verdict: Allow,
		Reason:  fmt.Sprintf("no OSV malicious-package advisory (%s feed synced %s)", eco, st.LastSuccess.UTC().Format(time.RFC3339)),
	}, nil
}

// maliciousReads keeps the advisories of the packages one EvaluateMany
// judges, so that a listing of thousands of versions does not read its
// package's for each. They are kept under the feed state read before them, so
// that no version is judged by records older than the state its reason names.
// A failed read is not kept, and workers that ask at once may each read. A nil
// maliciousReads reads every time.
type maliciousReads struct {
	mu   sync.Mutex
	recs map[maliciousPackage][]meta.MaliciousRecord
}

type maliciousPackage struct {
	feed      meta.FeedState
	eco, name string
}

// get is store.MaliciousFor, asked after feed was read. The caller must not
// modify the records.
func (m *maliciousReads) get(ctx context.Context, store meta.Malicious, feed meta.FeedState, eco, name string) ([]meta.MaliciousRecord, error) {
	if m == nil {
		return store.MaliciousFor(ctx, eco, name)
	}
	k := maliciousPackage{feed, eco, name}
	m.mu.Lock()
	recs, ok := m.recs[k]
	m.mu.Unlock()
	if ok {
		return recs, nil
	}
	recs, err := store.MaliciousFor(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recs == nil {
		m.recs = map[maliciousPackage][]meta.MaliciousRecord{}
	}
	m.recs[k] = recs
	return recs, nil
}

// affected reports whether rec covers any of versions, the versions one
// artifact is judged as. An error is returned only when none is covered.
func affected(eco string, rec meta.MaliciousRecord, versions []string) (bool, error) {
	var errs []error
	for _, v := range versions {
		ok, err := osv.Affected(eco, rec.Versions, rec.Ranges, v)
		if ok {
			return true, nil
		}
		errs = append(errs, err)
	}
	return false, errors.Join(errs...)
}

// judgedVersions are the versions a rule that refuses by version compares
// c with: its own, and for a timestamped build of a Maven SNAPSHOT
// (ADR 0078) the SNAPSHOT version too, which orders before the release
// where the build's own spelling orders after it. Refusing either refuses
// the build.
func judgedVersions(c coord.Coordinates) []string {
	if s := snapshotOf(c); s != "" {
		return []string{c.Version, s}
	}
	return []string{c.Version}
}

// snapshotOf is the SNAPSHOT version that c, a timestamped build of a Maven
// SNAPSHOT, belongs to, or the version that c, a Conan recipe revision
// ("1.3.1#<revision>"), is one of; or "".
func snapshotOf(c coord.Coordinates) string {
	if c.Ecosystem == config.FormatConan {
		if v, _, ok := strings.Cut(c.Version, "#"); ok {
			return v
		}
		return ""
	}
	if c.Ecosystem != config.FormatMaven {
		return ""
	}
	s, _ := version.MavenSnapshotVersion(c.Version)
	return s
}

// StateToken changes exactly when the ecosystem's records are replaced: a
// successful download stores new validators (and a new record count), a
// 304 keeps them. A feed without validators is downloaded unconditionally
// every time, so its last success time stands in for them.
func (r *osvMalicious) StateToken(ctx context.Context, c coord.Coordinates) (string, error) {
	eco := config.OSVEcosystem(c.Ecosystem)
	if eco == "" {
		return "unsupported", nil
	}
	st, err := r.feeds.get(ctx, eco)
	if err != nil {
		return "", err
	}
	if st.LastSuccess.IsZero() {
		return "unsynced", nil
	}
	return feedToken(st), nil
}

// feedToken identifies the records of a feed that has synced.
func feedToken(st meta.FeedState) string {
	if st.ETag == "" && st.LastModified == "" {
		return fmt.Sprintf("t=%d;n=%d", st.LastSuccess.UnixMicro(), st.Records)
	}
	return fmt.Sprintf("e=%q;m=%q;n=%d", st.ETag, st.LastModified, st.Records)
}

// feedCache keeps OSV feed states read from the store for ttl, so that a
// rule does not read the feed state twice per evaluation and on every
// request. Failed reads are not kept, and what an inquiry read is kept for
// that inquiry alone.
type feedCache struct {
	// what names the feeds in errors.
	what string
	read readFeed
	ttl  time.Duration
	now  func() time.Time

	mu      sync.Mutex
	entries map[string]feedEntry
}

type feedEntry struct {
	state meta.FeedState
	at    time.Time
}

// readFeed is meta.Malicious.GetFeedState,
// meta.Vulnerabilities.GetVulnerabilityFeed or
// meta.Exploits.GetExploitFeed.
type readFeed func(ctx context.Context, ecosystem string) (meta.FeedState, error)

func newFeedCache(what string, read readFeed, ttl time.Duration, now func() time.Time) *feedCache {
	return &feedCache{what: what, read: read, ttl: ttl, now: now, entries: map[string]feedEntry{}}
}

// get returns the feed state, with a zero LastSuccess for a feed that has
// never been recorded.
func (f *feedCache) get(ctx context.Context, eco string) (meta.FeedState, error) {
	now := f.now()
	f.mu.Lock()
	e, ok := f.entries[eco]
	f.mu.Unlock()
	if ok && now.Sub(e.at) < f.ttl && !now.Before(e.at) {
		return e.state, nil
	}
	if q := inquiry.From(ctx); q != nil {
		type key struct {
			cache *feedCache
			eco   string
		}
		v, err := q.Once(key{f, eco}, func() (any, error) { return f.load(ctx, eco) })
		st, _ := v.(meta.FeedState)
		return st, err
	}
	st, err := f.load(ctx, eco)
	if err != nil {
		return st, err
	}
	f.mu.Lock()
	f.entries[eco] = feedEntry{state: st, at: now}
	f.mu.Unlock()
	return st, nil
}

func (f *feedCache) load(ctx context.Context, eco string) (meta.FeedState, error) {
	st, err := f.read(ctx, eco)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.FeedState{Ecosystem: eco}, nil
	case err != nil:
		return meta.FeedState{}, fmt.Errorf("read %s feed state for %s: %w", f.what, eco, err)
	}
	return st, nil
}
