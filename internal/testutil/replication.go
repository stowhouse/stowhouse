package testutil

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// replicationMem is the in-memory meta.Replication of Store. Postgres
// writes the change feed with triggers in every transaction; the
// in-memory store has none, so it derives the same rows when the feed is
// read: it compares every replicated key's current row (a fingerprint of
// the record the feed would carry, facts included) with the one it last
// recorded, and gives each key that changed or disappeared the next
// sequence number, in dependency order. The feed's contract (the latest
// change per key, put or delete decided by the snapshot, numbers that
// only grow) is the same; intermediate states between two reads are not
// observable through it on either store.
type replicationMem struct {
	mu sync.Mutex
	// enabled is set by EnableReplicationSource; before it nothing is
	// recorded, as the triggers record nothing.
	enabled bool
	seq     int64
	seen    map[string]string    // change id to fingerprint
	changes map[string]memChange // change id to its latest change
	// schedule is the pruner's shared schedule.
	schedule meta.PruneSchedule
	// horizons is each repository's re-seed horizon (PruneTombstones),
	// and horizonAt when it last moved.
	horizons  map[string]int64
	horizonAt map[string]time.Time
	// preHorizon is what PreHorizonSessions reports.
	preHorizon []string
	states     map[string]meta.ReplicationState
	refused    map[string][]meta.ReplicationRefusal
	// reported is how far each repository's downloads were reported to
	// its source (SetReplicationAccessReported).
	reported map[string]time.Time
	// config is the runtime configuration's state; nil when none was
	// written.
	config *meta.ConfigReplicationState
}

// memChange is a change and its repository.
type memChange struct {
	repo string
	// at is when the change was recorded.
	at time.Time
	meta.Change
}

// memRow is one replicated key's current row, as a fingerprint.
type memRow struct {
	repo, kind string
	key        []string
	fp         string
}

func changeID(repo, kind string, key []string) string {
	return repo + "\x00" + kind + "\x00" + strings.Join(key, "\x00")
}

// factsOf returns the attestations and SBOMs of a hosted version (oci
// false) or an OCI manifest (oci true), as FeedSnapshot.Facts selects
// them.
func (m *memSnapshot) factsOf(oci bool, name, version string) ([]meta.Attestation, []meta.FeedSBOM) {
	var atts []meta.Attestation
	for _, a := range m.attestations {
		c := a.Coordinates
		if c.Name == name && c.Version == version && (c.Ecosystem == "oci") == oci {
			atts = append(atts, a)
		}
	}
	var sboms []meta.FeedSBOM
	for _, sb := range m.sboms {
		c := sb.s.Coordinates
		if c.Name == name && c.Version == version && (c.Ecosystem == "oci") == oci {
			sboms = append(sboms, meta.FeedSBOM{SBOM: sb.s, Components: sb.components})
		}
	}
	return atts, sboms
}

// promotionsOf returns the promotions log rows from or to repo of a
// hosted version or an OCI manifest, as FeedSnapshot.Promotions selects
// them.
func (m *memSnapshot) promotionsOf(repo string, oci bool, name, version string) []meta.Promotion {
	var out []meta.Promotion
	for _, p := range m.promotions {
		if (p.From != repo && p.To != repo) || p.Name != name {
			continue
		}
		if oci && slices.Contains(meta.PromotedManifests(p), version) || !oci && p.Version == version {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b meta.Promotion) int { return cmp.Compare(a.ID, b.ID) })
	if len(out) > meta.MaxFeedPromotions {
		out = out[len(out)-meta.MaxFeedPromotions:]
	}
	return out
}

// rows returns every replicated key's row in m, in the order the feed's
// kinds depend on each other.
func (m *memSnapshot) rows() []memRow {
	var out []memRow
	add := func(repo, kind string, key []string, v ...any) {
		out = append(out, memRow{repo: repo, kind: kind, key: key, fp: fmt.Sprintf("%#v", v)})
	}
	for _, c := range m.claims {
		add(c.Repo, meta.ChangeHostedName, []string{c.Repo, c.Name}, c)
	}
	for _, v := range m.versions {
		var files []meta.HostedFile
		for _, f := range m.files {
			if f.Repo == v.Repo && f.Name == v.Name && f.Version == v.Version {
				files = append(files, f)
			}
		}
		atts, sboms := m.factsOf(false, v.Name, v.Version)
		add(v.Repo, meta.ChangeHostedVersion, []string{v.Repo, v.Name, v.Version}, v, files, atts, sboms,
			m.promotionsOf(v.Repo, false, v.Name, v.Version))
	}
	for _, f := range m.files {
		if f.Version == "" {
			add(f.Repo, meta.ChangeHostedFile, []string{f.Repo, f.Path}, f)
		}
	}
	for _, t := range m.distTags {
		add(t.Repo, meta.ChangeHostedDistTag, []string{t.Repo, t.Name, t.Tag}, t)
	}
	for _, l := range m.links {
		add(l.Repo, meta.ChangeOCIBlobLink, []string{l.Repo, l.Name, l.Digest.String()}, l)
	}
	for _, mm := range m.manifests {
		atts, sboms := m.factsOf(true, mm.m.Name, mm.m.Digest.String())
		add(mm.m.Repo, meta.ChangeOCIManifest, []string{mm.m.Repo, mm.m.Name, mm.m.Digest.String()}, mm.m, mm.refs, atts, sboms,
			m.promotionsOf(mm.m.Repo, true, mm.m.Name, mm.m.Digest.String()))
	}
	for _, t := range m.ociTags {
		add(t.Repo, meta.ChangeOCITag, []string{t.Repo, t.Name, t.Tag}, t)
	}
	return out
}

// syncChanges records, from snap, the changes since the last sync and
// returns the highest sequence number.
func (s *Store) syncChanges(snap *memSnapshot) int64 {
	// The store's database clock times a change, as clock_timestamp()
	// does in Postgres: the pruner's cutoff is read from the same clock
	// (SetGCClock moves both).
	now, _ := s.GCClock(context.Background())
	r := &s.repl
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enabled {
		return 0
	}
	if r.seen == nil {
		r.seen, r.changes = map[string]string{}, map[string]memChange{}
	}
	record := func(id, repo, kind string, key []string) {
		r.seq++
		r.changes[id] = memChange{repo: repo, at: now, Change: meta.Change{Seq: r.seq, Kind: kind, Key: slices.Clone(key)}}
	}
	current := map[string]bool{}
	for _, row := range snap.rows() {
		id := changeID(row.repo, row.kind, row.key)
		current[id] = true
		if fp, ok := r.seen[id]; !ok || fp != row.fp {
			r.seen[id] = row.fp
			record(id, row.repo, row.kind, row.key)
		}
	}
	// Deletes are numbered dependants first, as the store's own deletes
	// run (a claim is released only once nothing is under its name), so a
	// target that applies them in feed order, on one page or across two,
	// never meets a claim still in use.
	var gone []string
	for id := range r.seen {
		if !current[id] {
			gone = append(gone, id)
		}
	}
	slices.SortFunc(gone, func(a, b string) int {
		return cmp.Or(cmp.Compare(memDeleteRank[r.changes[a].Kind], memDeleteRank[r.changes[b].Kind]), cmp.Compare(a, b))
	})
	for _, id := range gone {
		delete(r.seen, id)
		c := r.changes[id]
		record(id, c.repo, c.Kind, c.Key)
	}
	return r.seq
}

// memDeleteRank orders the deletes one sync records: what refers to a key
// before the key.
var memDeleteRank = map[string]int{
	meta.ChangeHostedDistTag: 0, meta.ChangeOCITag: 0,
	meta.ChangeHostedVersion: 1, meta.ChangeHostedFile: 1,
	meta.ChangeOCIManifest: 2,
	meta.ChangeOCIBlobLink: 3,
	meta.ChangeHostedName:  4,
}

// ReplicationFeed implements meta.Replication.
func (s *Store) ReplicationFeed(ctx context.Context, repo string, after int64, limit int,
	fn func(meta.FeedHead, []meta.Change, meta.FeedSnapshot) error,
) error {
	if repo == "" || after < 0 || limit < 1 || limit > meta.MaxFeedPage {
		return fmt.Errorf("%w: replication feed of %q after %d, limit %d", meta.ErrInvalid, repo, after, limit)
	}
	s.repl.mu.Lock()
	enabled := s.repl.enabled
	s.repl.mu.Unlock()
	if !enabled {
		return fmt.Errorf("replication feed of %s: %w", repo, meta.ErrReplicationDisabled)
	}
	snap, err := s.copyTables(ctx)
	if err != nil {
		return err
	}
	s.syncChanges(snap)
	head := meta.FeedHead{InstallID: snap.info.InstallID}
	var changes []meta.Change
	s.repl.mu.Lock()
	head.Keys = int64(len(s.repl.changes))
	head.Horizon = s.repl.horizons[repo]
	head.Head = head.Horizon
	for _, c := range s.repl.changes {
		if c.repo != repo {
			continue
		}
		head.Head = max(head.Head, c.Seq)
		if c.Seq > after {
			c.Key = slices.Clone(c.Key)
			changes = append(changes, c.Change)
		}
	}
	s.repl.mu.Unlock()
	slices.SortFunc(changes, func(a, b meta.Change) int { return cmp.Compare(a.Seq, b.Seq) })
	if len(changes) > limit {
		changes = changes[:limit]
	}
	return fn(head, changes, memFeed{snap})
}

// memFeed implements meta.FeedSnapshot over a memSnapshot.
type memFeed struct{ m *memSnapshot }

func find[T any](rows []T, match func(T) bool) (T, bool) {
	for _, r := range rows {
		if match(r) {
			return r, true
		}
	}
	var zero T
	return zero, false
}

func (f memFeed) HostedClaim(ctx context.Context, repo, name string) (meta.HostedClaim, bool, error) {
	c, ok := find(f.m.claims, func(c meta.HostedClaim) bool { return c.Repo == repo && c.Name == name })
	return c, ok, ctx.Err()
}

func (f memFeed) HostedVersion(ctx context.Context, repo, name, version string) (meta.HostedVersion, []meta.HostedFile, bool, error) {
	v, ok := find(f.m.versions, func(v meta.HostedVersion) bool { return v.Repo == repo && v.Name == name && v.Version == version })
	if !ok {
		return v, nil, false, ctx.Err()
	}
	files := []meta.HostedFile{}
	for _, hf := range f.m.files {
		if hf.Repo == repo && hf.Name == name && hf.Version == version {
			files = append(files, cloneHostedFile(hf))
		}
	}
	return cloneHostedVersion(v), files, true, ctx.Err()
}

func (f memFeed) HostedFile(ctx context.Context, repo, path string) (meta.HostedFile, bool, error) {
	hf, ok := find(f.m.files, func(hf meta.HostedFile) bool { return hf.Repo == repo && hf.Path == path && hf.Version == "" })
	return hf, ok, ctx.Err()
}

func (f memFeed) HostedDistTag(ctx context.Context, repo, name, tag string) (meta.HostedDistTag, bool, error) {
	t, ok := find(f.m.distTags, func(t meta.HostedDistTag) bool { return t.Repo == repo && t.Name == name && t.Tag == tag })
	return t, ok, ctx.Err()
}

func (f memFeed) OCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIBlobLink, bool, error) {
	l, ok := find(f.m.links, func(l meta.OCIBlobLink) bool { return l.Repo == repo && l.Name == name && l.Digest == d })
	return l, ok, ctx.Err()
}

func (f memFeed) OCIManifest(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIManifest, []meta.OCIRef, bool, error) {
	mm, ok := find(f.m.manifests, func(mm memManifest) bool { return mm.m.Repo == repo && mm.m.Name == name && mm.m.Digest == d })
	refs := slices.Clone(mm.refs)
	if ok && refs == nil {
		refs = []meta.OCIRef{}
	}
	return mm.m, refs, ok, ctx.Err()
}

func (f memFeed) OCITag(ctx context.Context, repo, name, tag string) (meta.OCITag, bool, error) {
	t, ok := find(f.m.ociTags, func(t meta.OCITag) bool { return t.Repo == repo && t.Name == name && t.Tag == tag })
	return t, ok, ctx.Err()
}

func (f memFeed) Facts(ctx context.Context, oci bool, name, version string) ([]meta.Attestation, []meta.FeedSBOM, error) {
	atts, sboms := f.m.factsOf(oci, name, version)
	return atts, sboms, ctx.Err()
}

// Promotions implements meta.FeedSnapshot.
func (f memFeed) Promotions(_ context.Context, repo string, oci bool, name, version string) ([]meta.Promotion, error) {
	return f.m.promotionsOf(repo, oci, name, version), nil
}

// RepoHoldsBlob implements meta.Replication.
func (s *Store) RepoHoldsBlob(ctx context.Context, repo string, d blob.Digest) (bool, error) {
	if d.IsZero() {
		return false, nil
	}
	snap, err := s.copyTables(ctx)
	if err != nil {
		return false, err
	}
	for _, f := range snap.files {
		if f.Repo == repo && f.Digest == d {
			return true, nil
		}
	}
	for _, mm := range snap.manifests {
		if mm.m.Repo == repo && mm.m.Digest == d {
			return true, nil
		}
	}
	for _, l := range snap.links {
		if l.Repo == repo && l.Digest == d {
			return true, nil
		}
	}
	holds := func(ecosystem, name, version string) bool {
		if ecosystem == "oci" {
			_, ok := find(snap.manifests, func(mm memManifest) bool {
				return mm.m.Repo == repo && mm.m.Name == name && mm.m.Digest.String() == version
			})
			return ok
		}
		_, ok := find(snap.versions, func(v meta.HostedVersion) bool { return v.Repo == repo && v.Name == name && v.Version == version })
		return ok
	}
	for _, a := range snap.attestations {
		if a.BundleDigest == d && holds(a.Coordinates.Ecosystem, a.Coordinates.Name, a.Coordinates.Version) {
			return true, nil
		}
	}
	for _, sb := range snap.sboms {
		c := sb.s.Coordinates
		if bytes.Equal(sb.s.DocumentDigest[:], d[:]) && holds(c.Ecosystem, c.Name, c.Version) {
			return true, nil
		}
	}
	return false, nil
}

// ReplicationHeads implements meta.Replication.
func (s *Store) ReplicationHeads(ctx context.Context, repos []string) (map[string]meta.RepoHead, error) {
	if err := meta.CheckReplicationHeads(repos); err != nil {
		return nil, err
	}
	out := make(map[string]meta.RepoHead, len(repos))
	for _, r := range repos {
		out[r] = meta.RepoHead{}
	}
	s.repl.mu.Lock()
	enabled := s.repl.enabled
	s.repl.mu.Unlock()
	if !enabled {
		return out, ctx.Err()
	}
	snap, err := s.copyTables(ctx)
	if err != nil {
		return nil, err
	}
	s.syncChanges(snap)
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	for _, c := range s.repl.changes {
		if h, ok := out[c.repo]; ok && c.Seq > h.Head {
			out[c.repo] = meta.RepoHead{Head: c.Seq, ChangedAt: c.at}
		}
	}
	for r, h := range out {
		if hz := s.repl.horizons[r]; hz > h.Head {
			h.Head = hz
			out[r] = h
		}
	}
	return out, nil
}

// GetReplicationState implements meta.Replication.
func (s *Store) GetReplicationState(_ context.Context, repo string) (meta.ReplicationState, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	st, ok := s.repl.states[repo]
	if !ok {
		return meta.ReplicationState{}, notFound("replication state of %s", repo)
	}
	return st, nil
}

// PutReplicationState implements meta.Replication.
func (s *Store) PutReplicationState(_ context.Context, st meta.ReplicationState) error {
	if err := st.Validate(); err != nil {
		return err
	}
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	if s.repl.states == nil {
		s.repl.states = map[string]meta.ReplicationState{}
	}
	st.LastSuccess, st.UpdatedAt = dbTime(st.LastSuccess), dbTime(st.UpdatedAt)
	if !st.CaughtUpAt.IsZero() {
		st.CaughtUpAt = dbTime(st.CaughtUpAt)
	}
	s.repl.states[st.Repo] = st
	return nil
}

// PruneTombstones implements meta.Replication.
func (s *Store) PruneTombstones(ctx context.Context, before time.Time, limit int) (int, error) {
	step, err := s.PruneTombstonesAfter(ctx, before, 0, limit)
	return step.Pruned, err
}

// PruneTombstonesAfter implements meta.Replication: a change whose key has
// no current row (it is not in seen) is a tombstone.
func (s *Store) PruneTombstonesAfter(ctx context.Context, before time.Time, after int64, limit int) (meta.TombstonePrune, error) {
	if err := meta.CheckTombstonePrune(before, limit); err != nil {
		return meta.TombstonePrune{}, err
	}
	snap, err := s.copyTables(ctx)
	if err != nil {
		return meta.TombstonePrune{}, err
	}
	s.syncChanges(snap)
	now, err := s.GCClock(ctx)
	if err != nil {
		return meta.TombstonePrune{}, err
	}
	r := &s.repl
	r.mu.Lock()
	defer r.mu.Unlock()
	var window []string
	for id, c := range r.changes {
		if c.Seq > after {
			window = append(window, id)
		}
	}
	slices.SortFunc(window, func(a, b string) int { return cmp.Compare(r.changes[a].Seq, r.changes[b].Seq) })
	done := len(window) <= meta.TombstoneScanWindow
	if !done {
		window = window[:meta.TombstoneScanWindow]
	}
	if after < 0 {
		return meta.TombstonePrune{}, fmt.Errorf("%w: prune tombstones: position %d is negative", meta.ErrInvalid, after)
	}
	step := meta.TombstonePrune{Next: after}
	var doomed []string
	for _, id := range window {
		c := r.changes[id]
		if !c.at.Before(before) {
			done = true
			break
		}
		if _, live := r.seen[id]; !live {
			if len(doomed) == limit {
				done = false
				break
			}
			doomed = append(doomed, id)
		}
		step.Next = c.Seq
	}
	step.Done = done
	if r.horizons == nil {
		r.horizons, r.horizonAt = map[string]int64{}, map[string]time.Time{}
	}
	for _, id := range doomed {
		c := r.changes[id]
		r.horizons[c.repo] = max(r.horizons[c.repo], c.Seq)
		r.horizonAt[c.repo] = dbTime(now)
		delete(r.changes, id)
	}
	step.Pruned = len(doomed)
	return step, nil
}

// PruneSchedule implements meta.Replication.
func (s *Store) PruneSchedule(ctx context.Context) (meta.PruneSchedule, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	return s.repl.schedule, ctx.Err()
}

// SetPruneSchedule implements meta.Replication.
func (s *Store) SetPruneSchedule(ctx context.Context, sc meta.PruneSchedule) error {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	if sc.Scanned < 0 {
		return fmt.Errorf("%w: prune schedule: position %d is negative", meta.ErrInvalid, sc.Scanned)
	}
	sc.NextRun = dbTime(sc.NextRun)
	s.repl.schedule = sc
	return ctx.Err()
}

// ReplicationHorizon implements meta.Replication.
func (s *Store) ReplicationHorizon(ctx context.Context, repo string) (meta.RepoHorizon, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	return meta.RepoHorizon{Horizon: s.repl.horizons[repo], PrunedAt: s.repl.horizonAt[repo]}, ctx.Err()
}

// SetPreHorizonSessions sets what PreHorizonSessions reports.
func (s *Store) SetPreHorizonSessions(names ...string) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	s.repl.preHorizon = names
}

// PreHorizonSessions implements meta.Replication.
func (s *Store) PreHorizonSessions(ctx context.Context) ([]string, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	return append([]string{}, s.repl.preHorizon...), ctx.Err()
}

// EnableReplicationSource implements meta.Replication: the next read
// records every existing key, as Postgres's backfill does.
func (s *Store) EnableReplicationSource(ctx context.Context) (bool, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	s.repl.enabled = true
	return true, ctx.Err()
}

// PutReplicationProgress implements meta.Replication.
func (s *Store) PutReplicationProgress(_ context.Context, st meta.ReplicationState, refusals []meta.ReplicationRefusal) error {
	if err := meta.CheckReplicationProgress(st, refusals); err != nil {
		return err
	}
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	if s.repl.states == nil {
		s.repl.states = map[string]meta.ReplicationState{}
	}
	if s.repl.refused == nil {
		s.repl.refused = map[string][]meta.ReplicationRefusal{}
	}
	st.LastSuccess, st.UpdatedAt = dbTime(st.LastSuccess), dbTime(st.UpdatedAt)
	if !st.CaughtUpAt.IsZero() {
		st.CaughtUpAt = dbTime(st.CaughtUpAt)
	}
	s.repl.states[st.Repo] = st
	out := make([]meta.ReplicationRefusal, len(refusals))
	for i, r := range refusals {
		r.Key, r.Line, r.FirstRefusedAt = slices.Clone(r.Key), slices.Clone(r.Line), dbTime(r.FirstRefusedAt)
		if !r.ParkedAt.IsZero() {
			r.ParkedAt, r.ParkedUntil = dbTime(r.ParkedAt), dbTime(r.ParkedUntil)
		}
		out[i] = r
	}
	s.repl.refused[st.Repo] = out
	return nil
}

// GetReplicationRefusals implements meta.Replication.
func (s *Store) GetReplicationRefusals(_ context.Context, repo string) ([]meta.ReplicationRefusal, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	out := make([]meta.ReplicationRefusal, 0, len(s.repl.refused[repo]))
	for _, r := range s.repl.refused[repo] {
		r.Key, r.Line = slices.Clone(r.Key), slices.Clone(r.Line)
		out = append(out, r)
	}
	return out, nil
}

// ReplicationAccessReported implements meta.Replication.
func (s *Store) ReplicationAccessReported(_ context.Context, repo string) (time.Time, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	return s.repl.reported[repo], nil
}

// SetReplicationAccessReported implements meta.Replication.
func (s *Store) SetReplicationAccessReported(_ context.Context, repo string, t time.Time) error {
	if t.IsZero() {
		return fmt.Errorf("%w: reported access of %s: no time", meta.ErrInvalid, repo)
	}
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	if _, ok := s.repl.states[repo]; !ok {
		return notFound("reported access of %s", repo)
	}
	if s.repl.reported == nil {
		s.repl.reported = map[string]time.Time{}
	}
	if t = dbTime(t); t.After(s.repl.reported[repo]) {
		s.repl.reported[repo] = t
	}
	return nil
}

// ReplicationAccess implements meta.Replication.
func (s *Store) ReplicationAccess(_ context.Context, repo string, after meta.AccessTouch, limit int) ([]meta.AccessTouch, error) {
	if err := meta.CheckReplicationAccess(repo, limit); err != nil {
		return nil, err
	}
	order := func(a, b meta.AccessTouch) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	}
	after.At = dbTime(after.At)
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []meta.AccessTouch{}
	for k, at := range r.access {
		parts := strings.Split(k, "\x00")
		if len(parts) != 3 || parts[0] != repo {
			continue
		}
		if imp, ok := r.imported[k]; ok && !at.After(imp) {
			continue
		}
		if t := (meta.AccessTouch{Repo: repo, Name: parts[1], Version: parts[2], At: at}); order(t, after) > 0 {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, order)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// TouchHeldAccess implements meta.Replication.
func (s *Store) TouchHeldAccess(ctx context.Context, repo string, touches []meta.AccessTouch, resolution time.Duration) (int64, error) {
	snap, err := s.copyTables(ctx)
	if err != nil {
		return 0, err
	}
	var held []meta.AccessTouch
	for _, t := range touches {
		if t.Repo != repo {
			continue
		}
		_, ok := find(snap.versions, func(v meta.HostedVersion) bool { return v.Repo == repo && v.Name == t.Name && v.Version == t.Version })
		if !ok && t.Version == "" {
			_, ok = find(snap.files, func(f meta.HostedFile) bool { return f.Repo == repo && f.Path == t.Name && f.Version == "" })
		}
		if !ok {
			_, ok = find(snap.manifests, func(mm memManifest) bool {
				return mm.m.Repo == repo && mm.m.Name == t.Name && mm.m.Digest.String() == t.Version
			})
		}
		if ok {
			held = append(held, t)
		}
	}
	return s.TouchAccess(ctx, held, resolution)
}

// GetConfigReplicationState implements meta.ConfigReplication.
func (s *Store) GetConfigReplicationState(context.Context) (meta.ConfigReplicationState, error) {
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	if s.repl.config == nil {
		return meta.ConfigReplicationState{}, notFound("configuration replication state")
	}
	st := *s.repl.config
	st.Refusals = slices.Clone(st.Refusals)
	return st, nil
}

// PutConfigReplicationState implements meta.ConfigReplication.
func (s *Store) PutConfigReplicationState(_ context.Context, st meta.ConfigReplicationState) error {
	if err := st.Validate(); err != nil {
		return err
	}
	st.LastSuccess, st.UpdatedAt = dbTime(st.LastSuccess), dbTime(st.UpdatedAt)
	st.Refusals = append([]meta.ConfigRefusal{}, st.Refusals...)
	for i := range st.Refusals {
		st.Refusals[i].Since = dbTime(st.Refusals[i].Since)
	}
	s.repl.mu.Lock()
	defer s.repl.mu.Unlock()
	s.repl.config = &st
	return nil
}
