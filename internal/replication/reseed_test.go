package replication

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// holds writes name@version into the target's own store under repo, as
// content the repository holds (the mirror applier writes none).
func (tg *target) holds(t *testing.T, repo, name, version string, tags map[string]string) {
	t.Helper()
	(&source{t: t, store: tg.store, blobs: tg.blobs}).publish(repo, name, version, tags)
}

// pruneAll deletes nothing itself: it prunes every tombstone of the
// source, as a pruner whose retention period has passed.
func pruneAll(t *testing.T, s *source) {
	t.Helper()
	s.store.SetGCClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
	defer s.store.SetGCClock(time.Now)
	if n, err := (&Pruner{Store: s.store, Retention: 24 * time.Hour, Logger: testLogger()}).Once(t.Context()); n == 0 || err != nil {
		t.Fatalf("prune = %d, %v", n, err)
	}
}

// TestPullerRefusesNonEmptyTarget checks a first pull into a repository
// that already holds content is refused (ADR 0045 section 4, as
// amended): nothing is applied, the refusal is counted and kept in a
// state that names no installation, every round until the repository is
// empty (or re-seeded), and a target with state is never checked.
func TestPullerRefusesNonEmptyTarget(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	tg := newTarget(t, s, nil)
	tg.holds(t, "mirror", "stray", "0.1.0", nil)
	for range 2 {
		_, err := tg.p.Round(t.Context())
		if !errors.Is(err, ErrTargetNotEmpty) || !strings.Contains(err.Error(), "stowhouse replication reseed mirror") {
			t.Fatalf("Round into a repository with content = %v", err)
		}
	}
	st := tg.state(t)
	if len(tg.applier.batches) != 0 || st.Started() || st.Cursor != 0 || !strings.Contains(st.LastError, "holds") {
		t.Fatalf("after the refusal: %d batches, state %+v", len(tg.applier.batches), st)
	}
	if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_errors_total{repo="mirror",reason="not_empty"} 2`) {
		t.Errorf("metrics:\n%s", m)
	}
	// Content of another repository is not this one's.
	other := newTarget(t, s, nil)
	other.holds(t, "elsewhere", "stray", "0.1.0", nil)
	other.round(t)

	// Emptied, it starts from the beginning, the refusal's record
	// notwithstanding; and once it has state it is not asked again.
	if _, err := tg.store.DeleteHostedVersion(t.Context(), "mirror", "stray", "0.1.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.store.DeleteHostedClaim(t.Context(), "mirror", "stray"); err != nil {
		t.Fatal(err)
	}
	tg.round(t)
	if st := tg.state(t); !st.Started() || st.LastError != "" || !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatalf("after emptying: state %+v", st)
	}
	tg.holds(t, "mirror", "lib", "1.0.0", nil)
	s.publish("npm", "lib", "2.0.0", nil)
	tg.round(t)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "2.0.0") {
		t.Error("a target with state was refused for holding content")
	}
}

// staleTarget is a target that replicated lib 1.0.0 and 2.0.0, holds
// them and a package its source never had, and whose cursor is below the
// source's horizon: the source deleted lib 1.0.0 and pruned the
// tombstone.
func staleTarget(t *testing.T, s *source, edit func(*PullerOptions)) *target {
	t.Helper()
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "lib", "2.0.0", map[string]string{"latest": "2.0.0"})
	tg := newTarget(t, s, edit)
	tg.round(t)
	tg.holds(t, "mirror", "lib", "1.0.0", nil)
	tg.holds(t, "mirror", "lib", "2.0.0", map[string]string{"latest": "2.0.0"})
	tg.holds(t, "mirror", "stray", "0.1.0", map[string]string{"next": "0.1.0"})
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	// The source's feed must see the delete before it can prune it.
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?after=0", tokReplicate); resp.StatusCode != http.StatusOK {
		t.Fatalf("feed = %d", resp.StatusCode)
	}
	pruneAll(t, s)
	if _, err := tg.p.Round(t.Context()); !errors.Is(err, ErrReseedRequired) {
		t.Fatalf("Round below the horizon = %v", err)
	}
	return tg
}

// TestReseedInPlace checks the in-place re-seed (ADR 0045 section 4, as
// amended). Without Apply it reads the feed and lists what the target
// holds and the source does not, writing nothing. With it, it applies
// the source's records, deletes exactly those keys, dependants first,
// and stores the cursor the feed was read up to, after which the puller
// carries on.
func TestReseedInPlace(t *testing.T) {
	s := newSource(t)
	tg := staleTarget(t, s, nil)
	before, applied := tg.state(t), len(tg.applier.batches)
	want := []string{
		"delete hosted_dist_tag mirror|stray|next",
		"delete hosted_version mirror|lib|1.0.0",
		"delete hosted_version mirror|stray|0.1.0",
		"delete hosted_name mirror|stray",
	}
	listed := func(rep *ReseedReport) []string {
		out := make([]string, len(rep.Extra))
		for i, k := range rep.Extra {
			out[i] = "delete " + k.Kind + " " + strings.Join(k.Key, "|")
		}
		return out
	}

	rep, err := tg.p.Reseed(t.Context(), ReseedOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Applied || !slices.Equal(listed(rep), want) || rep.SourceKeys != 3 || rep.Horizon == 0 || rep.Cursor < rep.Horizon ||
		rep.InstallID != installID(t, s) {
		t.Errorf("dry run report %+v, extra %q", rep, listed(rep))
	}
	if st := tg.state(t); st != before || len(tg.applier.batches) != applied {
		t.Fatalf("a dry run wrote: state %+v (was %+v), %d batches (were %d)", st, before, len(tg.applier.batches), applied)
	}

	rep, err = tg.p.Reseed(t.Context(), ReseedOptions{Apply: true})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Applied || !slices.Equal(listed(rep), want) || len(rep.Kept) != 0 {
		t.Errorf("report %+v, extra %q", rep, listed(rep))
	}
	batches := tg.applier.batches[applied:]
	if len(batches) != 2 {
		t.Fatalf("%d batches, want the source's page and the deletes", len(batches))
	}
	if got := names(batches[1].Lines); !slices.Equal(got, want) {
		t.Errorf("deletes = %q, want %q", got, want)
	}
	for _, l := range batches[0].Lines {
		if l.Op != record.OpPut {
			t.Errorf("the feed read from 0 sent %s %s %q", l.Op, l.Kind, l.Rec.Key())
		}
	}
	st := tg.state(t)
	if st.Cursor != rep.Cursor || st.Cursor < rep.Horizon || st.BootstrapHorizon != rep.Horizon || st.LastError != "" ||
		st.SourceInstallID != installID(t, s) || !st.LastSuccess.Equal(t0) {
		t.Errorf("state after the re-seed %+v, report %+v", st, rep)
	}
	// The puller carries on from the new cursor.
	s.publish("npm", "lib", "3.0.0", nil)
	tg.round(t)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "3.0.0") {
		t.Error("the puller did not carry on after the re-seed")
	}
}

// TestReseedFailuresWriteNoState checks a re-seed that cannot finish
// deletes nothing and leaves the state as it was: a held lock, a source
// that prunes or changes during the read, an applier that fails.
func TestReseedFailuresWriteNoState(t *testing.T) {
	s := newSource(t)
	tg := staleTarget(t, s, func(o *PullerOptions) { o.Repo.Replication.PageSize = 1 })
	before, applied := tg.state(t), len(tg.applier.batches)
	unchanged := func(what string) {
		t.Helper()
		for _, b := range tg.applier.batches[applied:] {
			for _, l := range b.Lines {
				if l.Op == record.OpDelete {
					t.Errorf("%s: deleted %s %q", what, l.Kind, l.Rec.Key())
				}
			}
		}
		if st := tg.state(t); st != before {
			t.Errorf("%s: state %+v, was %+v", what, st, before)
		}
	}

	// The source prunes again while its feed is read: the later pages
	// are refused, as an initial sync's are.
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("after") == "0" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"error":"below","code":"` + CodeReseedRequired + `","horizon":99}`))
		return true
	})
	if _, err := tg.p.Reseed(t.Context(), ReseedOptions{Apply: true}); !errors.Is(err, ErrReseedRequired) || !strings.Contains(err.Error(), "run it again") {
		t.Errorf("a prune during the read = %v", err)
	}
	unchanged("a prune during the read")

	// Another installation answers a later page.
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("after") == "0" || !strings.Contains(r.URL.Path, "/feed") {
			return false
		}
		w.Header().Set(HeaderInstallID, "another")
		w.Header().Set(HeaderNext, strconv.Itoa(1<<20))
		w.Header().Set(HeaderHead, strconv.Itoa(1<<20))
		return writeFeed(w, "")
	})
	if _, err := tg.p.Reseed(t.Context(), ReseedOptions{Apply: true}); !errors.Is(err, ErrSourceChanged) {
		t.Errorf("another installation during the read = %v", err)
	}
	unchanged("another installation during the read")
	s.failWith(nil)

	tg.applier.err = errStore
	if _, err := tg.p.Reseed(t.Context(), ReseedOptions{Apply: true}); !errors.Is(err, errStore) {
		t.Errorf("a failing applier = %v", err)
	}
	tg.applier.err = nil
	unchanged("a failing applier")

	held := newTarget(t, s, func(o *PullerOptions) { o.Store = lockedStore{Store: testutil.NewStore()} })
	if _, err := held.p.Reseed(t.Context(), ReseedOptions{Apply: true}); !errors.Is(err, ErrLocked) {
		t.Errorf("a held lock = %v", err)
	}

	// Page by page, it still converges.
	if _, err := tg.p.Reseed(t.Context(), ReseedOptions{Apply: true}); err != nil {
		t.Fatal(err)
	}
	if st := tg.state(t); st.LastError != "" || st.Cursor <= before.Cursor {
		t.Errorf("state %+v", st)
	}
}

// TestReseedKeepsRefusals checks the source's records the target refuses
// during a re-seed are stored for the puller to retry, replacing the
// list from before, and are not deleted as extra.
func TestReseedKeepsRefusals(t *testing.T) {
	s := newSource(t)
	tg := staleTarget(t, s, nil)
	tg.applier.refuse = func(l record.Line) string {
		if l.Kind == record.KindHostedVersion && l.Rec.Key()[2] == "2.0.0" {
			return "too young"
		}
		return ""
	}
	rep, err := tg.p.Reseed(t.Context(), ReseedOptions{Apply: true})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := tg.store.GetReplicationRefusals(t.Context(), "mirror")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, r := range rs {
		kinds = append(kinds, r.Kind+" "+strings.Join(r.Key, "|")+": "+r.Reason)
	}
	if rep.Refused != 2 || len(rs) != 2 || !strings.Contains(strings.Join(kinds, "\n"), "hosted_version mirror|lib|2.0.0: too young") {
		t.Errorf("refused %d, stored %q", rep.Refused, kinds)
	}
	for _, k := range rep.Extra {
		if k.Kind == record.KindHostedVersion && k.Key[2] == "2.0.0" {
			t.Error("a version the source holds and the target refuses was deleted as extra")
		}
	}
}

// TestSeed checks the bundle cursor command's conditions (ADR 0045
// section 4, "a bundle seed"): each is refused with nothing written, and
// a cursor that fits is installed and followed.
func TestSeed(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	resp, _ := s.get(t, "/api/v1/replication/npm/feed?after=0", tokReplicate)
	head, err := strconv.ParseInt(resp.Header.Get(HeaderHead), 10, 64)
	if err != nil || head == 0 {
		t.Fatalf("head %q", resp.Header.Get(HeaderHead))
	}
	same := func(o *PullerOptions) { o.Repo.Name = "npm" }
	seed := BundleSeed{InstallID: installID(t, s), ChangesSeq: head}
	filled := func(edit func(*PullerOptions)) *target {
		tg := newTarget(t, s, edit)
		tg.holds(t, tg.p.o.Repo.Name, "lib", "1.0.0", nil)
		return tg
	}
	for name, tc := range map[string]struct {
		tg   *target
		seed BundleSeed
		want string
	}{
		"other name":       {filled(nil), seed, "under the name it has in the bundle"},
		"other repos":      {filled(same), BundleSeed{InstallID: seed.InstallID, ChangesSeq: head, Repos: []string{"oci", "pypi"}}, "does not list npm"},
		"before recording": {filled(same), BundleSeed{InstallID: seed.InstallID}, "before its source recorded changes"},
		"no installation":  {filled(same), BundleSeed{ChangesSeq: head}, "no source installation"},
		"empty":            {newTarget(t, s, same), seed, "holds nothing"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := tc.tg.p.Seed(t.Context(), tc.seed, 0); !errors.Is(err, ErrSeedRefused) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Seed = %v, want %q", err, tc.want)
			}
			if _, err := tc.tg.store.GetReplicationState(t.Context(), tc.tg.p.o.Repo.Name); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("a refused seed wrote state: %v", err)
			}
		})
	}
	locked := newTarget(t, s, func(o *PullerOptions) { same(o); o.Store = lockedStore{Store: testutil.NewStore()} })
	if _, err := locked.p.Seed(t.Context(), seed, 0); !errors.Is(err, ErrLocked) {
		t.Errorf("a held lock = %v", err)
	}

	// A bundle of every repository, or one that lists the source's; the
	// refusal of a first pull into the imported content does not stand
	// in the way, and the puller then follows from the bundle's cursor.
	tg := filled(same)
	if _, err := tg.p.Round(t.Context()); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("Round before the seed = %v", err)
	}
	seed.Repos = []string{"npm", "oci"}
	st, err := tg.p.Seed(t.Context(), seed, 0)
	if err != nil {
		t.Fatal(err)
	}
	if st.Cursor != head || st.SourceInstallID != seed.InstallID || st.SourceRepo != "npm" || st.SourceURL != s.srv.URL+"/" {
		t.Errorf("state %+v", st)
	}
	s.publish("npm", "lib", "2.0.0", nil)
	tg.round(t)
	if tg.applier.has(record.KindHostedVersion, "npm", "lib", "1.0.0") || !tg.applier.has(record.KindHostedVersion, "npm", "lib", "2.0.0") {
		t.Errorf("after the seed the puller applied %v", names(tg.applier.batches[0].Lines))
	}
	// A state the puller wrote is not replaced.
	if _, err := tg.p.Seed(t.Context(), seed, 0); !errors.Is(err, ErrSeedRefused) || !strings.Contains(err.Error(), "already follows") {
		t.Errorf("Seed over a started state = %v", err)
	}
}

// TestFeedNamesOldTarget checks the source names a target of a release
// from before tombstone pruning: a cursor below the horizon with no
// bootstrap horizon is told to upgrade and re-seed, first thing in the
// part of the answer such a target keeps, and is counted apart; a target
// of this release, which names its bootstrap horizon, is not.
func TestFeedNamesOldTarget(t *testing.T) {
	s := newSource(t)
	reg := metrics.NewRegistry()
	src := &Source{Store: s.store, Blobs: s.blobs, Logger: testLogger(), Repository: hostedRepos, Metrics: NewSourceMetrics(reg)}
	mux := http.NewServeMux()
	src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool { mux.ServeHTTP(w, r); return true })

	tg := staleTarget(t, s, nil)
	stale := strconv.FormatInt(tg.state(t).Cursor, 10)
	resp, body := s.get(t, "/api/v1/replication/npm/feed?after="+stale, "")
	if resp.StatusCode != http.StatusGone || !strings.HasPrefix(string(body), `{"error":"upgrade this replication target, then re-seed it`) ||
		!strings.Contains(string(body[:min(len(body), maxErrorBody)]), "before tombstone pruning") || !strings.Contains(string(body), `"code":"reseed_required"`) {
		t.Errorf("no bootstrap horizon: %d %s", resp.StatusCode, body)
	}
	resp, body = s.get(t, "/api/v1/replication/npm/feed?bootstrap=0&after="+stale, "")
	if resp.StatusCode != http.StatusGone || strings.Contains(string(body), "upgrade") {
		t.Errorf("a bootstrap horizon: %d %s", resp.StatusCode, body)
	}
	var b bytes.Buffer
	reg.WriteTo(&b)
	// staleTarget's own round, which names its bootstrap horizon, is
	// refused once too.
	for _, want := range []string{`stowhouse_replication_feed_old_target_total{repo="npm"} 1`, `stowhouse_replication_feed_reseed_required_total{repo="npm"} 3`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("metrics lack %s:\n%s", want, b.String())
		}
	}
}

// TestPrunerWaitsForOldReplicas checks the gate of a rolling upgrade: a
// run removes nothing while a database session of a release that serves
// the feed without the horizon check is connected, says which, and
// prunes once it is gone.
func TestPrunerWaitsForOldReplicas(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "lib", "2.0.0", nil)
	tg := newTarget(t, s, nil)
	tg.round(t)
	stale := strconv.FormatInt(tg.state(t).Cursor, 10)
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?after=0", tokReplicate); resp.StatusCode != http.StatusOK {
		t.Fatalf("feed = %d", resp.StatusCode)
	}
	s.store.SetGCClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
	t.Cleanup(func() { s.store.SetGCClock(time.Now) })
	reg := metrics.NewRegistry()
	p := &Pruner{Store: s.store, Retention: 24 * time.Hour, Logger: testLogger(), Metrics: NewSourceMetrics(reg)}
	gauge := func() string {
		var b bytes.Buffer
		reg.WriteTo(&b)
		return b.String()
	}

	s.store.SetPreHorizonSessions("stowhouse/v0.8.0/ret1/gc-guard")
	n, err := p.Once(t.Context())
	if n != 0 || !errors.Is(err, ErrOldReplicas) || !strings.Contains(err.Error(), "stowhouse/v0.8.0/ret1/gc-guard") {
		t.Fatalf("Once with an old replica connected = %d, %v", n, err)
	}
	if !strings.Contains(gauge(), "stowhouse_replication_prune_blocked 1") {
		t.Errorf("metrics:\n%s", gauge())
	}
	// Nothing was pruned: the old replica may serve the stale cursor,
	// and the delete is still there for it to send.
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?after="+stale, tokReplicate); resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderHorizon) != "0" {
		t.Fatalf("stale cursor while the pruner waits = %d, horizon %s", resp.StatusCode, resp.Header.Get(HeaderHorizon))
	}

	s.store.SetPreHorizonSessions()
	if n, err := p.Once(t.Context()); n == 0 || err != nil {
		t.Fatalf("Once after the old replica left = %d, %v", n, err)
	}
	if !strings.Contains(gauge(), "stowhouse_replication_prune_blocked 0") {
		t.Errorf("metrics:\n%s", gauge())
	}
}
