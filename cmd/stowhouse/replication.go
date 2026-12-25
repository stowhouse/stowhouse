package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/replication"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

const replicationUsage = `usage:
  stowhouse replication reseed -config FILE [-apply] [-lock-wait DURATION] REPO
  stowhouse replication seed -config FILE [-lock-wait DURATION] REPO BUNDLE_ID` + replicationClientUsage

// maxReseedListed bounds the keys a re-seed report lists.
const maxReseedListed = 200

// replicationCmd implements `stowhouse replication` (ADR 0045 section 4,
// as amended): the target-side commands that make a replicated
// repository's state right for what it holds. Both work on the database
// and blob store directly, as `stowhouse import` does, under the
// repository's replication lock, so replicas keep serving and their
// pullers wait. Exit status 3 means the lock is held.
func replicationCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "reseed" && args[0] != "seed") {
		fmt.Fprint(stderr, replicationUsage)
		return 2
	}
	sub := args[0]
	var cfgPath string
	var apply bool
	lockWait := 30 * time.Second
	fs := flag.NewFlagSet("stowhouse replication "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfgPath, "config", "", "configuration file (required)")
	fs.DurationVar(&lockWait, "lock-wait", lockWait, "how long to wait for the repository's replication lock, which a running puller holds for a round at a time")
	if sub == "reseed" {
		fs.BoolVar(&apply, "apply", false, "write: apply the source's records, delete what the target holds and the source does not, and store the new cursor. Without it nothing is written and the deletes are listed")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	want := map[string]int{"reseed": 1, "seed": 2}[sub]
	if cfgPath == "" || fs.NArg() != want || lockWait < 0 {
		fmt.Fprint(stderr, replicationUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		if errors.Is(err, replication.ErrLocked) {
			return exitBusy
		}
		return 1
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fail(err)
	}
	repo, ok := cfg.Repository(fs.Arg(0))
	if !ok || repo.Replication == nil {
		return fail(fmt.Errorf("the configuration file has no repository %q with a replication block", fs.Arg(0)))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(stderr, nil))
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = ms.Close() }()
	bs, err := openBlobStore(ctx, cfg, ms)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = bs.Close() }()
	if ps, ok := bs.(blob.PinnerSetter); ok {
		ps.SetPinner(server.StorePinner(ms, cfg.GC.PinTTL.Std()))
	}
	po := replication.PullerOptions{Repo: repo, Store: ms, Blobs: bs, Applier: refuseApply{}, Client: server.ReplicationClient(),
		Logger: log, PinTTL: cfg.GC.PinTTL.Std()}
	if sub == "seed" {
		return seedCmd(ctx, po, ms, bs, fs.Arg(1), lockWait, stdout, fail)
	}
	if apply {
		// The audit log goes where the server's goes, except stdout,
		// which carries the command's report.
		roots, err := sigstore.Load(cfg.SupplyChain.Sigstore, log)
		if err != nil {
			return fail(err)
		}
		var out io.WriteCloser = nopWriteCloser{stderr}
		if cfg.Audit.Output != config.AuditStdout && cfg.Audit.Output != config.AuditStderr {
			if out, err = audit.OpenOutput(cfg.Audit.Output); err != nil {
				return fail(err)
			}
		}
		defer func() { _ = out.Close() }()
		rec, err := audit.New(audit.Options{Output: out, Store: ms})
		if err != nil {
			return fail(err)
		}
		defer func() { _ = rec.Close(context.Background()) }()
		po.Applier = server.PageApplier(bundle.PageOptions{Store: ms, Blobs: bs, Config: cfg,
			Engines: bundle.PolicyEngines(ms, provenance.NewFacts(ms, bs, roots), sbom.NewLicenceFacts(ms, bs)), Audit: rec, Logger: log})
	}
	p, err := replication.NewPuller(po)
	if err != nil {
		return fail(err)
	}
	rep, err := p.Reseed(ctx, replication.ReseedOptions{Apply: apply, LockWait: lockWait})
	if err != nil {
		return fail(fmt.Errorf("re-seed of %s refused or stopped: %w", repo.Name, err))
	}
	printReseedReport(stdout, repo.Name, rep)
	return 0
}

// refuseApply is the Applier of a command that must not write.
type refuseApply struct{}

func (refuseApply) Apply(context.Context, replication.Batch) (replication.ApplyReport, error) {
	return replication.ApplyReport{}, errors.New("this command applies nothing")
}

// printReseedReport writes what a re-seed did or would do. Keys come
// from the stores: quoted.
func printReseedReport(w io.Writer, repo string, rep *replication.ReseedReport) {
	verb, mode := "would delete", "dry run: nothing was written; run again with -apply"
	if rep.Applied {
		verb, mode = "deleted", "applied"
	}
	fmt.Fprintf(w, "re-seed of %s from installation %s (%s)\n", repo, rep.InstallID, mode)
	fmt.Fprintf(w, "  feed: %d pages, %d puts, %d deletes; the source holds %d keys; cursor %d, horizon %d\n",
		rep.Pages, rep.Puts, rep.Deletes, rep.SourceKeys, rep.Cursor, rep.Horizon)
	kept := map[string]string{}
	for _, k := range rep.Kept {
		kept[k.Kind+"\x00"+strings.Join(k.Key, "\x00")] = k.Reason
	}
	fmt.Fprintf(w, "  %s %d keys the target holds and the source does not\n", verb, len(rep.Extra)-len(rep.Kept))
	for i, k := range rep.Extra {
		if i == maxReseedListed {
			fmt.Fprintf(w, "    ... and %d more\n", len(rep.Extra)-i)
			break
		}
		if _, ok := kept[k.Kind+"\x00"+strings.Join(k.Key, "\x00")]; !ok {
			fmt.Fprintf(w, "    %s %q\n", k.Kind, strings.Join(k.Key[1:], " "))
		}
	}
	for _, k := range rep.Kept {
		fmt.Fprintf(w, "  KEPT %s %q: %q\n", k.Kind, strings.Join(k.Key[1:], " "), k.Reason)
	}
	if rep.Applied {
		fmt.Fprintf(w, "  %d records refused by the target's policy or quota are stored for the puller to retry\n", rep.Refused)
	}
}

// seedCmd implements `stowhouse replication seed`: it installs the cursor
// of a bundle imported into this installation as REPO's replication
// state, in place of the INSERT operators ran by hand. It reads the
// manifest import kept (bundle_imports names its blob, verified when it
// was imported), so the cursor is that of a bundle this installation
// holds, and refuses unless the last import of the bundle finished and
// left nothing out; replication.Puller.Seed checks the rest.
func seedCmd(ctx context.Context, po replication.PullerOptions, ms meta.Store, bs blob.Store, bundleID string, lockWait time.Duration,
	stdout io.Writer, fail func(error) int,
) int {
	refuse := func(format string, args ...any) int {
		return fail(fmt.Errorf("%w: %s", replication.ErrSeedRefused, fmt.Sprintf(format, args...)))
	}
	runs, err := ms.ListBundleImports(ctx, bundleID, 1)
	if err != nil {
		return fail(err)
	}
	if bundleID == "" || len(runs) == 0 {
		return refuse("this installation has no import of bundle %q; import it first (the import report names the bundle id)", bundleID)
	}
	run := runs[0]
	if run.State != meta.BundleImportDone {
		return refuse("the last import of bundle %q (run %d) is %s, not done; finish it first", bundleID, run.ID, run.State)
	}
	renames, err := bundle.RunRenames(run)
	if err != nil {
		return fail(err)
	}
	if len(renames) > 0 {
		return refuse("import run %d of bundle %q renamed repositories (-map), and the cursor of a bundle belongs to the source's repository names; run `stowhouse replication reseed %s`", run.ID, bundleID, po.Repo.Name)
	}
	counts := map[string]bundle.KindCounts{}
	if err := json.Unmarshal(run.Counts, &counts); err != nil {
		return fail(fmt.Errorf("the counts of import run %d: %w", run.ID, err))
	}
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		if c := counts[k]; c.Conflicts > 0 || c.Refused > 0 {
			return refuse("import run %d of bundle %q left out %d %s records as conflicts and %d as refused. They are not in the retry list, so the cursor would move past them for good: fix the cause and import again, or run `stowhouse replication reseed %s`",
				run.ID, bundleID, c.Conflicts, k, c.Refused, po.Repo.Name)
		}
	}
	rc, _, err := bs.Get(ctx, run.ManifestDigest)
	if err != nil {
		return fail(fmt.Errorf("the manifest of bundle %q (blob %s): %w", bundleID, run.ManifestDigest, err))
	}
	b, err := io.ReadAll(io.LimitReader(rc, bundle.MaxManifest+1))
	_ = rc.Close()
	if err != nil {
		return fail(fmt.Errorf("the manifest of bundle %q: %w", bundleID, err))
	}
	m, err := bundle.ParseManifest(b)
	if err != nil {
		return fail(err)
	}
	if m.BundleID != bundleID {
		return fail(fmt.Errorf("the manifest import run %d kept is of bundle %q, not %q", run.ID, m.BundleID, bundleID))
	}
	if m.Incremental != nil {
		return refuse("bundle %q is incremental (it builds on bundle %q): its cursor is the source's whole state only if every earlier bundle was imported too, which this installation cannot tell; seed from a complete bundle, or run `stowhouse replication reseed %s`",
			bundleID, m.Incremental.Since, po.Repo.Name)
	}
	p, err := replication.NewPuller(po)
	if err != nil {
		return fail(err)
	}
	st, err := p.Seed(ctx, replication.BundleSeed{InstallID: m.Source.InstallID, ChangesSeq: m.Source.ChangesSeq, Repos: m.Selection.Repos}, lockWait)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "%s follows %s#%s of installation %s from cursor %d (bundle %q, import run %d)\n",
		st.Repo, st.SourceURL, st.SourceRepo, st.SourceInstallID, st.Cursor, bundleID, run.ID)
	return 0
}
