package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/trash"
)

const retentionUsage = `usage:
  stowhouse retention -config FILE [-delete] [-force] [-repo NAME] [-report FILE]
  stowhouse retention explain -config FILE REPO NAME [VERSION]
`

// retentionCmd implements `stowhouse retention` and `stowhouse retention
// explain` (ADR 0040). A run is a dry run unless -delete is given.
func retentionCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "explain" {
		return retentionExplain(args[1:], stdout, stderr)
	}
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		fmt.Fprintf(stderr, "stowhouse: unknown retention command %q\n%s", args[0], retentionUsage)
		return 2
	}
	var del, force bool
	var repo, report string
	cfg, code := loadConfig("retention", args, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&del, "delete", false, "delete (default: dry run, which deletes nothing)")
		fs.BoolVar(&force, "force", false, "override the brake and arming (needs -delete)")
		fs.StringVar(&repo, "repo", "", "run only this repository")
		fs.StringVar(&report, "report", "", "write one JSON line per unit deleted, to be deleted, kept or protected to this file")
	})
	if cfg == nil {
		return code
	}
	if force && !del {
		fmt.Fprintln(stderr, "stowhouse: -force needs -delete")
		return 2
	}
	req := retention.Request{Mode: meta.RetentionModeDryRun, Force: force, Repo: repo, Trigger: retention.TriggerCLI, Principal: principal()}
	if del {
		req.Mode = meta.RetentionModeDelete
	}
	if report != "" {
		f, err := os.OpenFile(report, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // The operator names the report file.
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
		defer f.Close()
		req.Report = f
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	env, err := openRetention(ctx, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer env.close()
	rep, err := env.r.Do(ctx, req)
	switch {
	case errors.Is(err, retention.ErrBusy):
		fmt.Fprintln(stderr, "stowhouse: another retention run holds the lock")
		return exitBusy
	case errors.Is(err, retention.ErrUnknownRepo):
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 2
	}
	if rep.ID != 0 {
		writeJSONOut(stdout, rep)
	}
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	return 0
}

func retentionExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stowhouse retention explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "configuration file (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() < 2 || fs.NArg() > 3 {
		fmt.Fprint(stderr, retentionUsage)
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	env, err := openRetention(ctx, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer env.close()
	version := ""
	if fs.NArg() == 3 {
		version = fs.Arg(2)
	}
	x, err := env.r.Explain(ctx, fs.Arg(0), fs.Arg(1), version)
	if errors.Is(err, retention.ErrUnknownRepo) {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	writeJSONOut(stdout, x)
	return 0
}

// retentionEnv is what the retention commands open.
type retentionEnv struct {
	r     *retention.Retention
	close func()
}

func openRetention(ctx context.Context, cfg *config.Config, stderr io.Writer) (*retentionEnv, error) {
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		return nil, err
	}
	repos, err := retentionRepositories(ctx, cfg, ms, stderr)
	if err != nil {
		_ = ms.Close()
		return nil, err
	}
	var out io.WriteCloser = nopWriteCloser{stderr}
	if cfg.Audit.Output != config.AuditStdout && cfg.Audit.Output != config.AuditStderr {
		if out, err = audit.OpenOutput(cfg.Audit.Output); err != nil {
			_ = ms.Close()
			return nil, err
		}
	}
	rec, err := audit.New(audit.Options{Output: out, Store: ms})
	if err != nil {
		_ = out.Close()
		_ = ms.Close()
		return nil, err
	}
	// keep_snapshot_builds reads the POMs of the builds it counts (ADR
	// 0049): the blob store is opened only for a repository that sets it.
	var blobs retention.BlobReader
	closeBlobs := func() {}
	if slices.ContainsFunc(repos, func(r config.Repository) bool { return r.Retention != nil && r.Retention.KeepSnapshotBuilds > 0 }) {
		bs, err := openBlobStore(ctx, cfg, ms)
		if err != nil {
			_ = rec.Close(context.Background())
			_ = out.Close()
			_ = ms.Close()
			return nil, err
		}
		blobs, closeBlobs = bs, func() { _ = bs.Close() }
	}
	// What the run deletes from a hosted repository goes to its trash when
	// that is on, as the server's own runs do (ADR 0137).
	can, err := trash.New(trash.Options{Config: cfg, Store: ms, Audit: rec, Repository: func(name string) (config.Repository, bool) {
		i := slices.IndexFunc(repos, func(r config.Repository) bool { return r.Name == name })
		if i < 0 {
			return config.Repository{}, false
		}
		return repos[i], true
	}})
	if err != nil {
		closeBlobs()
		_ = rec.Close(context.Background())
		_ = out.Close()
		_ = ms.Close()
		return nil, err
	}
	r, err := retention.New(retention.Options{Config: cfg.Retention, Store: ms, Blobs: blobs, Audit: rec, Trash: can, Latest: npm.PickLatest,
		Repositories: func() []config.Repository { return repos }})
	if err != nil {
		closeBlobs()
		_ = rec.Close(context.Background())
		_ = out.Close()
		_ = ms.Close()
		return nil, err
	}
	return &retentionEnv{r: r, close: func() {
		closeBlobs()
		_ = rec.Close(context.Background())
		_ = out.Close()
		_ = ms.Close()
	}}, nil
}

// retentionRepositories returns the file's repositories and, when runtime
// repositories are on, those of the store whose retention block validates
// (a repository that does not is reported and left out).
func retentionRepositories(ctx context.Context, cfg *config.Config, ms meta.Store, stderr io.Writer) ([]config.Repository, error) {
	repos := append([]config.Repository{}, cfg.Repositories...)
	if !cfg.RuntimeRepositories.Enabled {
		return repos, nil
	}
	rts, _, err := ms.ListRuntimeRepositories(ctx)
	if err != nil {
		return nil, err
	}
	for _, rt := range rts {
		r, err := config.ParseRepositoryJSON(rt.Spec)
		if err != nil || r.Retention == nil {
			continue
		}
		err = config.ValidateRetention(r)
		if err == nil && !cfg.Access.Enabled && (r.Retention.UnusedFor > 0 || r.Retention.UntaggedAfter > 0) {
			err = errors.New("unused_for and untagged_after need access tracking, which access.enabled turns off")
		}
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: runtime repository %s: its retention block is invalid, so it is left out: %v\n", rt.Name, err)
			continue
		}
		repos = append(repos, r)
	}
	return repos, nil
}
