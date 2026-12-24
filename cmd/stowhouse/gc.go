package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/server"
)

// Stores the gc commands open; tests replace them.
var (
	openMeta  = meta.Open
	openBlobs = blob.New
)

// exitBusy is the gc commands' exit status when another run holds the GC
// lock (ADR 0038).
const exitBusy = 3

const gcUsage = `usage:
  stowhouse gc -config FILE [-delete] [-force N] [-report FILE]
  stowhouse gc explain -config FILE DIGEST
  stowhouse gc check -config FILE [-verify [-bytes-per-second N] [DIGEST ...]]
  stowhouse gc scrub-status -config FILE
  stowhouse gc reset-marker -config FILE
  stowhouse gc reset-enforce -config FILE
`

// gcCmd implements `stowhouse gc` and its subcommands (ADR 0038). A run is
// a dry run unless -delete is given.
func gcCmd(args []string, stdout, stderr io.Writer) int {
	sub := ""
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "":
		return gcRun(args, stdout, stderr)
	case "check":
		return gcCheck(args, stdout, stderr)
	case "explain", "scrub-status", "reset-marker", "reset-enforce":
		return gcTool(sub, args, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "stowhouse: unknown gc command %q\n%s", sub, gcUsage)
		return 2
	}
}

// gcEnv is what the gc commands open: the stores and a GC over them.
type gcEnv struct {
	gc    *gc.GC
	close func()
}

func openGC(ctx context.Context, cfg *config.Config, stderr io.Writer) (*gcEnv, error) {
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		return nil, err
	}
	bs, err := openBlobStore(ctx, cfg, ms)
	if err != nil {
		_ = ms.Close()
		return nil, err
	}
	if ps, ok := bs.(blob.PinnerSetter); ok {
		ps.SetPinner(server.StorePinner(ms, cfg.GC.PinTTL.Std()))
	}
	// The audit log goes where the server's goes, except stdout, which
	// carries the command's report.
	var out io.WriteCloser = nopWriteCloser{stderr}
	if cfg.Audit.Output != config.AuditStdout && cfg.Audit.Output != config.AuditStderr {
		if out, err = audit.OpenOutput(cfg.Audit.Output); err != nil {
			_ = bs.Close()
			_ = ms.Close()
			return nil, err
		}
	}
	rec, err := audit.New(audit.Options{Output: out, Store: ms})
	if err != nil {
		_ = out.Close()
		_ = bs.Close()
		_ = ms.Close()
		return nil, err
	}
	g, err := gc.New(gc.Options{Config: cfg.GC, Store: ms, Blobs: bs, Roots: []blob.Digest{server.ProbeDigest()}, Audit: rec})
	if err != nil {
		_ = out.Close()
		_ = bs.Close()
		_ = ms.Close()
		return nil, err
	}
	return &gcEnv{gc: g, close: func() {
		_ = rec.Close(context.Background())
		_ = out.Close()
		_ = bs.Close()
		_ = ms.Close()
	}}, nil
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// principal names the operator in the audit log and the run record.
func principal() string {
	if u := os.Getenv("USER"); u != "" {
		return "cli:" + u
	}
	return "cli"
}

func gcRun(args []string, stdout, stderr io.Writer) int {
	var del bool
	var force int64
	var report string
	cfg, code := loadConfig("gc", args, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&del, "delete", false, "delete blobs (default: dry run, which deletes nothing)")
		fs.Int64Var(&force, "force", 0, "override the safety brake; must equal the eligible count a dry run just reported")
		fs.StringVar(&report, "report", "", "write one JSON line per digest deleted (or, dry run, that would be) to this file")
	})
	if cfg == nil {
		return code
	}
	if force != 0 && !del {
		fmt.Fprintln(stderr, "stowhouse: -force needs -delete")
		return 2
	}
	req := gc.Request{Mode: meta.GCModeDryRun, Force: force, Trigger: gc.TriggerCLI, Principal: principal()}
	if del {
		req.Mode = meta.GCModeDelete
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
	env, err := openGC(ctx, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer env.close()
	rep, err := env.gc.Do(ctx, req)
	if errors.Is(err, gc.ErrBusy) {
		fmt.Fprintln(stderr, "stowhouse: another garbage collection run holds the lock")
		return exitBusy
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

func gcTool(sub string, args []string, stdout, stderr io.Writer) int {
	var rest []string
	cfg, code := loadConfigArgs("gc "+sub, args, stderr, sub == "explain", &rest)
	if cfg == nil {
		return code
	}
	var d blob.Digest
	if sub == "explain" {
		var err error
		if d, err = blob.ParseDigest(rest[0]); err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 2
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	env, err := openGC(ctx, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer env.close()
	switch sub {
	case "explain":
		x, err := env.gc.Explain(ctx, d)
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
		writeJSONOut(stdout, x)
		return 0
	case "scrub-status":
		st, err := env.gc.ScrubStatus(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
		writeJSONOut(stdout, st)
		return 0
	case "reset-marker":
		err = env.gc.ResetMarker(ctx, principal())
	default:
		err = env.gc.ResetEnforce(ctx, principal())
	}
	if errors.Is(err, gc.ErrBusy) {
		fmt.Fprintln(stderr, "stowhouse: a garbage collection run holds the lock")
		return exitBusy
	}
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "# %s done\n", sub)
	return 0
}

// gcCheck implements `stowhouse gc check`: every referenced blob is present
// and, with -verify, still has the content its digest names (ADR 0080).
func gcCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stowhouse gc check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "configuration file (required)")
	verify := fs.Bool("verify", false, "read every referenced blob, or the DIGESTs given, and compare the content with the digest")
	rate := fs.Int64("bytes-per-second", -1, "with -verify: the most to read, 0 for no limit (default gc.scrub.bytes_per_second)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rateSet := false
	fs.Visit(func(f *flag.Flag) { rateSet = rateSet || f.Name == "bytes-per-second" })
	if *path == "" || !*verify && (fs.NArg() > 0 || rateSet) || rateSet && *rate < 0 {
		fmt.Fprint(stderr, gcUsage)
		return 2
	}
	digests := make([]blob.Digest, fs.NArg())
	for i, a := range fs.Args() {
		var err error
		if digests[i], err = blob.ParseDigest(a); err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 2
		}
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	if !rateSet {
		*rate = cfg.GC.Scrub.BytesPerSecond
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	env, err := openGC(ctx, cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer env.close()
	if *verify {
		return gcVerify(ctx, env.gc, digests, *rate, stdout, stderr)
	}
	missing, err := env.gc.Check(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	if len(missing) > 0 {
		for _, m := range missing {
			fmt.Fprintln(stdout, m)
		}
		fmt.Fprintf(stderr, "stowhouse: %d referenced blobs are missing; delete runs are blocked until a check is clean\n", len(missing))
		return 1
	}
	fmt.Fprintln(stdout, "# no dangling references")
	return 0
}

// gcVerify writes one JSON line per problem to stdout and exits 1 when
// there is any, or when it could not finish.
func gcVerify(ctx context.Context, g *gc.GC, digests []blob.Digest, rate int64, stdout, stderr io.Writer) int {
	out := json.NewEncoder(stdout)
	out.SetEscapeHTML(false)
	rep, err := g.Verify(ctx, gc.VerifyRequest{Digests: digests, BytesPerSecond: rate, Principal: principal(),
		Report: func(p gc.Problem) error { return out.Encode(p) }})
	if rep.Unreferenced > 0 {
		fmt.Fprintf(stderr, "stowhouse: %d blobs could not be read, but nothing references them\n", rep.Unreferenced)
	}
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: verified %d blobs (%d bytes), then stopped: %v\n", rep.Blobs, rep.Bytes, err)
		return 1
	}
	if rep.Problems() > 0 {
		fmt.Fprintf(stderr, "stowhouse: verified %d blobs (%d bytes): %d do not match their digest, %d are missing, %d are unreadable\n",
			rep.Blobs, rep.Bytes, rep.Mismatched, rep.Missing, rep.Unreadable)
		if rep.Missing > 0 && len(digests) == 0 {
			fmt.Fprintln(stderr, "stowhouse: delete runs are blocked until a check finds no blob missing")
		}
		return 1
	}
	fmt.Fprintf(stdout, "# verified %d blobs (%d bytes), no problem found\n", rep.Blobs, rep.Bytes)
	return 0
}

// loadConfigArgs is loadConfig for a command that takes one positional
// argument (wantArg) or none, returned in rest.
func loadConfigArgs(name string, args []string, stderr io.Writer, wantArg bool, rest *[]string) (*config.Config, int) {
	fs := flag.NewFlagSet("stowhouse "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "configuration file (required)")
	if err := fs.Parse(args); err != nil {
		return nil, 2
	}
	want := 0
	if wantArg {
		want = 1
	}
	if *path == "" || fs.NArg() != want {
		fmt.Fprint(stderr, gcUsage)
		return nil, 2
	}
	*rest = fs.Args()
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return nil, 1
	}
	return cfg, 0
}

func writeJSONOut(w io.Writer, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(w, "%v\n", v)
		return
	}
	fmt.Fprintln(w, string(b))
}
