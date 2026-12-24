package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/blobmove"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const blobsUsage = `usage:
  stowhouse blobs copy -config FILE [-parallel N] [-bytes-per-second N]
  stowhouse blobs check -config FILE
`

// blobsProgress is how often blobs copy says how far it is; a variable for
// tests.
var blobsProgress = 10 * time.Second

// openBlobStore opens the blob store of cfg, or the two of a move (ADR
// 0121), as every command must that reads or writes blobs.
func openBlobStore(ctx context.Context, cfg *config.Config, ms meta.Store) (blob.Store, error) {
	return blobmove.Open(ctx, blobmove.Options{Storage: &cfg.Storage, Meta: ms, OpenBlobs: openBlobs})
}

// blobsCmd implements `stowhouse blobs`: moving the blobs to another store.
func blobsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "copy" && args[0] != "check" {
		fmt.Fprint(stderr, blobsUsage)
		return 2
	}
	req := blobmove.Request{CheckOnly: args[0] == "check", Parallel: 4, ProgressEvery: blobsProgress}
	cfg, code := loadConfig("blobs "+args[0], args[1:], stderr, func(fs *flag.FlagSet) {
		if req.CheckOnly {
			return
		}
		fs.IntVar(&req.Parallel, "parallel", req.Parallel, "how many blobs to copy at once")
		fs.Int64Var(&req.BytesPerSecond, "bytes-per-second", 0, "the most to read from the old store, over all blobs; 0 for no limit")
	})
	if cfg == nil {
		return code
	}
	if req.Parallel < 1 || req.Parallel > 256 || req.BytesPerSecond < 0 {
		fmt.Fprintln(stderr, "stowhouse: -parallel must be from 1 to 256, and -bytes-per-second not negative")
		return 2
	}
	req.Progress = func(p blobmove.Progress) {
		fmt.Fprintf(stderr, "stowhouse: copied %d of %d blobs, read %d of %d bytes, %d failed\n", p.Blobs, p.TotalBlobs, p.Bytes, p.TotalBytes, p.Failed)
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	if cfg.Storage.BlobMove.Other() == nil {
		return fail(blobmove.ErrNoMove)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
	m, err := blobmove.NewMover(&cfg.Storage, ms, bs)
	if err != nil {
		return fail(err)
	}
	rep, err := m.Run(ctx, req)
	if errors.Is(err, blobmove.ErrBusy) {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return exitBusy
	}
	writeJSONOut(stdout, rep)
	if err != nil {
		if !req.CheckOnly {
			fmt.Fprintf(stderr, "stowhouse: stopped after %d blobs (%d bytes); run it again to go on\n", rep.Copied, rep.CopiedBytes)
		}
		return fail(err)
	}
	fmt.Fprintf(stderr, "stowhouse: %s\n", rep.Verdict)
	if !rep.OK {
		return 1
	}
	return 0
}
