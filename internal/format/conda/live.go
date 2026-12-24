package conda

import (
	"context"
	"os"
	"time"

	"github.com/stowhouse/stowhouse/internal/live"
)

const (
	// patience is how long a request waits for a newer index when there is
	// an older one to serve: conda's own read timeout is a minute, and a
	// client is better served with what was true minutes ago than with
	// none.
	patience = 10 * time.Second
	// downloadPatience is patience for the index a download is looked up
	// in: a client downloads hundreds of packages, one after the other.
	downloadPatience = time.Second
)

// builds bounds the indexes the process reads or writes at once. Each
// takes a core, and the memory of a catalog's entries.
//
// hostedBuilds are those of hosted channels, which are small and read
// straight after a publish: they do not queue behind the half minute a
// large public channel takes.
var (
	builds       = make(chan struct{}, 2)
	hostedBuilds = make(chan struct{}, 2)
)

// building runs fn as one of slots, builds or hostedBuilds.
func building(ctx context.Context, slots chan struct{}, fn func() error) error {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
		return fn()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// unnamedFile is live.UnnamedFile.
func unnamedFile(what string) (*os.File, error) { return live.UnnamedFile("conda-" + what) }
