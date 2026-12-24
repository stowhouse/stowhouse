package policy

import (
	"context"
	"sync"
)

type captureKey struct{}

// Captured is one artifact-stage result a Capture collected.
type Captured struct {
	// Repo is the repository whose engine evaluated.
	Repo string
	// Result is what Evaluate or EvaluateUpload returned.
	Result Result
	// Version reports an Engine.Evaluate, which judges a version; false
	// is an Engine.EvaluateUpload, which judges one file's upload time.
	Version bool
	// Info are the version facts the handler's Provider gave Evaluate
	// (asked for the capture when no rule asked, as on a decision cache
	// hit), and InfoErr the Provider's error: what the repository's own
	// rules judged the version by. Both zero for an EvaluateUpload.
	Info    VersionInfo
	InfoErr error
}

// Capture collects the results of the artifact-stage evaluations made
// under its context: every Engine.Evaluate (a cached decision included)
// and Engine.EvaluateUpload, in the order they returned. A caller that
// runs a repository's own handler in process, as promotion from a proxy's
// cache does (ADR 0035), reads from it which rule refused and why, and
// that the handler judged the request at all. It is safe for concurrent
// use.
type Capture struct {
	mu  sync.Mutex
	got []Captured
}

// WithCapture returns ctx carrying a new Capture, and the Capture.
func WithCapture(ctx context.Context) (context.Context, *Capture) {
	c := &Capture{}
	return context.WithValue(ctx, captureKey{}, c), c
}

// Results returns what was collected so far.
func (c *Capture) Results() []Captured {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Captured(nil), c.got...)
}

// capture hands res, an artifact-stage result of repo's engine, to ctx's
// Capture, if it carries one, with the version facts f holds (nil for an
// EvaluateUpload).
func capture(ctx context.Context, repo string, res Result, f *versionFacts) {
	c, ok := ctx.Value(captureKey{}).(*Capture)
	if !ok {
		return
	}
	got := Captured{Repo: repo, Result: res}
	if f != nil {
		got.Version = true
		got.Info, got.InfoErr = f.get(ctx, res.Coordinates)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, got)
}
