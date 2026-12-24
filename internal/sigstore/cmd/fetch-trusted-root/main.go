// Command fetch-trusted-root fetches the sigstore public-good trusted root
// through TUF, verifying the repository's metadata from the TUF root
// sigstore-go embeds, and writes it to -out. `make sigstore-trusted-root`
// runs it at release time to refresh the snapshot embedded in the binary
// (ADR 0025).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr, nil)) }

// run is main with its arguments, error output and TUF root (nil: the
// public-good one) as parameters, returning the exit code.
func run(args []string, stderr io.Writer, tufRoot []byte) int {
	fs := flag.NewFlagSet("fetch-trusted-root", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "file to write the trusted root to")
	url := fs.String("tuf-url", config.DefaultTUFURL, "TUF repository base URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" {
		fmt.Fprintln(stderr, "fetch-trusted-root: -out is required")
		return 2
	}
	b, err := sigstore.FetchTrustedRoot(sigstore.TUFOptions{URL: *url, Root: tufRoot})
	if err == nil {
		err = os.WriteFile(*out, b, 0o644) //nolint:gosec // A public file committed to the repository.
	}
	if err != nil {
		fmt.Fprintln(stderr, "fetch-trusted-root:", err)
		return 1
	}
	return 0
}
