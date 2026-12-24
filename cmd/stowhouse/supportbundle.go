package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/supportbundle"
)

// supportBundleCmd implements `stowhouse support-bundle` (ADR 0117). It
// reads the database without migrating it, and the running server's metrics
// over HTTP. A part it cannot read is reported and left out.
func supportBundleCmd(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: stowhouse support-bundle -config FILE -out FILE|- [-server URL] [-metrics-token-env NAME]\n"
	var out, tokenEnv string
	o := supportbundle.Options{BuildInfo: versionString()}
	cfg, code := loadConfig("support-bundle", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&out, "out", "", "ZIP file to create (mode 0600; an existing file is never replaced), or - for stdout")
		fs.StringVar(&o.Server, "server", "", "base URL of the running server, for its metrics (default: server.listen on this machine)")
		fs.StringVar(&tokenEnv, "metrics-token-env", "", "environment variable holding a token for the metrics, with metrics.require_token")
	})
	if cfg == nil {
		return code
	}
	if out == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if tokenEnv != "" {
		if o.MetricsToken = os.Getenv(tokenEnv); o.MetricsToken == "" {
			fmt.Fprintf(stderr, "stowhouse: environment variable %s, which should hold the token for the metrics, is unset or empty\n", tokenEnv)
			return 1
		}
	}
	o.Config = cfg
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Built whole before the file exists, so none is left half written. Its
	// size is bounded by the metrics' limit.
	var buf bytes.Buffer
	parts, err := supportbundle.Build(ctx, &buf, o)
	if err == nil {
		if out == "-" {
			_, err = stdout.Write(buf.Bytes())
		} else {
			err = writeNew(out, buf.Bytes())
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	for _, p := range parts {
		if p.Err != nil {
			fmt.Fprintf(stderr, "stowhouse: warning: %s is left out: %v\n", p.Name, p.Err)
		}
	}
	fmt.Fprintln(stderr, "stowhouse: the support bundle holds no secrets, but it names your repositories, hosts and rules. Read it before you send it.")
	return 0
}

// writeNew writes b to a file it creates, mode 0600. O_EXCL refuses
// whatever is at path, a dangling link too.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // The operator names the file.
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path) // Created above.
		return err
	}
	return nil
}
