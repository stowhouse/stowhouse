package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/client"
	"github.com/stowhouse/stowhouse/internal/sandboxsetup"
)

const sandboxUsage = `usage: stowhouse sandbox setup -url URL -profile NAME [flags]

Writes the configuration of npm, pip, uv, go, cargo, Maven, Gradle, NuGet, conda, RubyGems,
Bundler, Composer, helm, Terraform and the container clients, as far as the profile has a
repository of their format, into the home directory. The files hold the token and only their
owner may read them. For Linux.

A file that is there and was not written by this command stops it before anything is written.
Repeating the command, also with a new token, replaces what it wrote.

  -url URL              the server (default $STOWHOUSE_URL)
  -profile NAME         the profile, of "profiles" in the server's configuration
  -token-env NAME       variable holding the token (default STOWHOUSE_TOKEN)
  -token-file FILE      or the file holding it, "-" for stdin
  -id-token-env NAME    or the variable, or file, holding a workload's OIDC token, which is
  -id-token-file FILE   traded for a stowhouse token first
  -home DIR             the home directory (default: the user's)
  -move-aside           rename files that are in the way to NAME.before-stowhouse
  -env-only             write only ~/.config/stowhouse/env, which sets STOWHOUSE_URL and
                        STOWHOUSE_TOKEN when a shell reads it; no client is configured
  -allow-incomplete     go on when the token may not read every repository of the profile, or
                        one is not there; their clients keep asking the public registries
  -dry-run              say what would be written, and write nothing
  -allow-plain-http     send the token over plain http to another machine

The token is never an argument and is not printed. Exit status: 0 done; 1 an error, or a file
in the way; 2 usage.
`

// sandboxOptions are the flags of `stowhouse sandbox setup`.
type sandboxOptions struct {
	profile, home, idTokenEnv, idTokenFile string
	moveAside, envOnly, allowIncomplete    bool
}

var sandboxCommands = map[string]artifactCommand{
	"setup": {0, -1, func(fs *flag.FlagSet, o *artifactOptions) {
		s := &o.sandbox
		fs.StringVar(&s.profile, "profile", "", "")
		fs.StringVar(&s.home, "home", "", "")
		fs.StringVar(&s.idTokenEnv, "id-token-env", "", "")
		fs.StringVar(&s.idTokenFile, "id-token-file", "", "")
		fs.BoolVar(&s.moveAside, "move-aside", false, "")
		fs.BoolVar(&s.envOnly, "env-only", false, "")
		fs.BoolVar(&s.allowIncomplete, "allow-incomplete", false, "")
		fs.BoolVar(&o.dryRun, "dry-run", false, "")
	}, sandboxSetup},
}

// sandboxCmd implements `stowhouse sandbox` (ADR 0135), a client of a running
// server.
func sandboxCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return clientCommands{name: "sandbox", usage: sandboxUsage, commands: sandboxCommands}.main(args, stdin, stdout, stderr)
}

// sandboxOS is the system the files are for. Replaced by tests.
var sandboxOS = runtime.GOOS

func sandboxSetup(ctx context.Context, r *artifactRun, args []string) error {
	o := r.sandbox
	switch {
	case len(args) > 0:
		return usageError{fmt.Errorf("sandbox setup takes no arguments, and was given %d", len(args))}
	case o.profile == "":
		return usageError{errors.New("the profile is not named: give -profile")}
	case o.idTokenEnv != "" && o.idTokenFile != "":
		return usageError{errors.New("-id-token-env and -id-token-file exclude each other")}
	case r.json:
		return usageError{errors.New("sandbox setup has no -json")}
	case sandboxOS != "linux":
		return errors.New("the files are written where clients look for them on Linux, and this is " + sandboxOS)
	}
	c, token := r.c, r.token
	if o.idTokenEnv != "" || o.idTokenFile != "" {
		id, from, err := readToken(o.idTokenEnv, o.idTokenFile, nil)
		if err == nil && id == "" {
			err = fmt.Errorf("%s holds no token", from)
		}
		if err != nil {
			return err
		}
		if c, err = r.clientWith(id); err != nil {
			return err
		}
		if token, err = c.ExchangeToken(ctx); err != nil {
			return fmt.Errorf("the token exchange: %w", err)
		}
		if c, err = r.clientWith(token); err != nil {
			return err
		}
	}
	if token == "" {
		return errors.New("there is no token: set STOWHOUSE_TOKEN, or give -token-env, -token-file, -id-token-env or -id-token-file")
	}
	if err := sandboxsetup.CheckToken(token); err != nil {
		return err
	}
	cfg, err := c.Profile(ctx, o.profile)
	if err != nil {
		return fmt.Errorf("profile %s: %w", o.profile, err)
	}
	if !cfg.Complete {
		const what = "the profile has a repository that this token may not read or that is not there"
		if !o.allowIncomplete {
			return errors.New(what + ", so a package client would keep asking its public registry; -allow-incomplete goes on without it")
		}
		fmt.Fprintf(r.stderr, "stowhouse: %s; its client is not configured\n", what)
	}
	if o.home == "" {
		if o.home, err = os.UserHomeDir(); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(o.home)
	if err != nil {
		return err
	}
	defer root.Close()
	plan, err := sandboxsetup.New(root, sandboxsetup.Options{Config: cfg, Token: token, EnvOnly: o.envOnly, MoveAside: o.moveAside})
	if err != nil {
		return err
	}
	fmt.Fprintf(r.stdout, "profile %s: clients are pointed at %s\n", printable(cfg.Profile), printable(cfg.URL))
	for _, s := range plan.Steps {
		fmt.Fprintf(r.stdout, "%s: %s\n", s.Action, "~/"+s.Path)
	}
	if !o.envOnly {
		for _, repo := range cfg.Repositories {
			if len(repo.Files) > 0 {
				continue
			}
			var titles []string
			for _, s := range repo.Snippets {
				titles = append(titles, s.Title+" ("+s.Where+")")
			}
			fmt.Fprintln(r.stdout, printable("not configured: "+repo.Format+" (repository "+repo.Repository+"), by hand: "+strings.Join(titles, ", ")))
		}
	}
	warnings := plan.Warnings(os.LookupEnv)
	warnings = append(warnings, plan.PlatformWarnings(runtime.GOOS)...)
	slices.Sort(warnings)
	for _, w := range slices.Compact(warnings) {
		fmt.Fprintf(r.stderr, "stowhouse: warning: %s\n", w)
	}
	if conflicts := plan.Conflicts(); len(conflicts) > 0 {
		for _, s := range conflicts {
			fmt.Fprintf(r.stderr, "stowhouse: ~/%s %s\n", s.Path, s.Why)
		}
		return errors.New("nothing was written; -move-aside renames the files that are in the way")
	}
	if r.dryRun {
		fmt.Fprintln(r.stdout, "dry run: nothing was written")
		return nil
	}
	return plan.Apply()
}

// clientWith is a client of the same server with another token.
func (r *artifactRun) clientWith(token string) (*client.Client, error) {
	return client.New(client.Options{URL: r.url, Token: token, AllowHTTP: r.allowHTTP, Agent: "stowhouse-sandbox/" + version})
}
