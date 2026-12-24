package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/migrate"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

const migrateUsage = `usage: stowhouse migrate nexus|artifactory -config FILE -url URL [credentials] [flags]
       stowhouse migrate nexus|artifactory -people -url URL [credentials]

It copies repositories from another registry. For the schema migrations of
stowhouse's own database, see "stowhouse migrate status -config FILE".

Without -apply it prints a plan and changes nothing.

credentials of the source, sent to the host of -url only:
  -user-env NAME -password-env NAME   environment variables of a username and password (or user token)
  -token-env NAME                     environment variable of a bearer token
  -credentials-file FILE              a file of one line, USER:PASSWORD
  -allow-plain-http                   send them over plain http to another machine
  -allow-redirect-host HOST           let the source redirect downloads to HOST, without credentials (repeatable)

what is migrated:
  -repos a,b                          only these repositories of the source
  -map SRC=DST                        call the source's repository SRC DST here (repeatable)
  -proxy-credentials REPO=USERENV:PASSENV or REPO=TOKENENV
                                      variables of the server with a proxy's upstream credentials (repeatable)
  -definitions                        repository definitions only, no content

how:
  -apply                              create the repositories and copy the content
  -on-conflict skip|replace           what to do with content the target holds differently (default skip)
  -skip-publish-policy                do not judge content by the target's promote and publish rules (audited)
  -ignore-quota                       do not refuse content over a repository's quota (audited)
  -concurrency N                      files read from the source at a time (default 4)
  -report FILE                        write one JSON line per file
  -repositories-out FILE              write the definitions as a repositories: list for the configuration file
  -people                             list what the source's accounts may do, and stop
`

// migrateCmd implements `stowhouse migrate` (ADR 0074): it reads a Nexus or
// an Artifactory and writes to the database and blob store directly, as
// `stowhouse import` does, under the same cluster lock. Exit status 3 means
// an import or another migration holds it.
func migrateCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "nexus" && args[0] != "artifactory" {
		fmt.Fprint(stderr, migrateUsage)
		return 2
	}
	var cfgPath, userEnv, passwordEnv, tokenEnv, credentialsFile, repos, onConflict, report, definitions string
	var redirectHosts, mappings, proxyCredentials listFlag
	var people bool
	var co migrate.ClientOptions
	var o migrate.Options
	fs := flag.NewFlagSet("stowhouse migrate "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, migrateUsage) }
	fs.StringVar(&cfgPath, "config", "", "")
	fs.StringVar(&co.URL, "url", "", "")
	fs.StringVar(&userEnv, "user-env", "", "")
	fs.StringVar(&passwordEnv, "password-env", "", "")
	fs.StringVar(&tokenEnv, "token-env", "", "")
	fs.StringVar(&credentialsFile, "credentials-file", "", "")
	fs.BoolVar(&co.AllowHTTP, "allow-plain-http", false, "")
	fs.Var(&redirectHosts, "allow-redirect-host", "")
	fs.StringVar(&repos, "repos", "", "")
	fs.Var(&mappings, "map", "")
	fs.Var(&proxyCredentials, "proxy-credentials", "")
	fs.BoolVar(&o.DefinitionsOnly, "definitions", false, "")
	fs.BoolVar(&o.Apply, "apply", false, "")
	fs.StringVar(&onConflict, "on-conflict", string(bundle.ConflictSkip), "")
	fs.BoolVar(&o.SkipPublishPolicy, "skip-publish-policy", false, "")
	fs.BoolVar(&o.IgnoreQuota, "ignore-quota", false, "")
	fs.IntVar(&o.Concurrency, "concurrency", migrate.DefaultConcurrency, "")
	fs.StringVar(&report, "report", "", "")
	fs.StringVar(&definitions, "repositories-out", "", "")
	fs.BoolVar(&people, "people", false, "")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	usageError := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "stowhouse: "+format+"\n", a...)
		return 2
	}
	switch {
	case co.URL == "" || cfgPath == "" && !people || fs.NArg() != 0:
		fmt.Fprint(stderr, migrateUsage)
		return 2
	case people && o.Apply:
		return usageError("-people only reports: it cannot be combined with -apply")
	case o.Concurrency < 1 || o.Concurrency > migrate.MaxConcurrency:
		return usageError("-concurrency is 1 to %d", migrate.MaxConcurrency)
	}
	o.OnConflict = bundle.OnConflict(onConflict)
	if o.OnConflict != bundle.ConflictSkip && o.OnConflict != bundle.ConflictReplace {
		return usageError("-on-conflict %q is not skip or replace", onConflict)
	}
	for _, r := range strings.Split(repos, ",") {
		if r = strings.TrimSpace(r); r != "" {
			o.Repos = append(o.Repos, r)
		}
	}
	var err error
	if o.Map, err = parseMappings(mappings); err != nil {
		return usageError("%v", err)
	}
	if o.UpstreamCredentials, err = parseProxyCredentials(proxyCredentials); err != nil {
		return usageError("%v", err)
	}
	if co.Credentials, err = sourceCredentials(userEnv, passwordEnv, tokenEnv, credentialsFile); err != nil {
		return usageError("%v", err)
	}
	co.RedirectHosts, co.Version = redirectHosts, version
	if o.Client, err = migrate.NewClient(co); err != nil {
		return usageError("%v", err)
	}
	o.Source = migrate.NewNexus(o.Client)
	if args[0] == "artifactory" {
		o.Source = migrate.NewArtifactory(o.Client)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fail := func(err error) int {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	if people {
		if err := printPeople(ctx, stdout, o.Source); err != nil {
			return fail(err)
		}
		return 0
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fail(err)
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	o.Config, o.PinTTL, o.Logger = cfg, cfg.GC.PinTTL.Std(), log
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = ms.Close() }()
	o.Store = ms
	if o.Apply {
		bs, err := openBlobStore(ctx, cfg, ms)
		if err != nil {
			return fail(err)
		}
		defer func() { _ = bs.Close() }()
		if ps, ok := bs.(blob.PinnerSetter); ok {
			ps.SetPinner(server.StorePinner(ms, o.PinTTL))
		}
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
		o.Blobs, o.Audit, o.Engines = bs, rec, bundle.PolicyEngines(ms, provenance.NewFacts(ms, bs, roots), sbom.NewLicenceFacts(ms, bs))
	}
	closeReport := func() error { return nil }
	if report != "" {
		f, err := os.OpenFile(report, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // The operator names the report file.
		if err != nil {
			return fail(err)
		}
		w := bufio.NewWriter(f)
		enc := json.NewEncoder(w)
		o.Detail = func(it migrate.Item) error { return enc.Encode(it) }
		closeReport = func() error { return errors.Join(w.Flush(), f.Close()) }
	}

	rep, err := migrate.Run(ctx, o)
	if cerr := closeReport(); cerr != nil {
		err = errors.Join(err, fmt.Errorf("writing %s: %w", report, cerr))
	}
	if rep != nil && rep.Repositories != nil {
		printMigrateReport(stdout, rep)
		if definitions != "" {
			b, derr := rep.Definitions()
			if derr == nil {
				derr = os.WriteFile(definitions, b, 0o600)
			}
			err = errors.Join(err, derr)
		}
	}
	switch {
	case errors.Is(err, migrate.ErrLocked):
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return exitBusy
	case err != nil:
		fmt.Fprintf(stderr, "stowhouse: migration stopped: %v\n", err)
		return 1
	case o.Apply && rep.Incomplete():
		fmt.Fprintln(stderr, "stowhouse: some content was not migrated (see the report)")
		return 1
	}
	return 0
}

// maxCredentialsFile bounds a -credentials-file.
const maxCredentialsFile = 64 << 10

// sourceCredentials reads the source's credentials from the one place
// named. Errors never hold a value.
func sourceCredentials(userEnv, passwordEnv, tokenEnv, file string) (migrate.Credentials, error) {
	var c migrate.Credentials
	ways := 0
	for _, used := range []bool{userEnv != "" || passwordEnv != "", tokenEnv != "", file != ""} {
		if used {
			ways++
		}
	}
	if ways > 1 {
		return c, errors.New("name the source's credentials one way: -user-env and -password-env, -token-env, or -credentials-file")
	}
	env := func(flagName, name string, dst *string) error {
		if name == "" {
			return fmt.Errorf("-user-env and -password-env go together: %s is missing", flagName)
		}
		if *dst = os.Getenv(name); *dst == "" {
			return fmt.Errorf("%s names the environment variable %q, which is not set", flagName, name)
		}
		return nil
	}
	switch {
	case ways == 0:
		return c, nil
	case tokenEnv != "":
		return c, env("-token-env", tokenEnv, &c.Token)
	case file == "":
		return c, errors.Join(env("-user-env", userEnv, &c.Username), env("-password-env", passwordEnv, &c.Password))
	}
	f, err := os.Open(file) //nolint:gosec // The operator names the file.
	if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxCredentialsFile))
	if err != nil {
		return c, err
	}
	line := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	var ok bool
	if c.Username, c.Password, ok = strings.Cut(line, ":"); !ok || c.Username == "" || c.Password == "" || strings.ContainsAny(line, "\r\n") {
		return migrate.Credentials{}, fmt.Errorf("%s is not one line USER:PASSWORD", file)
	}
	return c, nil
}

// parseProxyCredentials parses repeated REPO=USERENV:PASSENV and
// REPO=TOKENENV values.
func parseProxyCredentials(vals []string) (map[string]migrate.UpstreamCredential, error) {
	out := map[string]migrate.UpstreamCredential{}
	for _, v := range vals {
		repo, envs, ok := strings.Cut(v, "=")
		if !ok || repo == "" || envs == "" {
			return nil, fmt.Errorf("-proxy-credentials %q is not REPO=USERENV:PASSENV or REPO=TOKENENV", v)
		}
		if _, dup := out[repo]; dup {
			return nil, fmt.Errorf("-proxy-credentials names repository %q twice", repo)
		}
		user, pass, both := strings.Cut(envs, ":")
		switch {
		case !both:
			out[repo] = migrate.UpstreamCredential{TokenEnv: envs}
		case user == "" || pass == "":
			return nil, fmt.Errorf("-proxy-credentials %q is not REPO=USERENV:PASSENV or REPO=TOKENENV", v)
		default:
			out[repo] = migrate.UpstreamCredential{UsernameEnv: user, PasswordEnv: pass}
		}
	}
	return out, nil
}

// printMigrateReport writes what a run did or would do. Names, paths and
// reasons come from the source: quoted.
func printMigrateReport(w io.Writer, rep *migrate.Report) {
	what := "PLAN, nothing was changed (run with -apply)"
	if rep.Applied {
		what = "applied"
	}
	fmt.Fprintf(w, "%s %q: %s\n", rep.Product, rep.Version, what)
	for _, r := range rep.Repositories {
		fmt.Fprintf(w, "%s %q (%q %q)", r.Action, r.Source.Name, r.Source.Format, r.Source.Kind)
		if r.Format != "" && r.Target != "" {
			fmt.Fprintf(w, " as %s, %s %s", quoteUnless(r.Target), r.Format, r.Type)
		}
		if r.Reason != "" {
			fmt.Fprintf(w, ": %q", r.Reason)
		}
		fmt.Fprintln(w)
		for _, n := range r.Notes {
			fmt.Fprintf(w, "  note: %q\n", n)
		}
		c := r.Content
		if c == nil {
			continue
		}
		unsized := ""
		if c.Unsized > 0 {
			unsized = fmt.Sprintf(", %d of unknown size", c.Unsized)
		}
		fmt.Fprintf(w, "  %d files, %d bytes%s: %d already held", c.Files, c.Bytes, unsized, c.Held)
		if rep.Applied {
			fmt.Fprintf(w, ", %d copied (%d bytes), %d refused, %d dist-tags", c.Copied, c.CopiedBytes, c.Refused, c.Tags)
		} else {
			fmt.Fprintf(w, ", %d to copy (%d bytes)", c.Planned, c.PlannedBytes)
		}
		fmt.Fprintf(w, ", %d conflicts, %d failed, %d unsupported; %d generated files left out\n", c.Conflicts, c.Failed, c.Unsupported, c.Generated)
	}
	for _, i := range rep.Items {
		fmt.Fprintf(w, "  %s: %q %q: %q\n", i.Status, i.Repo, i.Path, i.Reason)
	}
	if rep.MoreItems > 0 {
		fmt.Fprintf(w, "  and %d more: -report FILE has every one\n", rep.MoreItems)
	}
}

// quoteUnless quotes a name that may be the source's own, when it is not a
// repository name.
func quoteUnless(s string) string {
	if q := fmt.Sprintf("%q", s); q != `"`+s+`"` || strings.ContainsAny(s, " \t") {
		return q
	}
	return s
}

// printPeople lists the source's grants with the closest role of each.
func printPeople(ctx context.Context, w io.Writer, src migrate.Source) error {
	fmt.Fprintln(w, "# What the source's accounts may do. Nothing was created: passwords cannot be read from the source.")
	return src.People(ctx, func(g migrate.Grant) error {
		realm := ""
		if g.Realm != "" {
			realm = fmt.Sprintf(" (%q)", g.Realm)
		}
		if g.Disabled {
			realm += " disabled"
		}
		if g.Repository == "" {
			_, err := fmt.Fprintf(w, "%s %q%s: no grant on a repository\n", g.Kind, g.Account, realm)
			return err
		}
		role := g.Role
		if role == "" {
			role = "no close role"
		}
		_, err := fmt.Fprintf(w, "%s %q%s: %q: %s (%q)\n", g.Kind, g.Account, realm, g.Repository, role, g.Actions)
		return err
	})
}
