package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/client"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/lockfile"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// Exit statuses of `stowhouse policy explain`, beside 0 (every version is
// allowed), 1 (an error, or a version the repository does not have or
// could not judge) and 2 (usage).
const (
	exitRefused = 4
	exitUnknown = 5
)

const policyUsage = `usage: stowhouse policy explain -url URL -repo NAME [-token-env NAME | -token-file FILE] [-fetch]
       [-lockfile FILE ...] [-lockfile-format FORMAT] [-registry HOST ...] [-skip PATTERN ...]
       [-allow-unknown] [-allow-plain-http] [-json] [COORDINATES ... | -]

Coordinates are "npm:@types/node@22.0.0"; "-" reads one per line from stdin.
Lockfiles: package-lock.json and npm-shrinkwrap.json (version 2, 3), pnpm-lock.yaml (6, 9),
uv.lock, poetry.lock, requirements*.txt, go.sum, Cargo.lock, Gemfile.lock.
The token is read from $STOWHOUSE_TOKEN unless a flag says otherwise, never from an argument.
It is sent over plain http to another machine only with -allow-plain-http.

Exit status: 0 every version is allowed; 4 one is refused; 5 none is refused but one is
unknown, or a lockfile's packages are all skipped (see -fetch, -allow-unknown); 1 an error, or a version that is not found; 2 usage.
`

// policyCmd implements `stowhouse policy explain` (ADR 0091), a client of
// POST /api/v1/policy/evaluate: unlike the commands that take -config it
// needs no access to the server's database.
func policyCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "explain" {
		if len(args) > 0 {
			fmt.Fprintf(stderr, "stowhouse: unknown policy command %q\n", args[0])
		}
		fmt.Fprint(stderr, policyUsage)
		return 2
	}
	o, code := parseExplain(args[1:], stderr)
	if o == nil {
		return code
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "stowhouse: %s\n", printable(err.Error()))
		return 1
	}
	token, err := o.readToken()
	if err != nil {
		return fail(err)
	}
	in, err := o.read(stdin)
	if err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Plain http was always taken here, for a server behind a TLS proxy.
	c, err := client.New(client.Options{URL: o.base.String(), Token: token, AllowHTTP: true, Agent: "stowhouse-policy-explain"})
	if err != nil {
		return fail(err)
	}
	rep := explainReport{Repo: o.repo, Fetch: o.fetch, Summary: map[evaluate.Outcome]int{}, Results: []evaluate.Result{}, Skipped: in.skipped}
	for part := range evaluate.Chunks(in.coordinates, o.fetch) {
		res, err := evaluateOn(ctx, c, o.repo, o.fetch, part)
		if err != nil {
			return fail(err)
		}
		rep.Results = append(rep.Results, res...)
	}
	for _, r := range rep.Results {
		rep.Summary[r.Outcome]++
	}
	if o.json {
		writeJSONOut(stdout, rep)
	} else {
		rep.print(stdout)
	}
	code = rep.exit(o.allowUnknown)
	if in.unasked && len(rep.Results) == 0 {
		fmt.Fprintln(stderr, "stowhouse: nothing was evaluated: every package was skipped; -registry names a registry whose packages come through the repository")
		if !o.allowUnknown {
			code = exitUnknown
		}
	}
	return code
}

type explainOptions struct {
	base             *url.URL
	repo             string
	tokenEnv         string
	tokenFile        string
	lockfiles        listFlag
	format           lockfile.Format
	hosts, skip      listFlag
	args             []string
	fetch            bool
	allowUnknown     bool
	allowPlainHTTP   bool
	json             bool
	tokenEnvExplicit bool
}

const defaultTokenEnv = "STOWHOUSE_TOKEN" //nolint:gosec // A variable's name.

func parseExplain(args []string, stderr io.Writer) (*explainOptions, int) {
	o := &explainOptions{}
	var rawURL, format string
	fs := flag.NewFlagSet("stowhouse policy explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&rawURL, "url", "", "base URL of the server, such as https://stowhouse.example.com (required)")
	fs.StringVar(&o.repo, "repo", "", "repository or group the versions would be installed through (required)")
	fs.StringVar(&o.tokenEnv, "token-env", defaultTokenEnv, "environment variable holding a token that may read the repository")
	fs.StringVar(&o.tokenFile, "token-file", "", "file holding the token, instead of -token-env")
	fs.Var(&o.lockfiles, "lockfile", "ask about the versions this lockfile installs (repeatable)")
	fs.StringVar(&format, "lockfile-format", "", fmt.Sprintf("format of the lockfiles, where the name does not say it: one of %v", lockfile.Formats()))
	fs.Var(&o.hosts, "registry", "host whose packages also come through the repository, where a lockfile names it (repeatable); the server's own and the public registries' do")
	fs.Var(&o.skip, "skip", "leave out packages matching this pattern, such as \"@acme/*\" (repeatable), and say so")
	fs.BoolVar(&o.fetch, "fetch", false, "let the server fetch metadata it does not have, or has only an old copy of, from the upstream")
	fs.BoolVar(&o.allowUnknown, "allow-unknown", false, "exit with status 0 also when a version is unknown")
	fs.BoolVar(&o.allowPlainHTTP, "allow-plain-http", false, "send the token over plain http to another machine")
	fs.BoolVar(&o.json, "json", false, "print the outcome as one JSON object")
	if err := fs.Parse(args); err != nil {
		return nil, 2
	}
	usage := func(format string, a ...any) (*explainOptions, int) {
		fmt.Fprintf(stderr, "stowhouse: "+format+"\n%s", append(a, policyUsage)...)
		return nil, 2
	}
	o.args, o.format = fs.Args(), lockfile.Format(format)
	fs.Visit(func(f *flag.Flag) { o.tokenEnvExplicit = o.tokenEnvExplicit || f.Name == "token-env" })
	u, err := url.Parse(rawURL)
	switch {
	case rawURL == "" || o.repo == "" || len(o.args) == 0 && len(o.lockfiles) == 0:
		return usage("-url, -repo and a lockfile or coordinates are needed")
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "":
		return usage("-url is not an http or https URL")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return usage("-url takes no user, query or fragment; the token is read from the environment or a file")
	case u.Scheme == "http" && !config.IsLoopbackHost(u.Hostname()) && !o.allowPlainHTTP:
		return usage("-url is plain http: the token would cross the network readable; use https, or -allow-plain-http")
	case o.tokenFile != "" && o.tokenEnvExplicit:
		return usage("-token-env and -token-file exclude each other")
	case format != "" && !slices.Contains(lockfile.Formats(), o.format):
		return usage("unknown -lockfile-format %q", format)
	}
	for _, p := range o.skip {
		if err := config.ValidatePathPattern(p); err != nil {
			return usage("-skip %q: %v", p, err)
		}
	}
	o.base = u
	return o, 0
}

// readToken returns the token; no error repeats it.
func (o *explainOptions) readToken() (string, error) {
	tok, from, err := readToken(o.tokenEnv, o.tokenFile, nil)
	if err == nil && tok == "" {
		err = fmt.Errorf("%s is empty: it must hold a token that may read repository %s", from, o.repo)
	}
	return tok, err
}

// readToken returns the token in file, or without one in the environment
// variable env, "" when that is empty, and where it was looked for. The file
// "-" is stdin, when that is not nil. No error repeats the token.
func readToken(env, file string, stdin io.Reader) (tok, from string, err error) {
	tok, from = os.Getenv(env), "environment variable "+env
	if file != "" {
		from = "token file " + file
		in := stdin
		if file != "-" || stdin == nil {
			f, err := os.Open(file) //nolint:gosec // The caller names the file.
			if err != nil {
				return "", from, err
			}
			defer f.Close()
			in = f
		}
		b, err := io.ReadAll(io.LimitReader(in, oidc.MaxJWTLength+3))
		if err != nil {
			return "", from, fmt.Errorf("%s: %w", from, err)
		}
		tok = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	}
	if tok != "" && !auth.ValidToken(tok) && !oidc.LooksLikeJWT(tok) {
		return "", from, fmt.Errorf("%s holds no token: one is 1 to %d printable ASCII characters with no whitespace, or a workload identity token", from, auth.MaxTokenLength)
	}
	return tok, from, nil
}

// explainSkipped is a dependency of a lockfile not asked about.
type explainSkipped struct {
	Lockfile string `json:"lockfile,omitempty"`
	lockfile.Skipped
}

type explainInput struct {
	coordinates []string
	skipped     []explainSkipped
	// unasked is whether a lockfile's package was skipped other than by
	// -skip.
	unasked bool
}

// read collects the versions to ask about, each once, in order.
func (o *explainOptions) read(stdin io.Reader) (explainInput, error) {
	in := explainInput{skipped: []explainSkipped{}}
	seen := map[string]bool{}
	add := func(from string, i evaluate.Item) {
		s := i.String()
		if seen[s] {
			return
		}
		seen[s] = true
		for _, p := range o.skip {
			if config.MatchPathPattern(p, i.Coordinates.Name) {
				in.skipped = append(in.skipped, explainSkipped{from, lockfile.Skipped{Name: s, Reason: "matches -skip " + p}})
				return
			}
		}
		in.coordinates = append(in.coordinates, s)
	}
	for _, name := range o.lockfiles {
		l, err := o.readLockfile(name)
		if err != nil {
			return in, fmt.Errorf("%s: %w", name, err)
		}
		for _, c := range l.Packages {
			add(name, evaluate.Item{Coordinates: c})
		}
		for _, s := range l.Skipped {
			in.skipped = append(in.skipped, explainSkipped{name, s})
			in.unasked = true
		}
	}
	for _, a := range o.args {
		if a != "-" {
			i, err := evaluate.ParseItem(a)
			if err != nil {
				return in, err
			}
			add("", i)
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(stdin, lockfile.MaxBytes))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			i, err := evaluate.ParseItem(line)
			if err != nil {
				return in, fmt.Errorf("stdin: %w", err)
			}
			add("", i)
		}
		if err := sc.Err(); err != nil {
			return in, fmt.Errorf("stdin: %w", err)
		}
	}
	return in, nil
}

func (o *explainOptions) readLockfile(name string) (lockfile.Lockfile, error) {
	format := o.format
	if format == "" {
		var ok bool
		if format, ok = lockfile.Detect(name); !ok {
			return lockfile.Lockfile{}, fmt.Errorf("the name is not one of a lockfile that is read; -lockfile-format says what it is, one of %v", lockfile.Formats())
		}
	}
	f, err := os.Open(name) //nolint:gosec // The caller names the lockfile.
	if err != nil {
		return lockfile.Lockfile{}, err
	}
	defer f.Close()
	return lockfile.Read(format, f, append([]string{o.base.Host}, o.hosts...)...)
}

// maxExplainAnswer bounds the answer about one part.
const maxExplainAnswer = 64 << 20

// evaluateOn asks the server about cs. The question changes nothing there,
// so it is asked again when the server is busy.
func evaluateOn(ctx context.Context, c *client.Client, repo string, fetch bool, cs []string) ([]evaluate.Result, error) {
	var out evaluate.Response
	err := c.Do(ctx, client.Call{Method: http.MethodPost, Path: evaluate.Path, Repeat: true, Timeout: evaluate.Timeout + time.Minute, MaxBytes: maxExplainAnswer,
		Body: map[string]any{"repo": repo, "coordinates": cs, "fetch": fetch}}, &out)
	if err == nil && len(out.Results) != len(cs) {
		err = errors.New("the server's answer is not one to the question")
	}
	return out.Results, err
}

// explainReport is the -json output.
type explainReport struct {
	Repo    string                   `json:"repo"`
	Fetch   bool                     `json:"fetch"`
	Summary map[evaluate.Outcome]int `json:"summary"`
	Results []evaluate.Result        `json:"results"`
	Skipped []explainSkipped         `json:"skipped"`
}

func (r explainReport) exit(allowUnknown bool) int {
	allowed, unknown := r.Summary[evaluate.Allowed], r.Summary[evaluate.Unknown]
	switch {
	case r.Summary[evaluate.Refused] > 0:
		return exitRefused
	case allowed+unknown < len(r.Results):
		return 1
	case unknown > 0 && !allowUnknown:
		return exitUnknown
	}
	return 0
}

// print writes the report for people: what is not plainly allowed, one
// block each, then what was skipped and the counts.
func (r explainReport) print(w io.Writer) {
	line := func(format string, a ...any) {
		fmt.Fprintln(w, printable(fmt.Sprintf(format, a...)))
	}
	// A question about one version is answered in full.
	full, stale := len(r.Results) == 1, 0
	for _, x := range r.Results {
		noted := len(x.Approvals)+len(x.Waivers)+len(x.DryRunFindings) > 0 || slices.ContainsFunc(x.Rules, approved)
		if x.Outcome == evaluate.Allowed && !noted && !full {
			if x.Stale {
				stale++
			}
			continue
		}
		by := ""
		if x.Rule != "" {
			by = " by " + x.Rule
		}
		line("%s: %s%s", x.Coordinates, strings.ReplaceAll(string(x.Outcome), "_", " "), by)
		if x.Outcome != evaluate.Allowed {
			line("  %s", x.Reason)
		}
		if len(x.Missing) > 0 {
			line("  missing: %s", strings.Join(x.Missing, "; "))
		}
		for _, u := range x.Rules {
			var note string
			switch {
			case u.Approval != "":
				note = " (approved by " + u.Approval + ")"
			case approved(u):
				note = " (approved)"
			case u.DryRun:
				note = " (dry run)"
			case len(u.Waivers) > 0:
				note = " (waived by " + strings.Join(u.Waivers, ", ") + ")"
			}
			if !full && len(u.Waivers) == 0 && (note == "" || u.Outcome == "allow") {
				continue
			}
			line("  rule %s: %s%s: %s", u.Name, u.Outcome, note, u.Reason)
		}
		for _, f := range x.Files {
			line("  file %s: %s%s", f.Name, f.Outcome, prefixed(": ", f.Reason))
		}
		if x.Stale {
			line("  judged by metadata past its TTL; -fetch has it refreshed")
		}
	}
	if stale > 0 {
		line("%d allowed by metadata past its TTL; -fetch has it refreshed", stale)
	}
	for _, s := range r.Skipped {
		line("%s: skipped%s: %s", s.Name, prefixed(" in ", s.Lockfile), s.Reason)
	}
	line("%d evaluated in %s: %d allowed, %d refused, %d unknown, %d not found or not judged; %d skipped", len(r.Results), r.Repo,
		r.Summary[evaluate.Allowed], r.Summary[evaluate.Refused], r.Summary[evaluate.Unknown],
		r.Summary[evaluate.NotFound]+r.Summary[evaluate.Forbidden]+r.Summary[evaluate.Failed], len(r.Skipped))
}

// approved reports whether an approval overrides r. Which one is not told to
// a token that may not read every repository.
func approved(r evaluate.Rule) bool { return !r.Enforced && !r.DryRun }

func prefixed(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}

// printable replaces what a terminal could act on, or show as something
// else, in text a lockfile or a package's metadata may have written.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '\uFFFD'
	}, s)
}
