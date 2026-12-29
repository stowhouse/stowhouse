package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/client"
)

const artifactUsage = `usage: stowhouse artifact put     [flags] [-content-type TYPE] SOURCE ... REPO/[FOLDER/ | PATH]
       stowhouse artifact get     [flags] [-out DIR] [-overwrite] SPEC ...
       stowhouse artifact ls      [flags] [-recursive] REPO | SPEC ...
       stowhouse artifact rm      [flags] [-recursive] SPEC ...
       stowhouse artifact search  [flags] [-sha256 HEX] [-sha1 HEX] [-group NAME] [-version VERSION]
                                  [-property KEY=VALUE ...] [-format FORMAT] [-repo REPO] [-limit N] [NAME]
       stowhouse artifact query   [flags] [-find artifacts|builds] [-select FIELD,...] [-sort [-]FIELD] [-limit N] [CONDITION]
       stowhouse artifact get     [flags] [-out DIR] [-overwrite] [-limit N] -query CONDITION
       stowhouse artifact rm      [flags] [-limit N] [-apply] -query CONDITION
       stowhouse artifact props get [flags] REPO PACKAGE VERSION | REPO PATH
       stowhouse artifact props set [flags] [-limit N] [-apply] -query CONDITION KEY=VALUE ...
       stowhouse artifact props rm  [flags] [-limit N] [-apply] -query CONDITION KEY ...
       stowhouse artifact promote [flags] [-move] [-dist-tags] -from REPO -to REPO PACKAGE@VERSION ...
       stowhouse artifact promote [flags] [-move] [-to-path PATH] -files -from REPO -to REPO PATH | FOLDER/ ...

A SPEC is REPO/PATH for one file, REPO/FOLDER/ for everything below a folder, or a pattern:
"*" and "?" match within a name, "/**/" any number of folders. Quote it, so that the shell
does not expand it. A SOURCE is a file, a directory or a pattern. What a pattern matches keeps
its path below the folder before the first wildcard, on both sides; a directory keeps its name,
or with a "/" at its end only what is in it.

put and rm write to generic repositories; get and ls also read what other hosted ones hold.
promote -files copies or moves files between generic repositories. They keep their path, or with
-to-path one PATH goes there; a "/" at its end names the folder it goes into.

A CONDITION is in the query language of a server with query.enabled, one argument, such as
'repository = libs and size > 10mb and published older than 30d' or, with -find builds,
'dependency(package = left-pad and version = 1.3.0)'. query prints what it finds. get -query
downloads the files of hosted repositories it selects, each below the name of its repository.
rm -query and props name what they would delete or change, and do it only with -apply: a file
of a generic repository is deleted by its path, a version of any other whole, as the server
deletes them one by one (its permissions, trash can and audit log apply). rm -query also names
the files of such a version that the query does not select, and says so of each. -limit bounds
how many files or versions the query may select; one that selects more does nothing.

flags of every command:
  -url URL            the server, such as https://stowhouse.example.com (default $STOWHOUSE_URL)
  -token-env NAME     environment variable holding the token (default STOWHOUSE_TOKEN); without
                      a token the server is asked anonymously. It is never an argument.
  -token-file FILE    file holding the token instead, "-" for stdin
  -allow-plain-http   send the token over plain http to another machine
  -json               print the outcome as one JSON object
flags of put, get and rm:
  -dry-run            say what would be done, and do nothing
  -parallel N         files at a time, 1 to 32 (default 4)

Exit status: 0 everything was done; 1 something failed or was not found, each named on stderr;
2 usage.
`

// artifactOptions are the flags of the artifact commands.
type artifactOptions struct {
	url, tokenEnv, tokenFile string
	allowHTTP, json          bool
	dryRun, recursive        bool
	parallel                 int
	contentType              string
	out                      string
	overwrite                bool
	query                    client.AssetQuery
	properties               listFlag
	limit                    int
	promotion                client.Promotion
	files                    bool
	toPath                   string
	queried                  queryOptions
	build                    buildOptions
	release                  releaseOptions
	trash                    trashOptions
	replication              replicationPushOptions
	sandbox                  sandboxOptions
}

// artifactCommand is one of the artifact or release commands. least is how
// many arguments it takes at least, most how many at most when positive.
type artifactCommand struct {
	least, most int
	flags       func(*flag.FlagSet, *artifactOptions)
	run         func(context.Context, *artifactRun, []string) error
}

// clientCommands are commands that ask a running server.
type clientCommands struct {
	name, usage string
	commands    map[string]artifactCommand
	// offline is a command that asks none.
	offline string
}

var artifactCommands = map[string]artifactCommand{
	"put": {2, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		transferFlags(fs, o)
		fs.StringVar(&o.contentType, "content-type", "", "")
	}, artifactPut},
	"get": {0, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		transferFlags(fs, o)
		queryFlags(fs, o)
		fs.StringVar(&o.out, "out", ".", "")
		fs.BoolVar(&o.overwrite, "overwrite", false, "")
	}, artifactGet},
	"ls": {1, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		fs.BoolVar(&o.recursive, "recursive", false, "")
	}, artifactList},
	"rm": {0, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		transferFlags(fs, o)
		queryFlags(fs, o)
		fs.BoolVar(&o.queried.apply, "apply", false, "")
		fs.BoolVar(&o.recursive, "recursive", false, "")
	}, artifactRemove},
	"search": {0, 1, func(fs *flag.FlagSet, o *artifactOptions) {
		q := &o.query
		fs.StringVar(&q.SHA256, "sha256", "", "")
		fs.StringVar(&q.SHA1, "sha1", "", "")
		fs.StringVar(&q.Group, "group", "", "")
		fs.StringVar(&q.Version, "version", "", "")
		fs.StringVar(&q.Format, "format", "", "")
		fs.StringVar(&q.Repo, "repo", "", "")
		fs.Var(&o.properties, "property", "")
		fs.IntVar(&o.limit, "limit", 100, "")
	}, artifactSearch},
	"promote": {1, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		fs.StringVar(&o.promotion.From, "from", "", "")
		fs.StringVar(&o.promotion.To, "to", "", "")
		fs.BoolVar(&o.promotion.Move, "move", false, "")
		fs.BoolVar(&o.promotion.DistTags, "dist-tags", false, "")
		fs.BoolVar(&o.files, "files", false, "")
		fs.StringVar(&o.toPath, "to-path", "", "")
	}, artifactPromote},
}

func transferFlags(fs *flag.FlagSet, o *artifactOptions) {
	fs.BoolVar(&o.dryRun, "dry-run", false, "")
	fs.IntVar(&o.parallel, "parallel", client.DefaultParallel, "")
}

// artifactRun is a command being carried out.
type artifactRun struct {
	artifactOptions
	c              *client.Client
	token          string
	stdin          io.Reader
	stdout, stderr io.Writer
}

// errReported ends a command whose failures were printed.
var errReported = errors.New("some of it failed")

// usageError is wrong usage found after the flags were read.
type usageError struct{ error }

// artifactCmd implements `stowhouse artifact` (ADR 0106), a client of a
// running server: like `policy explain` it needs no configuration file and
// no access to the database.
func artifactCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return clientCommands{name: "artifact", usage: artifactUsage, commands: artifactCommands}.main(args, stdin, stdout, stderr)
}

func (cc clientCommands) main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, cc.usage)
		return 2
	}
	if len(args) > 1 {
		// A command of two words, such as "props set".
		if _, ok := cc.commands[args[0]+" "+args[1]]; ok {
			args = append([]string{args[0] + " " + args[1]}, args[2:]...)
		}
	}
	cmd, ok := cc.commands[args[0]]
	if !ok {
		if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
			fmt.Fprint(stdout, cc.usage)
			return 0
		}
		fmt.Fprintf(stderr, "stowhouse: unknown %s command %q\n%s", cc.name, args[0], cc.usage)
		return 2
	}
	r := &artifactRun{stdin: stdin, stdout: stdout, stderr: stderr}
	r.parallel = client.DefaultParallel
	fs := flag.NewFlagSet("stowhouse "+cc.name+" "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, cc.usage) }
	fs.StringVar(&r.url, "url", os.Getenv("STOWHOUSE_URL"), "")
	fs.StringVar(&r.tokenEnv, "token-env", defaultTokenEnv, "")
	fs.StringVar(&r.tokenFile, "token-file", "", "")
	fs.BoolVar(&r.allowHTTP, "allow-plain-http", false, "")
	fs.BoolVar(&r.json, "json", false, "")
	cmd.flags(fs, &r.artifactOptions)
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return 2
	}
	usage := func(format string, a ...any) int {
		r.complain(fmt.Errorf(format, a...))
		fmt.Fprintf(stderr, "run \"stowhouse %s help\" for the usage\n", cc.name)
		return 2
	}
	envGiven := false
	fs.Visit(func(f *flag.Flag) { envGiven = envGiven || f.Name == "token-env" })
	switch {
	case len(rest) < cmd.least || cmd.most > 0 && len(rest) > cmd.most:
		return usage("%s %s was given %d arguments", cc.name, args[0], len(rest))
	case args[0] == cc.offline:
	case r.url == "":
		return usage("the server is not named: give -url or set STOWHOUSE_URL")
	case r.parallel < 1 || r.parallel > client.MaxParallel:
		return usage("-parallel is 1 to %d", client.MaxParallel)
	case r.tokenFile != "" && envGiven:
		return usage("-token-env and -token-file exclude each other")
	}
	if args[0] != cc.offline {
		if _, err := client.ParseURL(r.url); err != nil {
			return usage("%w", err)
		}
		token, from, err := readToken(r.tokenEnv, r.tokenFile, stdin)
		if err == nil && token == "" && (r.tokenFile != "" || envGiven) {
			err = fmt.Errorf("%s holds no token", from)
		}
		r.token = token
		if err == nil {
			r.c, err = client.New(client.Options{URL: r.url, Token: token, AllowHTTP: r.allowHTTP, Agent: "stowhouse-" + cc.name + "/" + version})
		}
		if err != nil {
			r.complain(err)
			return 1
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The first signal stops the work and cleans up, a second one kills.
	context.AfterFunc(ctx, stop)
	err = cmd.run(ctx, r, rest)
	var wrong usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &wrong), errors.Is(err, client.ErrNotRecursive):
		return usage("%w", err)
	case errors.Is(err, errReported):
		return 1
	case errors.Is(err, context.Canceled):
		err = errors.New("interrupted")
	}
	r.complain(err)
	return 1
}

// parseMixed parses args, in which flags may follow arguments: `rm SPEC
// -dry-run` must not delete a file. After "--" everything is an argument.
func parseMixed(fs *flag.FlagSet, args []string) (rest []string, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		left := fs.Args()
		if len(left) == 0 {
			return rest, nil
		}
		if at := len(args) - len(left); at > 0 && args[at-1] == "--" {
			return append(rest, left...), nil
		}
		rest, args = append(rest, left[0]), left[1:]
	}
}

// complain prints an error, a line for each it joins.
func (r *artifactRun) complain(err error) {
	for l := range strings.SplitSeq(err.Error(), "\n") {
		fmt.Fprintf(r.stderr, "stowhouse: %s\n", printable(l))
	}
}

// line prints a line for people. Names come from the server.
func (r *artifactRun) line(format string, a ...any) {
	fmt.Fprintln(r.stdout, printable(fmt.Sprintf(format, a...)))
}

// transfer is what put, get and rm have in common. With -json, results are
// printed once all are known.
func (r *artifactRun) transfer() client.TransferOptions {
	return client.TransferOptions{Parallel: r.parallel, DryRun: r.dryRun, Done: func(x client.Result) {
		name := x.Repo + "/" + x.Path
		if x.Local != "" {
			name += " (" + x.Local + ")"
		}
		switch {
		case x.Unselected:
			name += " (version " + x.Package + "@" + x.Version + "; not selected by the query)"
		case x.Version != "":
			name += " (version " + x.Package + "@" + x.Version + ")"
		}
		switch x.Status {
		case client.Failed:
			fmt.Fprintf(r.stderr, "stowhouse: %s: %s\n", printable(name), printable(x.Error))
		case client.NotAttempted:
			fmt.Fprintf(r.stderr, "stowhouse: %s: not attempted\n", printable(name))
		default:
			if !r.json {
				r.line("%s %s", x.Status, name)
			}
		}
	}}
}

// transferReport is the -json output of put, get and rm.
type transferReport struct {
	DryRun  bool                  `json:"dry_run"`
	Summary map[client.Status]int `json:"summary"`
	Files   []client.Result       `json:"files"`
}

func (r *artifactRun) report(results []client.Result, err error) error {
	if err != nil {
		return err
	}
	rep := transferReport{DryRun: r.dryRun, Summary: map[client.Status]int{}, Files: results}
	for _, x := range results {
		rep.Summary[x.Status]++
	}
	if r.json {
		writeJSONOut(r.stdout, rep)
	} else {
		var parts []string
		for _, s := range []client.Status{client.Uploaded, client.Replaced, client.Downloaded, client.Deleted, client.Unchanged, client.Planned, client.Failed, client.NotAttempted} {
			if n := rep.Summary[s]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, strings.ReplaceAll(string(s), "_", " ")))
			}
		}
		if r.dryRun {
			parts = append(parts, "nothing was changed (-dry-run)")
		}
		r.line("%s", strings.Join(parts, ", "))
	}
	if rep.Summary[client.Failed]+rep.Summary[client.NotAttempted] > 0 {
		return errReported
	}
	return nil
}

func artifactPut(ctx context.Context, r *artifactRun, args []string) error {
	last := len(args) - 1
	return r.report(r.c.Put(ctx, client.PutOptions{TransferOptions: r.transfer(), Sources: args[:last], Target: args[last], ContentType: r.contentType}))
}

func parseSpecs(args []string) ([]client.Spec, error) {
	specs := make([]client.Spec, len(args))
	for i, a := range args {
		var err error
		if specs[i], err = client.ParseSpec(a); err != nil {
			return nil, usageError{err}
		}
	}
	return specs, nil
}

func artifactGet(ctx context.Context, r *artifactRun, args []string) error {
	if by, err := r.byQuery(args); err != nil {
		return err
	} else if by {
		return queryGet(ctx, r)
	}
	specs, err := parseSpecs(args)
	if err != nil {
		return err
	}
	return r.report(r.c.Get(ctx, client.GetOptions{TransferOptions: r.transfer(), Specs: specs, Dir: r.out, Overwrite: r.overwrite}))
}

func artifactRemove(ctx context.Context, r *artifactRun, args []string) error {
	if by, err := r.byQuery(args); err != nil {
		return err
	} else if by {
		return queryRemove(ctx, r)
	}
	specs, err := parseSpecs(args)
	if err != nil {
		return err
	}
	return r.report(r.c.Remove(ctx, client.RemoveOptions{TransferOptions: r.transfer(), Specs: specs, Recursive: r.recursive}))
}

func artifactList(ctx context.Context, r *artifactRun, args []string) error {
	files := []client.File{}
	for _, a := range args {
		repo, folder, _ := strings.Cut(a, "/")
		var found []client.File
		var err error
		switch {
		case r.recursive || strings.ContainsAny(folder, "*?"):
			spec := a
			if folder == "" {
				spec = repo + "/**"
			} else if !strings.ContainsAny(folder, "*?") && !strings.HasSuffix(folder, "/") {
				spec += "/"
			}
			s, perr := client.ParseSpec(spec)
			if perr != nil {
				return usageError{perr}
			}
			if found, err = r.c.List(ctx, s.Repo, s.Glob, r.parallel); err == nil && len(found) == 0 {
				err = errors.New("matches no file")
			}
		default:
			found, err = r.c.Folder(ctx, repo, folder)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", a, err)
		}
		files = append(files, found...)
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Files []client.File `json:"files"`
		}{files})
		return nil
	}
	for _, f := range files {
		size, when, sum := "-", "-", "-"
		if !f.Folder {
			size, sum = fmt.Sprint(f.Size), f.SHA256
			if f.Time != nil {
				when = f.Time.UTC().Format("2006-01-02T15:04:05Z")
			}
		}
		r.line("%12s  %-20s  %-64s  %s/%s", size, when, sum, f.Repo, f.Path)
	}
	return nil
}

func artifactSearch(ctx context.Context, r *artifactRun, args []string) error {
	q := r.query
	q.Properties = r.properties
	if len(args) > 0 {
		q.Name = args[0]
	}
	if q.Name == "" && q.Group == "" && q.SHA256 == "" && q.SHA1 == "" && len(q.Properties) == 0 {
		return usageError{errors.New("search needs a NAME, -group, -sha256, -sha1 or -property")}
	}
	if r.limit < 1 {
		return usageError{errors.New("-limit is at least 1")}
	}
	found, more, err := r.c.Search(ctx, q, r.limit)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Files []client.Asset `json:"files"`
			More  bool           `json:"more"`
		}{found, more})
	} else {
		for _, a := range found {
			r.line("%s  %s/%s  %s:%s%s", a.SHA256, a.Repository, a.Path, a.Format, a.Name, prefixed("@", a.Version))
		}
	}
	if more {
		fmt.Fprintf(r.stderr, "stowhouse: only the first %d are shown: -limit raises that\n", len(found))
	}
	if len(found) == 0 {
		return errors.New("no file was found")
	}
	return nil
}

// promoteResult is a version in the -json output of promote.
type promoteResult struct {
	Package  string           `json:"package"`
	Version  string           `json:"version"`
	Promoted *client.Promoted `json:"promoted,omitempty"`
	Error    string           `json:"error,omitempty"`
}

func artifactPromote(ctx context.Context, r *artifactRun, args []string) error {
	if r.promotion.From == "" || r.promotion.To == "" {
		return usageError{errors.New("promote needs -from and -to")}
	}
	if r.files {
		return artifactPromoteFiles(ctx, r, args)
	}
	if r.toPath != "" {
		return usageError{errors.New("-to-path is for -files: a version keeps its name")}
	}
	versions := make([]client.Promotion, len(args))
	for i, a := range args {
		// The last "@": a scoped npm name starts with one.
		at := strings.LastIndexByte(a, '@')
		if at <= 0 || at == len(a)-1 {
			return usageError{fmt.Errorf("%q is not PACKAGE@VERSION; a generic repository's files take -files", a)}
		}
		versions[i] = r.promotion
		versions[i].Package, versions[i].Version = a[:at], a[at+1:]
	}
	results := []promoteResult{}
	failed := false
	// One after the other: a promotion may be of what the next one needs.
	for i, p := range versions {
		res := promoteResult{Package: p.Package, Version: p.Version}
		done, err := r.c.Promote(ctx, p)
		if errors.Is(err, context.Canceled) {
			err = errors.New("interrupted: whether it was promoted is not known")
		}
		if err != nil {
			failed = true
			res.Error = err.Error()
			r.complain(fmt.Errorf("%s: %w", args[i], err))
		} else {
			res.Promoted = &done
			if !r.json {
				verb := "promoted"
				if done.Move {
					verb = "moved"
				}
				r.line("%s %s@%s from %s to %s (%d files)", verb, done.Package, done.Version, done.From, done.To, len(done.Files))
				if len(done.DryRunFindings) > 0 {
					r.line("  a dry-run rule would refuse it: %s: %s", strings.Join(done.DryRunFindings, ", "), done.PolicyReason)
				}
			}
		}
		results = append(results, res)
		if ctx.Err() != nil {
			for _, p := range versions[i+1:] {
				failed = true
				r.complain(fmt.Errorf("%s@%s: not attempted", p.Package, p.Version))
				results = append(results, promoteResult{Package: p.Package, Version: p.Version, Error: "not attempted"})
			}
			break
		}
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Promotions []promoteResult `json:"promotions"`
		}{results})
	}
	if failed {
		return errReported
	}
	return nil
}

// promoteFilesResult is a path in the -json output of promote -files.
type promoteFilesResult struct {
	Path string `json:"path"`
	client.FilesPromoted
	Error string `json:"error,omitempty"`
}

// artifactPromoteFiles is artifactPromote for paths of a generic repository.
func artifactPromoteFiles(ctx context.Context, r *artifactRun, args []string) error {
	switch {
	case r.promotion.DistTags:
		return usageError{errors.New("-dist-tags is for npm versions, not for -files")}
	case r.toPath != "" && len(args) > 1:
		return usageError{errors.New("-to-path takes one PATH at a time")}
	}
	for _, a := range args {
		if a == "" || a == "/" || strings.ContainsAny(a, "*?") {
			return usageError{fmt.Errorf("%q is not the path of a file, or of a folder with a \"/\" at its end; patterns are not promoted", a)}
		}
	}
	results := []promoteFilesResult{}
	failed := false
	for i, path := range args {
		if ctx.Err() != nil {
			failed = true
			r.complain(fmt.Errorf("%s: not attempted", path))
			results = append(results, promoteFilesResult{Path: path, Error: "not attempted"})
			continue
		}
		done, err := r.c.PromoteFiles(ctx, client.FilesPromotion{From: r.promotion.From, To: r.promotion.To, Path: path, ToPath: r.toPath, Move: r.promotion.Move})
		if errors.Is(err, context.Canceled) {
			err = errors.New("interrupted: how much was promoted is not known; the same command does the rest")
		}
		res := promoteFilesResult{Path: path, FilesPromoted: done}
		for _, f := range done.Files {
			if f.Status == "failed" && len(done.Files) > 1 {
				r.complain(fmt.Errorf("%s: %s", f.Path, f.Error))
			}
		}
		if err != nil {
			failed = true
			res.Error = err.Error()
			r.complain(fmt.Errorf("%s: %w", args[i], err))
		}
		if !r.json {
			r.printPromotedFiles(done)
		}
		results = append(results, res)
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Promotions []promoteFilesResult `json:"promotions"`
		}{results})
	}
	if failed {
		return errReported
	}
	return nil
}

// printPromotedFiles prints what is in the target now.
func (r *artifactRun) printPromotedFiles(done client.FilesPromoted) {
	verb := "promoted"
	if r.promotion.Move {
		verb = "moved"
	}
	for _, f := range done.Files {
		shown := f.Status
		switch f.Status {
		case "promoted":
			shown = verb
		case "unchanged":
		default:
			continue
		}
		r.line("%s %s/%s to %s/%s", shown, r.promotion.From, f.Path, r.promotion.To, f.ToPath)
		if len(f.DryRunFindings) > 0 {
			r.line("  a dry-run rule would refuse it: %s", strings.Join(f.DryRunFindings, ", "))
		}
	}
	if len(done.Files) > 1 {
		r.line("%d %s, %d unchanged", done.Promoted, verb, done.Unchanged)
	}
}
