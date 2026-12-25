package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/client"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const buildUsage = `usage: stowhouse build publish [flags] [publish flags] NAME NUMBER [REPO/PACKAGE@VERSION ...]
       stowhouse build show    [flags] NAME NUMBER
       stowhouse build diff    [flags] NAME FROM TO
       stowhouse build promote [flags] NAME NUMBER FROM=TO ...
       stowhouse build import  [flags] [-name NAME] [-number NUMBER] [-repo REPO] [-env NAME ...] [-dry-run] FILE

A build record says what one run of a CI job published, what it used and where it ran. It is
written once. promote copies everything the build published, or nothing, from each repository
to the one named for it. import records a JFrog Build Info JSON document: its artifacts are
found by their SHA-256 among what the server stores (in -repo, if given), and what cannot be
carried over is named on stderr.

publish flags:
  -file REPO/PATH       a file of a generic repository the build published (repeatable)
  -from-put FILE        the -json output of "stowhouse artifact put" of the same job, "-" for
                        stdin: every file it uploaded, pinned by its SHA-256 (repeatable)
  -module NAME          the module of the build the artifacts and dependencies belong to
  -dep PACKAGE@VERSION  something the build used (repeatable)
  -sbom FILE            a CycloneDX JSON document whose components the build used (repeatable)
  -env NAME             record this environment variable (repeatable). Only variables named
                        here are sent, never the whole environment, and one whose name or value
                        looks like a secret's is sent redacted.
  -ci                   take the URL, revision, branch and CI system from the variables GitHub
                        Actions or GitLab CI set, where the flags below do not say
  -started TIME, -finished TIME   RFC 3339
  -build-url URL, -revision REV, -vcs-url URL, -branch NAME, -agent NAME, -agent-version V
  -issue KEY[=URL]      a ticket the build resolves (repeatable)

flags of every command:
  -url URL            the server, such as https://stowhouse.example.com (default $STOWHOUSE_URL)
  -token-env NAME     environment variable holding the token (default STOWHOUSE_TOKEN)
  -token-file FILE    file holding the token instead, "-" for stdin
  -allow-plain-http   send the token over plain http to another machine
  -json               print the outcome as one JSON object

Exit status: 0 done; 1 it failed; 2 usage.
`

// buildOptions are the flags of the build commands.
type buildOptions struct {
	files, puts, deps, sboms, env, issues listFlag
	module                                string
	ci                                    bool
	started, finished                     string
	url, revision, vcsURL, branch         string
	agent, agentVersion                   string
	name, number, repo                    string
}

var buildCommands = map[string]artifactCommand{
	"publish": {2, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		b := &o.build
		fs.Var(&b.files, "file", "")
		fs.Var(&b.puts, "from-put", "")
		fs.Var(&b.deps, "dep", "")
		fs.Var(&b.sboms, "sbom", "")
		fs.Var(&b.env, "env", "")
		fs.Var(&b.issues, "issue", "")
		fs.StringVar(&b.module, "module", "", "")
		fs.BoolVar(&b.ci, "ci", false, "")
		fs.StringVar(&b.started, "started", "", "")
		fs.StringVar(&b.finished, "finished", "", "")
		fs.StringVar(&b.url, "build-url", "", "")
		fs.StringVar(&b.revision, "revision", "", "")
		fs.StringVar(&b.vcsURL, "vcs-url", "", "")
		fs.StringVar(&b.branch, "branch", "", "")
		fs.StringVar(&b.agent, "agent", "", "")
		fs.StringVar(&b.agentVersion, "agent-version", "", "")
	}, buildPublish},
	"show":    {2, 2, func(*flag.FlagSet, *artifactOptions) {}, buildShow},
	"diff":    {3, 3, func(*flag.FlagSet, *artifactOptions) {}, buildDiff},
	"promote": {3, 0, func(*flag.FlagSet, *artifactOptions) {}, buildPromote},
	"import": {1, 1, func(fs *flag.FlagSet, o *artifactOptions) {
		b := &o.build
		fs.StringVar(&b.name, "name", "", "")
		fs.StringVar(&b.number, "number", "", "")
		fs.StringVar(&b.repo, "repo", "", "")
		fs.Var(&b.env, "env", "")
		fs.BoolVar(&o.dryRun, "dry-run", false, "")
	}, buildImport},
}

// buildCmd implements `stowhouse build` (ADR 0145), a client of a running
// server.
func buildCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return clientCommands{name: "build", usage: buildUsage, commands: buildCommands}.main(args, stdin, stdout, stderr)
}

// maxBuildInput bounds a file a build command reads.
const maxBuildInput = 64 << 20

func readInput(name string, stdin io.Reader) ([]byte, error) {
	var in io.Reader = stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // The file the user named.
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, maxBuildInput+1))
	if err == nil && len(b) > maxBuildInput {
		err = fmt.Errorf("%s is larger than %d bytes", name, maxBuildInput)
	}
	return b, err
}

// recordedEnvironment returns the variables named, as get reads them. One
// that looks like a secret is redacted here, before anything is sent, and
// named in redacted; one that is not set is left out.
func recordedEnvironment(names []string, get func(string) (string, bool)) (env map[string]string, redacted []string) {
	for _, n := range names {
		v, ok := get(n)
		if !ok {
			continue
		}
		if env == nil {
			env = map[string]string{}
		}
		if meta.SecretEnvironment(n, v) {
			v = meta.RedactedEnvironmentValue
			redacted = append(redacted, n)
		}
		env[n] = v
	}
	return env, redacted
}

// sbomDependencies reads the components of a CycloneDX JSON document as
// dependencies of module.
func sbomDependencies(b []byte, module string) ([]client.BuildDependency, error) {
	var doc struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Group, Name, Version, Scope string
			Hashes                      []struct{ Alg, Content string }
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || doc.BOMFormat != "CycloneDX" {
		return nil, errors.New("it is no CycloneDX JSON document")
	}
	var out []client.BuildDependency
	for _, c := range doc.Components {
		if c.Name == "" {
			continue
		}
		d := client.BuildDependency{Module: module, Package: c.Name, Version: c.Version, Scope: c.Scope}
		if c.Group != "" {
			d.Package = c.Group + ":" + c.Name
		}
		for _, h := range c.Hashes {
			if h.Alg == "SHA-256" && len(h.Content) == 64 {
				d.SHA256 = strings.ToLower(h.Content)
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// ciDefaults fills what d does not say from the variables of the CI system
// the command runs in. They are names of the job, never secrets.
func ciDefaults(d *client.BuildDocument, get func(string) string) {
	or := func(to *string, v string) {
		if *to == "" {
			*to = v
		}
	}
	vcs, agent := &client.BuildVCS{}, &client.BuildAgent{}
	if d.VCS != nil {
		vcs = d.VCS
	}
	if d.Agent != nil {
		agent = d.Agent
	}
	switch {
	case get("GITHUB_ACTIONS") == "true":
		server, repo := get("GITHUB_SERVER_URL"), get("GITHUB_REPOSITORY")
		if server != "" && repo != "" {
			or(&vcs.URL, server+"/"+repo)
			if id := get("GITHUB_RUN_ID"); id != "" {
				or(&d.URL, server+"/"+repo+"/actions/runs/"+id)
			}
		}
		or(&d.Revision, get("GITHUB_SHA"))
		or(&vcs.Branch, get("GITHUB_REF_NAME"))
		or(&agent.Name, "github-actions")
	case get("GITLAB_CI") == "true":
		or(&vcs.URL, get("CI_PROJECT_URL"))
		or(&d.URL, get("CI_JOB_URL"))
		or(&d.Revision, get("CI_COMMIT_SHA"))
		or(&vcs.Branch, get("CI_COMMIT_REF_NAME"))
		or(&agent.Name, "gitlab-ci")
		or(&agent.Version, get("CI_SERVER_VERSION"))
	}
	if *vcs != (client.BuildVCS{}) {
		d.VCS = vcs
	}
	if *agent != (client.BuildAgent{}) {
		d.Agent = agent
	}
}

func buildPublish(ctx context.Context, r *artifactRun, args []string) error {
	o := r.build
	d := client.BuildDocument{URL: o.url, Revision: o.revision}
	for _, t := range []struct {
		flag, value string
		to          **time.Time
	}{{"-started", o.started, &d.StartedAt}, {"-finished", o.finished, &d.FinishedAt}} {
		if t.value == "" {
			continue
		}
		at, err := time.Parse(time.RFC3339, t.value)
		if err != nil {
			return usageError{fmt.Errorf("%s is a time such as 2026-12-01T10:00:00Z", t.flag)}
		}
		*t.to = &at
	}
	if o.vcsURL != "" || o.branch != "" {
		d.VCS = &client.BuildVCS{URL: o.vcsURL, Branch: o.branch}
	}
	if o.agent != "" || o.agentVersion != "" {
		d.Agent = &client.BuildAgent{Name: o.agent, Version: o.agentVersion}
	}
	if o.ci {
		ciDefaults(&d, os.Getenv)
	}
	for _, a := range args[2:] {
		repo, rest, _ := strings.Cut(a, "/")
		at := strings.LastIndexByte(rest, '@') // A scoped npm name starts with one.
		if repo == "" || at <= 0 || at == len(rest)-1 {
			return usageError{fmt.Errorf("%q is not REPO/PACKAGE@VERSION; a generic repository's files take -file", a)}
		}
		d.Artifacts = append(d.Artifacts, client.BuildArtifact{Repository: repo, Package: rest[:at], Version: rest[at+1:], Module: o.module})
	}
	for _, f := range o.files {
		repo, path, _ := strings.Cut(f, "/")
		if repo == "" || path == "" {
			return usageError{fmt.Errorf("-file %q is not REPO/PATH", f)}
		}
		d.Artifacts = append(d.Artifacts, client.BuildArtifact{Repository: repo, Path: path, Module: o.module})
	}
	for _, name := range o.puts {
		b, err := readInput(name, r.stdin)
		if err != nil {
			return err
		}
		var rep transferReport
		if err := json.Unmarshal(b, &rep); err != nil {
			return fmt.Errorf("-from-put %s: it is not the -json output of artifact put", name)
		}
		if rep.DryRun {
			return fmt.Errorf("-from-put %s: it is the output of a dry run, which uploaded nothing", name)
		}
		for _, f := range rep.Files {
			switch f.Status {
			case client.Uploaded, client.Replaced, client.Unchanged:
				d.Artifacts = append(d.Artifacts, client.BuildArtifact{Repository: f.Repo, Path: f.Path, SHA256: f.SHA256, Module: o.module})
			default:
				return fmt.Errorf("-from-put %s: %s/%s was not uploaded (%s)", name, f.Repo, f.Path, f.Status)
			}
		}
	}
	if len(d.Artifacts) == 0 {
		return usageError{errors.New("name what the build published")}
	}
	for _, dep := range o.deps {
		at := strings.LastIndexByte(dep, '@')
		if at <= 0 || at == len(dep)-1 {
			return usageError{fmt.Errorf("-dep %q is not PACKAGE@VERSION", dep)}
		}
		d.Dependencies = append(d.Dependencies, client.BuildDependency{Module: o.module, Package: dep[:at], Version: dep[at+1:]})
	}
	for _, name := range o.sboms {
		b, err := readInput(name, r.stdin)
		if err == nil {
			var deps []client.BuildDependency
			deps, err = sbomDependencies(b, o.module)
			d.Dependencies = append(d.Dependencies, deps...)
		}
		if err != nil {
			return fmt.Errorf("-sbom %s: %w", name, err)
		}
	}
	for _, i := range o.issues {
		key, link, _ := strings.Cut(i, "=")
		if key == "" {
			return usageError{fmt.Errorf("-issue %q is not KEY or KEY=URL", i)}
		}
		d.Issues = append(d.Issues, client.BuildIssue{Key: key, URL: link})
	}
	var redacted []string
	d.Environment, redacted = recordedEnvironment(o.env, os.LookupEnv)
	for _, n := range redacted {
		fmt.Fprintf(r.stderr, "stowhouse: -env %s looks like a secret: its value is not sent\n", printable(n))
	}
	b, err := r.c.RecordBuild(ctx, args[0], args[1], d)
	if err != nil {
		return err
	}
	return r.showBuild(b)
}

func recordedName(a client.BuildRecorded) string {
	return a.Repository + "/" + releaseVersion(a.Package, a.Version, a.Tag, a.Path)
}

func dependencyName(d client.BuildDependency) string {
	return d.Package + prefixed("@", d.Version)
}

func (r *artifactRun) showBuild(b client.Build) error {
	if r.json {
		writeJSONOut(r.stdout, b)
		return nil
	}
	r.line("%s %s, recorded %s%s", b.Name, b.Number, b.RecordedAt.UTC().Format(time.RFC3339), by(b.RecordedBy))
	if b.Revision != "" || b.VCS != nil {
		vcs := client.BuildVCS{}
		if b.VCS != nil {
			vcs = *b.VCS
		}
		r.line("  source: %s", strings.TrimSpace(vcs.URL+" "+vcs.Branch+" "+b.Revision))
	}
	if b.Agent != nil {
		r.line("  ran on: %s", strings.TrimSpace(b.Agent.Name+" "+b.Agent.Version))
	}
	if b.DurationSeconds != nil {
		r.line("  took: %s", time.Duration(*b.DurationSeconds*float64(time.Second)).Round(time.Second))
	}
	if b.URL != "" {
		r.line("  run: %s", b.URL)
	}
	for _, i := range b.Issues {
		r.line("  issue: %s", strings.TrimSpace(i.Key+" "+i.URL+" "+i.Summary))
	}
	r.line("published:")
	for _, a := range b.Artifacts {
		r.line("  %-8s %s%s", a.State, recordedName(a), prefixed("  module ", a.Module))
	}
	if b.Hidden > 0 {
		r.line("  and %d you may not read", b.Hidden)
	}
	if len(b.Dependencies) > 0 || b.HiddenDependencies > 0 {
		r.line("used:")
		for _, d := range b.Dependencies {
			r.line("  %s%s%s%s", dependencyName(d), prefixed("  ", d.Scope), prefixed("  module ", d.Module), prefixed("  from ", d.Repository))
		}
		if b.HiddenDependencies > 0 {
			r.line("  and %d from repositories you may not read", b.HiddenDependencies)
		}
	}
	if len(b.Environment) > 0 {
		r.line("environment:")
		names := make([]string, 0, len(b.Environment))
		for n := range b.Environment {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			r.line("  %s=%s", n, b.Environment[n])
		}
	}
	return nil
}

func buildShow(ctx context.Context, r *artifactRun, args []string) error {
	b, err := r.c.Build(ctx, args[0], args[1])
	if err != nil {
		return err
	}
	return r.showBuild(b)
}

func buildDiff(ctx context.Context, r *artifactRun, args []string) error {
	d, err := r.c.DiffBuilds(ctx, args[0], args[1], args[2])
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, d)
		return nil
	}
	r.line("%s %s since %s", d.Name, d.To.Number, d.From.Number)
	r.line("published: %d changed, %d added, %d removed, %d unchanged", len(d.Changed), len(d.Added), len(d.Removed), d.Unchanged)
	for _, c := range d.Changed {
		r.line("  ~ %s (was %s)", recordedName(c.To), cmpOr(cmpOr(c.From.Tag, c.From.Version), "other content"))
	}
	for _, a := range d.Added {
		r.line("  + %s", recordedName(a))
	}
	for _, a := range d.Removed {
		r.line("  - %s", recordedName(a))
	}
	u := d.Dependencies
	r.line("used: %d changed, %d added, %d removed, %d unchanged", len(u.Changed), len(u.Added), len(u.Removed), u.Unchanged)
	for _, c := range u.Changed {
		r.line("  ~ %s (was %s)%s", dependencyName(c.To), cmpOr(c.From.Version, "the same version, other content or scope"), prefixed("  module ", c.To.Module))
	}
	for _, a := range u.Added {
		r.line("  + %s%s", dependencyName(a), prefixed("  module ", a.Module))
	}
	for _, a := range u.Removed {
		r.line("  - %s%s", dependencyName(a), prefixed("  module ", a.Module))
	}
	if d.From.Hidden+d.To.Hidden > 0 {
		r.line("some of what they published is in repositories you may not read, and is not compared")
	}
	return nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func buildPromote(ctx context.Context, r *artifactRun, args []string) error {
	var routes []client.ReleaseRoute
	for _, a := range args[2:] {
		from, to, _ := strings.Cut(a, "=")
		if from == "" || to == "" {
			return usageError{fmt.Errorf("%q is not FROM=TO", a)}
		}
		routes = append(routes, client.ReleaseRoute{From: from, To: to})
	}
	done, err := r.c.PromoteBuild(ctx, args[0], args[1], routes)
	if errors.Is(err, context.Canceled) {
		err = errors.New("interrupted: whether it was promoted is not known; the same command again tells, and is safe")
	}
	if r.json {
		out := struct {
			client.ReleasePromoted
			Error string `json:"error,omitempty"`
		}{ReleasePromoted: done}
		if err != nil {
			out.Error = err.Error()
		}
		writeJSONOut(r.stdout, out)
	}
	for _, v := range done.Versions {
		name := v.From + "/" + releaseVersion(v.Package, v.Version, "", "")
		switch {
		case v.Error != "":
			fmt.Fprintf(r.stderr, "stowhouse: %s to %s: %s\n", printable(name), printable(v.To), printable(v.Error))
		case err == nil && !r.json:
			r.line("%s %s to %s", v.Status, name, v.To)
		}
	}
	return err
}

// buildInfo is the part of a JFrog Build Info document that is read.
type buildInfo struct {
	Name           string `json:"name"`
	Number         string `json:"number"`
	Started        string `json:"started"`
	DurationMillis int64  `json:"durationMillis"`
	URL            string `json:"url"`
	VCSRevision    string `json:"vcsRevision"`
	VCSURL         string `json:"vcsUrl"`
	VCS            []struct {
		Revision, URL, Branch string
	} `json:"vcs"`
	Agent      *struct{ Name, Version string } `json:"agent"`
	BuildAgent *struct{ Name, Version string } `json:"buildAgent"`
	Properties map[string]string               `json:"properties"`
	Issues     *struct {
		AffectedIssues []struct{ Key, URL, Summary string } `json:"affectedIssues"`
	} `json:"issues"`
	Modules []struct {
		ID        string `json:"id"`
		Artifacts []struct {
			Name, Path, SHA256 string
		} `json:"artifacts"`
		Dependencies []struct {
			ID, SHA256 string
			Scopes     []string
		} `json:"dependencies"`
	} `json:"modules"`
}

// buildInfoArtifact is an artifact of a Build Info document, to be found
// among what the server stores.
type buildInfoArtifact struct{ Module, Name, SHA256 string }

// buildInfoEnvPrefix is before the names of the environment variables a
// Build Info document holds among its properties.
const buildInfoEnvPrefix = "buildInfo.env."

// buildInfoStarted are the forms a Build Info document writes its start in.
var buildInfoStarted = []string{"2006-01-02T15:04:05.000-0700", "2006-01-02T15:04:05.000Z0700", time.RFC3339Nano}

// fromBuildInfo reads a JFrog Build Info JSON document: the build's name
// and number, the record without its artifacts, the artifacts to find, and
// what of the document is not carried over. Of its environment only the
// variables named in env are taken.
func fromBuildInfo(b []byte, env []string) (name, number string, d client.BuildDocument, artifacts []buildInfoArtifact, dropped []string, err error) {
	var raw map[string]json.RawMessage
	var bi buildInfo
	if json.Unmarshal(b, &raw) != nil || json.Unmarshal(b, &bi) != nil || bi.Name == "" || bi.Number == "" {
		return "", "", d, nil, nil, errors.New("it is no Build Info JSON document: it has no name and number")
	}
	known := []string{"name", "number", "started", "durationMillis", "url", "vcsRevision", "vcsUrl", "vcs", "agent", "buildAgent", "properties", "issues", "modules", "version", "type"}
	for k := range raw {
		if !slices.Contains(known, k) {
			dropped = append(dropped, "the field "+k)
		}
	}
	d.URL, d.Revision = bi.URL, bi.VCSRevision
	vcs := client.BuildVCS{URL: bi.VCSURL}
	if len(bi.VCS) > 0 {
		d.Revision, vcs.URL, vcs.Branch = cmpOr(bi.VCS[0].Revision, d.Revision), cmpOr(bi.VCS[0].URL, vcs.URL), bi.VCS[0].Branch
		if len(bi.VCS) > 1 {
			dropped = append(dropped, fmt.Sprintf("%d more source repositories: a record names one", len(bi.VCS)-1))
		}
	}
	if vcs != (client.BuildVCS{}) {
		d.VCS = &vcs
	}
	for _, layout := range buildInfoStarted {
		if at, perr := time.Parse(layout, bi.Started); perr == nil {
			at = at.UTC()
			d.StartedAt = &at
			if bi.DurationMillis > 0 && bi.DurationMillis < (1<<62)/int64(time.Millisecond) {
				end := at.Add(time.Duration(bi.DurationMillis) * time.Millisecond)
				d.FinishedAt = &end
			}
			break
		}
	}
	if bi.Started != "" && d.StartedAt == nil {
		dropped = append(dropped, "started: its time is not understood")
	}
	if a := cmpAgent(bi.Agent, bi.BuildAgent); a != nil {
		d.Agent = a
		if bi.Agent != nil && bi.BuildAgent != nil {
			dropped = append(dropped, "buildAgent: a record names the CI system only")
		}
	}
	held := 0
	d.Environment, _ = recordedEnvironment(env, func(n string) (string, bool) {
		v, ok := bi.Properties[buildInfoEnvPrefix+n]
		return v, ok
	})
	for k := range bi.Properties {
		if !strings.HasPrefix(k, buildInfoEnvPrefix) || !slices.Contains(env, strings.TrimPrefix(k, buildInfoEnvPrefix)) {
			held++
		}
	}
	if held > 0 {
		dropped = append(dropped, fmt.Sprintf("%d properties and environment variables: only those named with -env are recorded", held))
	}
	if bi.Issues != nil {
		for _, i := range bi.Issues.AffectedIssues {
			d.Issues = append(d.Issues, client.BuildIssue{Key: i.Key, URL: i.URL, Summary: i.Summary})
		}
	}
	for _, m := range bi.Modules {
		for _, a := range m.Artifacts {
			name := cmpOr(a.Path, a.Name)
			if len(a.SHA256) != 64 {
				dropped = append(dropped, fmt.Sprintf("artifact %s of module %s: it has no SHA-256 to find it by", name, m.ID))
				continue
			}
			artifacts = append(artifacts, buildInfoArtifact{Module: m.ID, Name: name, SHA256: strings.ToLower(a.SHA256)})
		}
		for _, dep := range m.Dependencies {
			if dep.ID == "" {
				continue
			}
			out := client.BuildDependency{Module: m.ID, Package: dep.ID, Scope: strings.Join(dep.Scopes, ",")}
			// group:artifact:version, as Maven and Gradle write it.
			if parts := strings.Split(dep.ID, ":"); len(parts) >= 2 && parts[len(parts)-1] != "" {
				out.Package, out.Version = strings.Join(parts[:len(parts)-1], ":"), parts[len(parts)-1]
			}
			if len(dep.SHA256) == 64 {
				out.SHA256 = strings.ToLower(dep.SHA256)
			}
			d.Dependencies = append(d.Dependencies, out)
		}
	}
	slices.Sort(dropped)
	return bi.Name, bi.Number, d, artifacts, dropped, nil
}

func cmpAgent(agents ...*struct{ Name, Version string }) *client.BuildAgent {
	for _, a := range agents {
		if a != nil && a.Name != "" {
			return &client.BuildAgent{Name: a.Name, Version: a.Version}
		}
	}
	return nil
}

func buildImport(ctx context.Context, r *artifactRun, args []string) error {
	b, err := readInput(args[0], r.stdin)
	if err != nil {
		return err
	}
	name, number, d, wanted, dropped, err := fromBuildInfo(b, r.build.env)
	if err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	name, number = cmpOr(r.build.name, name), cmpOr(r.build.number, number)
	// Each artifact is what the server stores under its SHA-256: a version
	// of a hosted package, or a file of a generic repository.
	seen := map[client.BuildArtifact]bool{}
	for _, w := range wanted {
		found, _, err := r.c.Search(ctx, client.AssetQuery{SHA256: w.SHA256, Repo: r.build.repo}, 20)
		if err != nil {
			return fmt.Errorf("finding %s: %w", w.Name, err)
		}
		if len(found) == 0 {
			dropped = append(dropped, fmt.Sprintf("artifact %s of module %s: the server stores no file with its SHA-256", w.Name, w.Module))
			continue
		}
		if len(found) > 1 && r.build.repo == "" {
			dropped = append(dropped, fmt.Sprintf("artifact %s of module %s: %d repositories hold it, and the first by name is recorded: -repo chooses", w.Name, w.Module, len(found)))
		}
		f := found[0]
		a := client.BuildArtifact{Repository: f.Repository, Package: f.Name, Version: f.Version, Module: w.Module}
		if f.Version == "" {
			a = client.BuildArtifact{Repository: f.Repository, Path: f.Path, SHA256: f.SHA256, Module: w.Module}
		}
		if key := (client.BuildArtifact{Repository: a.Repository, Package: a.Package, Version: a.Version, Path: a.Path}); !seen[key] {
			seen[key] = true
			d.Artifacts = append(d.Artifacts, a)
		}
	}
	for _, what := range dropped {
		fmt.Fprintf(r.stderr, "stowhouse: not carried over: %s\n", printable(what))
	}
	if len(d.Artifacts) == 0 {
		return errors.New("none of the build's artifacts is stored here, and a record needs one: upload them first")
	}
	if r.dryRun {
		if r.json {
			writeJSONOut(r.stdout, struct {
				Name     string               `json:"name"`
				Number   string               `json:"number"`
				Document client.BuildDocument `json:"document"`
				Dropped  []string             `json:"dropped"`
			}{name, number, d, dropped})
		} else {
			r.line("%s %s would be recorded with %d artifacts and %d dependencies; nothing was changed (-dry-run)", name, number, len(d.Artifacts), len(d.Dependencies))
		}
		return nil
	}
	rec, err := r.c.RecordBuild(ctx, name, number, d)
	if err != nil {
		return err
	}
	return r.showBuild(rec)
}
