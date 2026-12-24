package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/lockfile"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Request is one of the HTTP API's.
type Request struct {
	Method string
	// Path is escaped, with a leading slash.
	Path  string
	Query url.Values
	// Body, when not nil, is sent as JSON.
	Body any
}

// API makes requests to the HTTP API as the caller of a tool. An answer
// that is no success is an *APIError; its other errors are of the
// connection.
type API interface {
	Do(ctx context.Context, r Request) ([]byte, error)
}

// APIError is an answer of the API that is no success.
type APIError struct {
	Status int
	// Code is the stable code of the error, or "".
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Message }

// MaxAnswerBytes bounds an answer of the API that is read for a tool.
const MaxAnswerBytes = 16 << 20

// ToolTimeout bounds one call of a tool: an evaluation takes up to
// evaluate.Timeout.
const ToolTimeout = 90 * time.Second

// Bounds of a call of evaluate_versions.
const (
	// maxAsked is how many versions one call has evaluated, and
	// maxAskedFetch how many with fetch: a few requests, one after the
	// other.
	maxAsked      = 2000
	maxAskedFetch = 200
	// maxShown is how many versions a result lists, and maxAllowedShown
	// how many of the allowed ones when more were asked about.
	maxShown        = 100
	maxAllowedShown = 20
	// maxLockfile bounds a lockfile a call holds.
	maxLockfile = 1 << 20
)

// tool is one of the tools.
type tool struct {
	name, title, description string
	// schema is the JSON Schema of the arguments.
	schema object
	// openWorld is whether a call may have the registry ask an upstream.
	openWorld bool
	// text bounds a text of the result.
	text int
	run  func(ctx context.Context, s *Server, api API, args json.RawMessage) (any, error)
}

func (t *tool) describe() object {
	return object{"name": t.name, "title": t.title, "description": t.description, "inputSchema": t.schema,
		"annotations": object{"title": t.title, "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": t.openWorld}}
}

// inputError is a call's arguments refused, told to the model so that it
// corrects them.
type inputError struct{ msg string }

func (e *inputError) Error() string { return e.msg }

func badInput(format string, a ...any) error { return &inputError{fmt.Sprintf(format, a...)} }

// callTool answers tools/call. That a tool failed is a result too, which
// the model reads.
func (s *Server) callTool(ctx context.Context, c *call) (object, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(c.Params) == 0 || json.Unmarshal(c.Params, &p) != nil {
		return nil, failf(codeInvalidParams, "tools/call needs the name of a tool and its arguments")
	}
	i := slices.IndexFunc(s.tools, func(t *tool) bool { return t.name == p.Name })
	if i < 0 {
		return nil, failf(codeInvalidParams, "unknown tool %q", cut(p.Name, 64))
	}
	t := s.tools[i]
	ctx, cancel := context.WithTimeout(ctx, ToolTimeout)
	defer cancel()
	v, err := s.run(ctx, t, c.api, p.Arguments)
	var text []byte
	if err == nil {
		if v, err = tidy(v, t.text); err == nil {
			text, err = json.Marshal(v)
		}
		if err == nil && len(text) > maxResultBytes {
			err = badInput("the result is larger than %d KiB: ask for less at once", maxResultBytes>>10)
		}
	}
	if c.done != nil {
		c.done(t.name, err != nil)
	}
	if err != nil {
		return s.result(c, object{"content": []object{{"type": "text", "text": cut(clean(s.explain(ctx, t, err)), 2*maxText)}}, "isError": true}), nil
	}
	return s.result(c, object{"content": []object{{"type": "text", "text": string(text)}}, "structuredContent": v, "isError": false}), nil
}

// run runs t, whose panic ends its call alone.
func (s *Server) run(ctx context.Context, t *tool, api API, args json.RawMessage) (v any, err error) {
	defer func() {
		if p := recover(); p != nil {
			s.o.Logger.ErrorContext(ctx, "mcp: panic", "tool", t.name, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			v, err = nil, errors.New("the tool failed")
		}
	}()
	return t.run(ctx, s, api, args)
}

// explain is what a model is told of err.
func (s *Server) explain(ctx context.Context, t *tool, err error) string {
	var in *inputError
	var ae *APIError
	switch {
	case errors.As(err, &in):
		return "invalid arguments: " + in.msg
	case errors.As(err, &ae):
		switch {
		case ae.Status == http.StatusNotFound && ae.Code == "":
			return "the server does not offer this: its admin API is off (ui.enabled), or it is an older version"
		case ae.Status == http.StatusForbidden:
			return "the token may not do this: " + ae.Message
		case ae.Status == http.StatusTooManyRequests || ae.Status == http.StatusServiceUnavailable:
			return "the registry is busy, or the token's limit is reached; try again later: " + ae.Message
		}
		return "the registry refused the request: " + ae.Message
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("the registry did not answer within %s; ask about fewer versions, or without fetch", ToolTimeout)
	}
	s.o.Logger.LogAttrs(ctx, slog.LevelWarn, "mcp: tool failed", slog.String("tool", t.name), slog.String("err", err.Error()))
	return "the tool failed: " + err.Error()
}

// arguments decodes a call's arguments into p, which names all there are.
func arguments(raw json.RawMessage, p any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		return badInput("%s", strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}

// get reads path of the API into out.
func get(ctx context.Context, api API, path string, q url.Values, out any) error {
	return do(ctx, api, Request{Method: http.MethodGet, Path: path, Query: q}, out)
}

func do(ctx context.Context, api API, r Request, out any) error {
	b, err := api.Do(ctx, r)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, out) != nil {
		return errors.New("the registry's answer is not the JSON expected")
	}
	return nil
}

func properties(required []string, p object) object {
	return object{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": p, "required": required, "additionalProperties": false}
}

func text(description string) object { return object{"type": "string", "description": description} }

var (
	repositoryArg = text("Name of the repository or group the project installs from.")
	fetchArg      = object{"type": "boolean", "default": false,
		"description": "Let the registry fetch metadata it has not cached from the upstream. Use it when an outcome is \"unknown\"."}
	coordinatesArg = text(`The version, as "<format>:<name>@<version>", such as "npm:left-pad@1.3.0".`)
)

// tools returns the tools, in the order they are listed. Their names and
// arguments are only ever added to (ADR 0133).
func tools(files bool) []*tool {
	lock := object{
		"format":  object{"type": "string", "enum": lockfile.Formats(), "description": "What the lockfile is; needed with content."},
		"content": text("The lockfile's text, at most 1 MiB."),
	}
	if files {
		lock["path"] = text("Path of the lockfile below the working directory, instead of its content.")
	}
	return []*tool{
		{name: "evaluate_versions", title: "Evaluate versions", openWorld: true, text: maxText, run: evaluateVersions,
			description: "Whether a repository's policy allows versions to be downloaded, with the rule and the reason when it refuses. " +
				"Takes coordinates, or a lockfile for all it installs. Nothing is downloaded or recorded. " +
				"Outcomes: allowed, refused, unknown (a fact is missing, see missing), not_found, forbidden, error. " + untrusted,
			schema: properties([]string{"repository"}, object{
				"repository": repositoryArg,
				"coordinates": object{"type": "array", "items": object{"type": "string"}, "maxItems": maxAsked,
					"description": `The versions, each as "<format>:<name>@<version>".`},
				"lockfile": object{"type": "object", "additionalProperties": false, "properties": lock, "description": "A lockfile, instead of coordinates."},
				"fetch":    fetchArg,
			})},
		{name: "find_allowed_version", title: "Find the nearest allowed version", openWorld: true, text: maxText, run: findAllowed,
			description: "For a version a repository refuses or does not have, the nearest version it allows, newer and older, and why those in between are refused. " +
				fmt.Sprintf("At most %d versions on each side are judged. For npm, pypi, go, cargo, maven, nuget and rubygems. ", evaluate.MaxNeighbours) +
				"A newer or older version may not be compatible: check it. " + untrusted,
			schema: properties([]string{"repository", "coordinates"}, object{"repository": repositoryArg, "coordinates": coordinatesArg, "fetch": fetchArg})},
		{name: "search_packages", title: "Search packages", text: maxText, run: searchPackages,
			description: "Packages the registry stores or has cached whose name, description or keywords match, in the repositories the token may read, with the latest policy decision. " + untrusted,
			schema: properties([]string{"query"}, object{
				"query":      text("What to look for: a name, or words."),
				"repository": text("Only in this repository."),
				"format":     text("Only packages of this format, such as npm or pypi."),
				"limit":      object{"type": "integer", "minimum": 1, "maximum": maxSearch, "default": defaultSearch},
				"offset":     object{"type": "integer", "minimum": 0, "description": "The next_offset of the result before."},
			})},
		{name: "get_version_details", title: "Licence and vulnerabilities of a version", text: maxText, run: versionDetails,
			description: "The licence a stored or cached version declares, and its known vulnerabilities: from scans of its SBOM, and for a proxy repository from OSV. " +
				"Says so when the registry does not scan or keep such records: no findings is then no all-clear. " + untrusted,
			schema: properties([]string{"repository", "coordinates"}, object{"repository": repositoryArg, "coordinates": coordinatesArg})},
		{name: "get_client_config", title: "Client configuration", text: maxConfigText, run: clientConfig,
			description: "How to configure package managers for a repository: the files and commands. They hold no token: they name an environment variable or a placeholder that the user fills in. Never ask the user for the token.",
			schema:      properties([]string{"repository"}, object{"repository": text("Name of the repository or group.")})},
	}
}

// versionAnswer is the outcome of one version.
type versionAnswer struct {
	Coordinates string           `json:"coordinates"`
	Outcome     evaluate.Outcome `json:"outcome"`
	Rule        string           `json:"rule,omitempty"`
	Reason      string           `json:"reason,omitempty"`
	Missing     []string         `json:"missing,omitempty"`
	Approvals   []string         `json:"approvals,omitempty"`
	Waivers     []string         `json:"waivers,omitempty"`
	DryRun      []string         `json:"dry_run_findings,omitempty"`
	Stale       bool             `json:"stale,omitempty"`
	Rules       []ruleAnswer     `json:"rules,omitempty"`
}

type ruleAnswer struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Outcome  string `json:"outcome"`
	Enforced bool   `json:"enforced"`
	Reason   string `json:"reason"`
}

// toAnswer is r for a result; full has what each rule says.
func toAnswer(r evaluate.Result, full bool) versionAnswer {
	a := versionAnswer{Coordinates: r.Coordinates, Outcome: r.Outcome, Rule: r.Rule, Reason: r.Reason, Missing: first(r.Missing, 5),
		Approvals: first(r.Approvals, 5), Waivers: first(r.Waivers, 5), DryRun: first(r.DryRunFindings, 5), Stale: r.Stale}
	if full {
		for _, x := range first(r.Rules, 50) {
			a.Rules = append(a.Rules, ruleAnswer{x.Name, x.Type, x.Outcome, x.Enforced, x.Reason})
		}
	}
	return a
}

func first[T any](s []T, n int) []T { return s[:min(len(s), n)] }

type evaluation struct {
	Repository string `json:"repository"`
	Fetch      bool   `json:"fetch"`
	// Summary counts the versions by outcome.
	Summary map[evaluate.Outcome]int `json:"summary"`
	Results []versionAnswer          `json:"results"`
	// NotListed counts the versions judged that Results leaves out, and
	// NotEvaluated those not asked about: they are over the limits.
	NotListed    int                `json:"not_listed,omitempty"`
	NotEvaluated int                `json:"not_evaluated,omitempty"`
	Skipped      []lockfile.Skipped `json:"skipped,omitempty"`
	SkippedCount int                `json:"skipped_count,omitempty"`
	Note         string             `json:"note,omitempty"`
}

func evaluateVersions(ctx context.Context, s *Server, api API, raw json.RawMessage) (any, error) {
	var a struct {
		Repository  string         `json:"repository"`
		Coordinates []string       `json:"coordinates"`
		Lockfile    *lockfileInput `json:"lockfile"`
		Fetch       bool           `json:"fetch"`
	}
	if err := arguments(raw, &a); err != nil {
		return nil, err
	}
	switch {
	case a.Repository == "":
		return nil, badInput("repository is needed")
	case (len(a.Coordinates) == 0) == (a.Lockfile == nil):
		return nil, badInput("either coordinates or a lockfile is needed")
	}
	out := evaluation{Repository: a.Repository, Fetch: a.Fetch, Summary: map[evaluate.Outcome]int{}, Results: []versionAnswer{}}
	var cs []string
	if a.Lockfile != nil {
		l, err := a.Lockfile.read(s.o)
		if err != nil {
			return nil, err
		}
		for _, c := range l.Packages {
			cs = append(cs, c.String())
		}
		out.Skipped, out.SkippedCount = first(l.Skipped, maxAllowedShown), len(l.Skipped)
		if len(cs) == 0 {
			out.Note = "nothing was evaluated: the lockfile has no package that comes from a registry known here"
			return out, nil
		}
	} else {
		for n, c := range a.Coordinates {
			if _, err := evaluate.ParseItem(c); err != nil {
				return nil, badInput("coordinates[%d]: %v", n, err)
			}
			if !slices.Contains(cs, c) || len(a.Coordinates) > maxShown {
				cs = append(cs, c)
			}
		}
	}
	most := maxAsked
	if a.Fetch {
		most = maxAskedFetch
	}
	var all []evaluate.Result
	asked := 0
	for part := range evaluate.Chunks(first(cs, most), a.Fetch) {
		var res evaluate.Response
		err := do(ctx, api, Request{Method: http.MethodPost, Path: evaluate.Path, Body: object{"repo": a.Repository, "coordinates": part, "fetch": a.Fetch}}, &res)
		if err != nil && asked > 0 {
			// What is known is worth more than the error.
			out.Note = "the evaluation ended early: " + s.explain(ctx, s.tools[0], err)
			break
		}
		if err == nil && len(res.Results) != len(part) {
			err = errors.New("the registry's answer is not one to the question")
		}
		if err != nil {
			return nil, err
		}
		all, asked = append(all, res.Results...), asked+len(part)
	}
	out.NotEvaluated = len(cs) - asked
	for _, r := range all {
		out.Summary[r.Outcome]++
	}
	out.list(all)
	return out, nil
}

// list puts all in Results when they are few; else those that are not
// allowed first, the refused ones before the others.
func (e *evaluation) list(all []evaluate.Result) {
	if len(all) > maxAllowedShown {
		rank := func(r evaluate.Result) int {
			switch r.Outcome {
			case evaluate.Refused:
				return 0
			case evaluate.Allowed:
				return 2
			}
			return 1
		}
		slices.SortStableFunc(all, func(a, b evaluate.Result) int { return rank(a) - rank(b) })
	}
	allowed := 0
	for _, r := range all {
		if r.Outcome == evaluate.Allowed {
			allowed++
		}
		if len(e.Results) == maxShown || r.Outcome == evaluate.Allowed && allowed > maxAllowedShown {
			e.NotListed++
			continue
		}
		e.Results = append(e.Results, toAnswer(r, len(all) == 1))
	}
}

type lockfileInput struct {
	Format  lockfile.Format `json:"format"`
	Content string          `json:"content"`
	Path    string          `json:"path"`
}

func (l *lockfileInput) read(o Options) (lockfile.Lockfile, error) {
	none := lockfile.Lockfile{}
	var in io.Reader
	f := l.Format
	switch {
	case l.Path != "" && o.ReadLockfile == nil:
		return none, badInput("lockfile.path: this server cannot read files; send the content")
	case l.Path != "" && l.Content != "":
		return none, badInput("lockfile: path and content exclude each other")
	case l.Path != "":
		// By its name alone: a call must not read any other file.
		detected, ok := lockfile.Detect(l.Path)
		if !ok {
			return none, badInput("lockfile.path: the name is not one of a lockfile that is read")
		}
		if f == "" {
			f = detected
		}
		b, err := o.ReadLockfile(l.Path)
		if err != nil {
			return none, badInput("lockfile.path: %v", err)
		}
		in = bytes.NewReader(b)
	case l.Content == "":
		return none, badInput("lockfile.content is needed")
	case len(l.Content) > maxLockfile:
		return none, badInput("lockfile.content is larger than 1 MiB: ask with stowhouse policy explain -lockfile instead")
	default:
		in = strings.NewReader(l.Content)
	}
	if !slices.Contains(lockfile.Formats(), f) {
		return none, badInput("lockfile.format must be one of %v", lockfile.Formats())
	}
	out, err := lockfile.Read(f, in, o.Hosts...)
	if err != nil {
		return none, badInput("%v", err)
	}
	return out, nil
}

func findAllowed(ctx context.Context, _ *Server, api API, raw json.RawMessage) (any, error) {
	var a struct {
		Repository  string `json:"repository"`
		Coordinates string `json:"coordinates"`
		Fetch       bool   `json:"fetch"`
	}
	if err := arguments(raw, &a); err != nil {
		return nil, err
	}
	if a.Repository == "" || a.Coordinates == "" {
		return nil, badInput("repository and coordinates are needed")
	}
	var res evaluate.NearestResponse
	err := do(ctx, api, Request{Method: http.MethodPost, Path: evaluate.NearestPath,
		Body: evaluate.NearestRequest{Repo: a.Repository, Coordinates: a.Coordinates, Fetch: a.Fetch}}, &res)
	if err != nil {
		return nil, err
	}
	type found struct {
		Repository string               `json:"repository"`
		Fetch      bool                 `json:"fetch"`
		Asked      versionAnswer        `json:"asked"`
		Nearest    string               `json:"nearest,omitempty"`
		Newer      string               `json:"newer,omitempty"`
		Older      string               `json:"older,omitempty"`
		Candidates int                  `json:"candidates"`
		Judged     []evaluate.Neighbour `json:"judged"`
		Limited    bool                 `json:"limited"`
		Note       string               `json:"note,omitempty"`
	}
	return found{res.Repo, res.Fetch, toAnswer(res.Asked, true), res.Nearest, res.Newer, res.Older, res.Candidates, res.Judged, res.Limited, res.Note}, nil
}

const (
	defaultSearch = 20
	maxSearch     = 50
)

func searchPackages(ctx context.Context, _ *Server, api API, raw json.RawMessage) (any, error) {
	var a struct {
		Query      string `json:"query"`
		Repository string `json:"repository"`
		Format     string `json:"format"`
		Limit      *int   `json:"limit"`
		Offset     int    `json:"offset"`
	}
	if err := arguments(raw, &a); err != nil {
		return nil, err
	}
	limit := defaultSearch
	if a.Limit != nil {
		limit = *a.Limit
	}
	switch {
	case a.Query == "":
		return nil, badInput("query is needed")
	case limit < 1 || limit > maxSearch:
		return nil, badInput("limit must be between 1 and %d", maxSearch)
	case a.Offset < 0:
		return nil, badInput("offset must not be negative")
	}
	q := url.Values{"q": {a.Query}, "limit": {strconv.Itoa(limit)}}
	set(q, "repo", a.Repository)
	set(q, "format", a.Format)
	if a.Offset > 0 {
		q.Set("offset", strconv.Itoa(a.Offset))
	}
	type decision struct {
		Decision string `json:"decision,omitempty"`
		Rule     string `json:"rule,omitempty"`
		Reason   string `json:"reason,omitempty"`
	}
	var res struct {
		Results []struct {
			Repository  string    `json:"repository"`
			Format      string    `json:"format"`
			Name        string    `json:"name"`
			Version     string    `json:"version,omitempty"`
			Description string    `json:"description,omitempty"`
			UpdatedAt   string    `json:"updated_at"`
			Decision    *decision `json:"decision,omitempty"`
		} `json:"results"`
		NextOffset int `json:"next_offset,omitempty"`
	}
	return &res, get(ctx, api, "/api/v1/search", q, &res)
}

func set(q url.Values, name, v string) {
	if v != "" {
		q.Set(name, v)
	}
}

// maxFindings is how many vulnerabilities of a version are listed.
const maxFindings = 50

type licenceAnswer struct {
	Repository string   `json:"repository"`
	Version    string   `json:"version"`
	Licence    string   `json:"licence"`
	Status     string   `json:"status"`
	Declared   []string `json:"declared"`
	Policy     any      `json:"policy,omitempty"`
}

// vulnerabilityAnswer is one vulnerability, from a scan or from OSV.
type vulnerabilityAnswer struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases,omitempty"`
	Severity      string   `json:"severity"`
	FixedVersions []string `json:"fixed_versions,omitempty"`
	Undetermined  bool     `json:"undetermined,omitempty"`
	// Component is what of the version's contents has it, and Scanner who
	// says so.
	Component *struct {
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
	} `json:"component,omitempty"`
	Scanner string          `json:"scanner,omitempty"`
	KEV     json.RawMessage `json:"kev,omitempty"`
	EPSS    *float64        `json:"epss,omitempty"`
	Gate    struct {
		Status string `json:"status"`
		Rule   string `json:"rule,omitempty"`
	} `json:"gate"`
	Waiver json.RawMessage `json:"waiver,omitempty"`
}

type versionReport struct {
	Repository  string          `json:"repository"`
	Coordinates string          `json:"coordinates"`
	Licences    []licenceAnswer `json:"licences"`
	// Scans are the findings of scans of the version's SBOM.
	Scans struct {
		Enabled  bool                  `json:"enabled"`
		Findings []vulnerabilityAnswer `json:"findings"`
		More     bool                  `json:"more,omitempty"`
	} `json:"scans"`
	// OSV are the vulnerabilities its own coordinates have in OSV.
	OSV struct {
		Enabled  bool                  `json:"enabled"`
		Findings []vulnerabilityAnswer `json:"findings"`
		More     bool                  `json:"more,omitempty"`
	} `json:"osv"`
	Notes []string `json:"notes"`
}

func versionDetails(ctx context.Context, _ *Server, api API, raw json.RawMessage) (any, error) {
	var a struct {
		Repository  string `json:"repository"`
		Coordinates string `json:"coordinates"`
	}
	if err := arguments(raw, &a); err != nil {
		return nil, err
	}
	if a.Repository == "" {
		return nil, badInput("repository is needed")
	}
	i, err := evaluate.ParseItem(a.Coordinates)
	switch {
	case err != nil:
		return nil, badInput("coordinates: %v", err)
	case i.File != "":
		return nil, badInput("coordinates: name a version, without '#'")
	}
	out := versionReport{Repository: a.Repository, Coordinates: a.Coordinates, Licences: []licenceAnswer{}, Notes: []string{}}
	out.Scans.Findings, out.OSV.Findings = []vulnerabilityAnswer{}, []vulnerabilityAnswer{}
	name, spellings := stored(i.Coordinates)
	osvApplies := true
	for _, v := range spellings {
		q := func(limit int) url.Values {
			return url.Values{"repo": {a.Repository}, "package": {name}, "version": {v}, "limit": {strconv.Itoa(limit)}}
		}
		var l struct {
			Components []licenceAnswer `json:"components"`
		}
		declared := q(10)
		declared.Set("source", "declared")
		if err := get(ctx, api, "/api/v1/licences/components", declared, &l); err != nil {
			return nil, err
		}
		out.Licences = append(out.Licences, l.Components...)

		var scans struct {
			Enabled  bool                  `json:"scan_enabled"`
			Findings []vulnerabilityAnswer `json:"findings"`
			Next     int                   `json:"next_offset"`
		}
		if err := get(ctx, api, "/api/v1/vulnerabilities", q(maxFindings), &scans); err != nil {
			return nil, err
		}
		out.Scans.Enabled, out.Scans.More = scans.Enabled, out.Scans.More || scans.Next > 0
		out.Scans.Findings = append(out.Scans.Findings, scans.Findings...)

		if !osvApplies {
			continue
		}
		var osv struct {
			Enabled  bool `json:"enabled"`
			Versions []struct {
				Findings []vulnerabilityAnswer `json:"findings"`
			} `json:"versions"`
		}
		err := get(ctx, api, "/api/v1/vulnerabilities/proxied", q(maxFindings), &osv)
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusBadRequest {
			osvApplies = false // Not a proxy, or not of a format OSV has.
			continue
		}
		if err != nil {
			return nil, err
		}
		out.OSV.Enabled = osv.Enabled
		for _, v := range osv.Versions {
			out.OSV.Findings = append(out.OSV.Findings, v.Findings...)
		}
	}
	out.OSV.More = len(out.OSV.Findings) > maxFindings
	out.Scans.Findings, out.OSV.Findings = first(out.Scans.Findings, maxFindings), first(out.OSV.Findings, maxFindings)
	if len(out.Licences) == 0 {
		out.Notes = append(out.Notes, "no licence is recorded: the repository does not store or has not cached this version, or its format declares none")
	}
	if !out.Scans.Enabled {
		out.Notes = append(out.Notes, "the registry does not scan: that there are no findings of scans says nothing")
	} else if len(out.Scans.Findings) == 0 {
		out.Notes = append(out.Notes, "no scan has findings: the version is clean, or was never scanned")
	}
	switch {
	case !osvApplies:
		out.Notes = append(out.Notes, "OSV's records are looked up for proxy repositories of formats OSV covers, which this is not")
	case !out.OSV.Enabled:
		out.Notes = append(out.Notes, "the registry keeps no vulnerability records of OSV: that there are none here says nothing")
	case len(out.OSV.Findings) == 0:
		out.Notes = append(out.Notes, "OSV has no record that covers this version, or the repository has not cached it")
	}
	return out, nil
}

// stored returns the name c's package is stored and cached by, and how its
// version may be spelled there.
func stored(c coord.Coordinates) (name string, versions []string) {
	name, versions = c.Name, []string{c.Version}
	add := func(v string) {
		if !slices.Contains(versions, v) {
			versions = append(versions, v)
		}
	}
	switch c.Ecosystem {
	case config.FormatPyPI:
		name = format.NormalizePackage(c.Ecosystem, name)
		if v, err := version.ParsePEP440(c.Version); err == nil {
			// As a proxy caches a file, and as a hosted repository stores a
			// release.
			versions = []string{v.String()}
			if r, ok := version.PEP440Release(c.Version); ok {
				add(r)
			}
		}
	case config.FormatNuGet:
		name, versions = nuget.NormalizeID(name), []string{nuget.NormalizeVersion(c.Version)}
	case config.FormatNPM, config.FormatCargo:
		// As published.
	default:
		name = format.NormalizePackage(c.Ecosystem, name)
	}
	return name, versions
}

func clientConfig(ctx context.Context, _ *Server, api API, raw json.RawMessage) (any, error) {
	var a struct {
		Repository string `json:"repository"`
	}
	if err := arguments(raw, &a); err != nil {
		return nil, err
	}
	if a.Repository == "" {
		return nil, badInput("repository is needed")
	}
	// Only what is known to hold no secret.
	var res struct {
		Repository       string `json:"repository"`
		Format           string `json:"format"`
		Type             string `json:"type"`
		URL              string `json:"url"`
		AnonymousRead    bool   `json:"anonymous_read"`
		Publishes        bool   `json:"publishes"`
		PublishTo        string `json:"publish_to,omitempty"`
		TokenEnv         string `json:"token_env"`
		TokenPlaceholder string `json:"token_placeholder"`
		Snippets         []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Where string `json:"where"`
			Text  string `json:"text"`
			Note  string `json:"note,omitempty"`
		} `json:"snippets"`
	}
	return &res, get(ctx, api, "/api/v1/repositories/"+url.PathEscape(a.Repository)+"/client-config", nil, &res)
}
