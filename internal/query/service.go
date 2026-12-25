package query

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Bounds on what one request costs.
const (
	// Timeout bounds one request, however many pages it reads.
	Timeout = 15 * time.Second
	// DefaultMaxConcurrent is how many queries run at once.
	DefaultMaxConcurrent = 4
	// refetch is how many rows are read at once after a first page of which
	// some were hidden, and maxPages how many such pages are read.
	refetch  = meta.MaxQueryLimit
	maxPages = 10
	// maxCursorBytes is the longest cursor taken: five texts, each as long
	// as a stored one gets, escaped and encoded.
	maxCursorBytes = 32 << 10
	// DefaultBulkLimit and MaxBulkLimit bound how many versions and files
	// one change of properties touches.
	DefaultBulkLimit = 100
	MaxBulkLimit     = 1000
)

// Errors of the Service, besides ErrSyntax and meta.ErrInvalid.
var (
	// ErrBusy is returned while as many queries run as may.
	ErrBusy = errors.New("query: as many queries are running as this server runs at once; retry")
	// ErrHidden is returned for a query that reads more that the caller may
	// not see than a request reads past.
	ErrHidden = errors.New("query: the query matches too much that you may not read; add a condition on the paths you may read")
)

// Changer writes properties; an *admin.Service is one.
type Changer interface {
	ChangeHostedProperties(ctx context.Context, by audit.Request, name, version string, c meta.PropertyChange) (meta.Properties, error)
}

// Options configure a Service.
type Options struct {
	Store meta.Queries
	// Repositories returns the configuration of every repository served.
	Repositories func() []config.Repository
	// Changer writes the properties a query selects; nil refuses that.
	Changer Changer
	// MaxConcurrent is how many queries run at once; not positive means
	// DefaultMaxConcurrent.
	MaxConcurrent int
	Logger        *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Service answers queries. It is safe for concurrent use.
type Service struct {
	o    Options
	slot chan struct{}
}

// New returns a Service.
func New(o Options) *Service {
	if o.Store == nil || o.Repositories == nil {
		panic("query: New needs a store and repositories")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxConcurrent <= 0 {
		o.MaxConcurrent = DefaultMaxConcurrent
	}
	return &Service{o: o, slot: make(chan struct{}, o.MaxConcurrent)}
}

// Caller is who asks.
type Caller struct {
	Principal   string
	OwnerUserID int64
	ClientIP    string
	// Authorize decides whether the caller may do action to path of
	// repository repo (auth.Authenticator.Authorize); with path "" whether
	// it may read anything of it.
	Authorize func(repo string, action auth.Action, path string) error
	// Whole reports whether the caller may read every path of a repository
	// (auth.Authenticator.ReadsWhole).
	Whole func(repo string) bool
}

func (c Caller) may(repo string, action auth.Action, path string) bool {
	return c.Authorize != nil && c.Authorize(repo, action, path) == nil
}

// Request is a query as the API takes it.
type Request struct {
	// Find is the entity, "" meaning artifacts.
	Find string `json:"find"`
	// Where is the condition (Parse), "" for every record.
	Where string `json:"where"`
	// Select are the fields to return, none meaning the entity's usual
	// ones.
	Select []string `json:"select"`
	// Sort is a sortable field, with "-" before it for the reverse; "" is
	// by repository for artifacts and the latest first for builds.
	Sort string `json:"sort"`
	// Limit is the page size, 0 meaning meta.DefaultQueryLimit.
	Limit int `json:"limit"`
	// After is the Next of the page before, of the same query.
	After string `json:"after"`
}

// Row is one record: the fields selected, by name.
type Row map[string]any

// Result is one page of a query.
type Result struct {
	Find string `json:"find"`
	Rows []Row  `json:"rows"`
	// Next is the After of the next page, or "" on the last one.
	Next string `json:"next,omitempty"`
}

// selectable are the fields a query can return, and usual those it returns
// when none is asked for.
var selectable = map[string][]string{
	meta.QueryArtifacts: {"repository", "format", "type", "package", "version", "path", "size", "sha256", "published", "publisher",
		"downloads", "last_download", "properties", "builds"},
	meta.QueryBuilds: {"name", "number", "recorded", "started", "finished", "duration", "revision", "branch", "url", "vcs_url",
		"agent", "agent_version", "artifacts"},
}

var usual = map[string][]string{
	meta.QueryArtifacts: {"repository", "format", "package", "version", "path", "size", "sha256", "published"},
	meta.QueryBuilds:    {"name", "number", "recorded", "started", "revision", "branch", "artifacts"},
}

// Selectable returns the fields a query for entity can return.
func Selectable(entity string) []string { return slices.Clone(selectable[entity]) }

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", meta.ErrInvalid, fmt.Sprintf(format, args...))
}

// cursor is Result.Next decoded: the query it is of, and where the last
// record of the page is in its order. It holds nothing the page does not
// show.
type cursor struct {
	// Query ties it to the entity, condition and order.
	Query   string    `json:"q"`
	Text    string    `json:"t,omitempty"`
	Int     int64     `json:"i,omitempty"`
	Time    time.Time `json:"c,omitzero"`
	Repo    string    `json:"r,omitempty"`
	Name    string    `json:"n,omitempty"`
	Version string    `json:"v,omitempty"`
	Path    string    `json:"p,omitempty"`
	ID      int64     `json:"b,omitempty"`
}

// queryID names the query a cursor is of.
func queryID(r Request, entity string) string {
	sum := sha256.Sum256([]byte(entity + "\x00" + r.Where + "\x00" + r.Sort))
	return base64.RawURLEncoding.EncodeToString(sum[:9])
}

func encodeCursor(id string, c meta.QueryCursor) (string, error) {
	b, err := json.Marshal(cursor{Query: id, Text: c.Value.Text, Int: c.Value.Int, Time: c.Value.Time.UTC(), Repo: c.Repo, Name: c.Name, Version: c.Version, Path: c.Path, ID: c.ID})
	return base64.RawURLEncoding.EncodeToString(b), err
}

func decodeCursor(id, s string) (*meta.QueryCursor, error) {
	bad := invalid("after is not the next of a page of this query")
	if len(s) > maxCursorBytes {
		return nil, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, bad
	}
	var c cursor
	if err := json.Unmarshal(b, &c); err != nil || c.Query != id {
		return nil, bad
	}
	return &meta.QueryCursor{Value: meta.QueryValue{Text: c.Text, Int: c.Int, Time: c.Time}, Repo: c.Repo, Name: c.Name, Version: c.Version, Path: c.Path, ID: c.ID}, nil
}

// contentOf says how a repository holds what a query reads of it; "" for
// one a query does not read (a group, a hosted registry of images).
func contentOf(r config.Repository) string {
	switch {
	case r.Type == config.TypeHosted && r.Format != config.FormatOCI:
		return meta.SBOMContentHosted
	case r.Type == config.TypeProxy && r.Format == config.FormatOCI:
		return meta.SBOMContentCachedOCI
	case r.Type == config.TypeProxy:
		return meta.SBOMContentCached
	}
	return ""
}

// repos are the repositories c may read something of, each with whether it
// reads all of it.
func (s *Service) repos(c Caller) []meta.QueryRepo {
	var out []meta.QueryRepo
	for _, r := range s.o.Repositories() {
		content := contentOf(r)
		if content == "" || !c.may(r.Name, auth.ActionRead, "") {
			continue
		}
		out = append(out, meta.QueryRepo{SBOMRepo: meta.SBOMRepo{Name: r.Name, Ecosystem: r.Ecosystem(), Content: content},
			Whole: c.Whole != nil && c.Whole(r.Name)})
	}
	slices.SortFunc(out, func(a, b meta.QueryRepo) int { return cmp.Compare(a.Name, b.Name) })
	if len(out) > meta.MaxQueryRepos {
		out = out[:meta.MaxQueryRepos]
	}
	return out
}

// compile checks r and returns the store's query of it for c, and the
// fields to return.
func (s *Service) compile(c Caller, r Request) (meta.Query, []string, error) {
	q := meta.Query{Entity: cmp.Or(r.Find, meta.QueryArtifacts), Limit: r.Limit}
	if !slices.Contains(meta.QueryEntities, q.Entity) {
		return q, nil, invalid("find is one of %s", strings.Join(meta.QueryEntities, ", "))
	}
	if r.Limit < 0 || r.Limit > meta.MaxQueryLimit {
		return q, nil, invalid("limit is 1 to %d", meta.MaxQueryLimit)
	}
	fields := r.Select
	if len(fields) == 0 {
		fields = usual[q.Entity]
	}
	if len(fields) > len(selectable[q.Entity]) {
		return q, nil, invalid("select names a field twice")
	}
	for i, f := range fields {
		if !slices.Contains(selectable[q.Entity], f) || slices.Contains(fields[:i], f) {
			return q, nil, invalid("select takes each of %s once", strings.Join(selectable[q.Entity], ", "))
		}
	}
	q.WithBuilds = slices.Contains(fields, "builds")
	var err error
	if q.Where, err = Parse(q.Entity, r.Where, s.o.Now()); err != nil {
		return q, nil, err
	}
	q.Sort, q.Desc = strings.CutPrefix(r.Sort, "-")
	if r.Sort == "" && q.Entity == meta.QueryBuilds {
		q.Desc = true // The latest first, as the list of builds is.
	}
	if r.After != "" {
		if q.After, err = decodeCursor(queryID(r, q.Entity), r.After); err != nil {
			return q, nil, err
		}
	}
	q.Repos = s.repos(c)
	if err := q.Validate(); err != nil {
		if r.After != "" && q.After != nil {
			// The rest was checked before: text in the cursor no column
			// can hold.
			probe := q
			probe.After = nil
			if probe.Validate() == nil {
				return q, nil, invalid("after is not the next of a page of this query")
			}
		}
		return q, nil, err
	}
	return q, fields, nil
}

// enter takes one of the places queries run in.
func (s *Service) enter() (leave func(), err error) {
	select {
	case s.slot <- struct{}{}:
		return func() { <-s.slot }, nil
	default:
		return nil, ErrBusy
	}
}

// Run answers r for c: a page of the records it selects among those c may
// read. Rows c may not have are left out before anything is counted, and
// Next is made of the last record shown, so neither tells of the others.
// What is in the trash can is never found.
func (s *Service) Run(ctx context.Context, c Caller, r Request) (Result, error) {
	q, fields, err := s.compile(c, r)
	if err != nil {
		return Result{}, err
	}
	out := Result{Find: q.Entity, Rows: []Row{}}
	if len(q.Repos) == 0 {
		return out, nil
	}
	leave, err := s.enter()
	if err != nil {
		return Result{}, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	limit := q.PageLimit()
	var last *meta.QueryCursor
	if q.Entity == meta.QueryBuilds {
		found, err := s.builds(ctx, c, q, limit+1)
		if err != nil {
			return Result{}, err
		}
		for _, b := range found[:min(len(found), limit)] {
			out.Rows = append(out.Rows, buildRow(b, fields))
		}
		if len(found) > limit {
			last = new(meta.QueryCursorOfBuild(found[limit-1], q.DefaultSort()))
		}
	} else {
		found, err := s.artifacts(ctx, c, q, limit+1)
		if err != nil {
			return Result{}, err
		}
		for _, a := range found[:min(len(found), limit)] {
			out.Rows = append(out.Rows, artifactRow(a, fields))
		}
		if len(found) > limit {
			last = new(found[limit-1].Cursor(q.DefaultSort()))
		}
	}
	if last != nil {
		if out.Next, err = encodeCursor(queryID(r, q.Entity), *last); err != nil {
			return Result{}, fmt.Errorf("query: %w", err)
		}
	}
	return out, nil
}

// timedOut names an error of a query whose time ran out.
func timedOut(ctx, parent context.Context, err error) error {
	if ctx.Err() != nil && parent.Err() == nil {
		return meta.ErrQueryTimeout
	}
	return err
}

// artifacts returns the first n artifacts of q that c may read, reading on
// past those it may not, or fewer when there are no more.
func (s *Service) artifacts(ctx context.Context, c Caller, q meta.Query, n int) ([]meta.QueryArtifact, error) {
	parent := ctx
	out := make([]meta.QueryArtifact, 0, n)
	q.Limit = min(n, meta.MaxQueryLimit)
	for range maxPages {
		rows, err := s.o.Store.QueryArtifacts(ctx, q)
		if err != nil {
			return nil, timedOut(ctx, parent, err)
		}
		for _, a := range rows {
			if c.may(a.Repo, auth.ActionRead, a.Name) {
				if out = append(out, a); len(out) == n {
					return out, nil
				}
			}
		}
		if len(rows) < q.Limit {
			return out, nil
		}
		q.After = new(rows[len(rows)-1].Cursor(q.DefaultSort()))
		q.Limit = refetch
	}
	return nil, ErrHidden
}

// builds is artifacts for builds: each with the artifacts c may read, and
// none of which it may read nothing.
func (s *Service) builds(ctx context.Context, c Caller, q meta.Query, n int) ([]meta.Build, error) {
	parent := ctx
	out := make([]meta.Build, 0, n)
	q.Limit = min(n, meta.MaxQueryLimit)
	for range maxPages {
		rows, err := s.o.Store.QueryBuilds(ctx, q)
		if err != nil {
			return nil, timedOut(ctx, parent, err)
		}
		for _, b := range rows {
			b.Artifacts = slices.DeleteFunc(slices.Clone(b.Artifacts), func(a meta.BuildArtifact) bool { return !c.may(a.Repo, auth.ActionRead, a.Name) })
			if len(b.Artifacts) > 0 {
				if out = append(out, b); len(out) == n {
					return out, nil
				}
			}
		}
		if len(rows) < q.Limit {
			return out, nil
		}
		q.After = new(meta.QueryCursorOfBuild(rows[len(rows)-1], q.DefaultSort()))
		q.Limit = refetch
	}
	return nil, ErrHidden
}

type buildRefJSON struct {
	Name   string `json:"name"`
	Number string `json:"number"`
}

// artifactRow is the fields of a.
func artifactRow(a meta.QueryArtifact, fields []string) Row {
	row := Row{}
	for _, f := range fields {
		switch f {
		case "properties":
			row[f] = a.Properties
			if a.Properties == nil {
				row[f] = meta.Properties{}
			}
		case "builds":
			refs := make([]buildRefJSON, len(a.Builds))
			for i, b := range a.Builds {
				refs[i] = buildRefJSON(b)
			}
			row[f] = refs
		default:
			if v, ok := a.QueryValue(f, ""); ok {
				row[f] = valueJSON(meta.QueryArtifacts, f, v)
			}
		}
	}
	return row
}

type buildArtifactJSON struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	Package    string `json:"package,omitempty"`
	Version    string `json:"version,omitempty"`
	Tag        string `json:"tag,omitempty"`
	Path       string `json:"path,omitempty"`
	Module     string `json:"module,omitempty"`
}

// buildRow is the fields of b, whose artifacts are those the caller may
// read.
func buildRow(b meta.Build, fields []string) Row {
	row := Row{}
	for _, f := range fields {
		if f == "artifacts" {
			as := make([]buildArtifactJSON, len(b.Artifacts))
			for i, a := range b.Artifacts {
				as[i] = buildArtifactJSON{Repository: a.Repo, Format: a.Ecosystem, Package: a.Name, Version: a.Version, Tag: a.Tag, Module: a.Module}
				if a.Ecosystem == config.FormatGeneric {
					as[i].Package, as[i].Path = "", a.Name
				}
			}
			row[f] = as
			continue
		}
		if v, ok := (meta.QueryBuildRecord{Build: b}).QueryValue(f, ""); ok {
			row[f] = valueJSON(meta.QueryBuilds, f, v)
		}
	}
	return row
}

// valueJSON is v, a value of field of entity, as a row shows it.
func valueJSON(entity, field string, v meta.QueryValue) any {
	f, _ := meta.QueryFieldOf(entity, field)
	switch f.Type {
	case meta.QueryInt:
		return v.Int
	case meta.QueryTime:
		return v.Time.UTC()
	}
	return v.Text
}

// BulkRequest changes the properties of what a query selects.
type BulkRequest struct {
	// Where selects artifacts of hosted repositories; it is required.
	// Their versions, and the files that have none, are what changes.
	Where string `json:"where"`
	// Set are the properties to write and Remove the keys to drop.
	Set    meta.Properties `json:"set"`
	Remove []string        `json:"remove"`
	// DryRun says what would change and changes nothing. It is the default:
	// only false changes anything.
	DryRun *bool `json:"dry_run"`
	// Limit is how many versions and files the request may touch, 0 meaning
	// DefaultBulkLimit. A query that selects more changes nothing.
	Limit int `json:"limit"`
}

// Outcomes of one version or file of a BulkRequest.
const (
	// BulkPlanned: a dry run would try to change it.
	BulkPlanned = "planned"
	// BulkApplied: it has the properties asked for now.
	BulkApplied = "applied"
	// BulkForbidden: the caller may read it and not write its properties.
	BulkForbidden = "forbidden"
	// BulkFailed: the change was refused; Error says why.
	BulkFailed = "failed"
)

// BulkItem is the outcome for one version, or with Version "" one file.
type BulkItem struct {
	Repository string `json:"repository"`
	Package    string `json:"package,omitempty"`
	Version    string `json:"version,omitempty"`
	Path       string `json:"path,omitempty"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
}

// BulkResult is what a BulkRequest did.
type BulkResult struct {
	DryRun  bool           `json:"dry_run"`
	Summary map[string]int `json:"summary"`
	Items   []BulkItem     `json:"items"`
}

// Annotate changes the properties of the versions and files r selects, as
// the caller, one by one: each change is audited as a change of that
// version's properties is, and one that fails does not undo the others.
// Whoever may publish a package may write its properties.
func (s *Service) Annotate(ctx context.Context, c Caller, r BulkRequest) (BulkResult, error) {
	out := BulkResult{DryRun: r.DryRun == nil || *r.DryRun, Summary: map[string]int{}, Items: []BulkItem{}}
	if s.o.Changer == nil {
		return out, invalid("this server does not change properties by a query")
	}
	if strings.TrimSpace(r.Where) == "" {
		return out, invalid("where is required: a change of properties names what it changes")
	}
	limit := cmp.Or(r.Limit, DefaultBulkLimit)
	if limit < 1 || limit > MaxBulkLimit {
		return out, invalid("limit is 1 to %d", MaxBulkLimit)
	}
	change := meta.PropertyChange{Set: r.Set, Remove: r.Remove}
	if len(r.Set) == 0 && len(r.Remove) == 0 {
		return out, invalid("name properties to set or to remove")
	}
	if _, _, err := change.Apply(nil); err != nil {
		return out, err
	}
	for _, k := range r.Remove {
		if _, ok := r.Set[k]; ok {
			return out, invalid("property %s is both set and removed", k)
		}
	}
	q, _, err := s.compile(c, Request{Where: r.Where})
	if err != nil {
		return out, err
	}
	hosted := meta.QueryExpr{Kind: meta.QueryCompare, Field: "type", Op: meta.QueryEq, Values: []meta.QueryValue{{Text: "hosted"}}}
	q.Where = &meta.QueryExpr{Kind: meta.QueryAnd, Args: []meta.QueryExpr{hosted, *q.Where}}
	if err := q.Validate(); err != nil {
		return out, err
	}
	leave, err := s.enter()
	if err != nil {
		return out, err
	}
	defer leave()
	qctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	// The files of a version follow each other in the order by repository,
	// package and version, so its units are counted as they come.
	type unit struct{ repo, name, version string }
	var units []unit
	done := false
	for range maxPages {
		q.Limit = refetch
		rows, err := s.o.Store.QueryArtifacts(qctx, q)
		if err != nil {
			return out, timedOut(qctx, ctx, err)
		}
		for _, a := range rows {
			u := unit{a.Repo, a.Name, a.Version}
			if !c.may(a.Repo, auth.ActionRead, a.Name) || len(units) > 0 && units[len(units)-1] == u {
				continue
			}
			if units = append(units, u); len(units) > limit {
				return out, invalid("the query selects more than %d versions and files, and nothing was changed: narrow it, or raise limit (at most %d)", limit, MaxBulkLimit)
			}
		}
		if done = len(rows) < q.Limit; done {
			break
		}
		q.After = new(rows[len(rows)-1].Cursor(q.DefaultSort()))
	}
	if !done {
		return out, invalid("the query selects more files than one request reads, and nothing was changed: narrow it")
	}
	for _, u := range units {
		item := BulkItem{Repository: u.repo, Package: u.name, Version: u.version, Status: BulkPlanned}
		if u.version == "" {
			item.Package, item.Path = "", u.name
		}
		switch {
		case !c.may(u.repo, auth.ActionWrite, u.name):
			item.Status = BulkForbidden
		case !out.DryRun:
			by := audit.Request{Repo: u.repo, ClientIP: c.ClientIP, Principal: c.Principal}
			before := s.o.Now()
			_, err := s.o.Changer.ChangeHostedProperties(audit.WithOwner(ctx, c.Principal, c.OwnerUserID), by, u.name, u.version, change)
			switch {
			case err != nil && ctx.Err() != nil:
				return out, ctx.Err()
			case errors.Is(err, meta.ErrInvalid):
				item.Status, item.Error = BulkFailed, strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": ")
			case err != nil:
				item.Status, item.Error = BulkFailed, "it could not be changed; the server log has the details"
				s.o.Logger.LogAttrs(ctx, slog.LevelError, "query: properties", slog.String("repo", u.repo), slog.String("name", u.name),
					slog.String("version", u.version), slog.Duration("took", s.o.Now().Sub(before)), slog.String("error", err.Error()))
			default:
				item.Status = BulkApplied
			}
		}
		out.Summary[item.Status]++
		out.Items = append(out.Items, item)
	}
	return out, nil
}
