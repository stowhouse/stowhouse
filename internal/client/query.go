package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/latest"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	queryPath = "/api/v1/query"
	// queryPage is how many rows are asked for at once, the most the
	// server gives.
	queryPage = 1000
	// DefaultQueryActLimit is how many files a query may download or
	// delete in one command, unless it says otherwise.
	DefaultQueryActLimit = 1000
	// MaxQueryActLimit is the most it may say.
	MaxQueryActLimit = 100000
)

// QueryRequest is a query (ADR 0145): Where in the query language over
// Find, "artifacts" or "builds".
type QueryRequest struct {
	Find   string   `json:"find,omitempty"`
	Where  string   `json:"where,omitempty"`
	Select []string `json:"select,omitempty"`
	Sort   string   `json:"sort,omitempty"`
	Limit  int      `json:"limit,omitempty"`
	After  string   `json:"after,omitempty"`
}

// QueryRow is one record: the fields selected, by name.
type QueryRow map[string]any

// queryCall asks for one page of q, decoded into out.
func (c *Client) queryCall(ctx context.Context, q QueryRequest, out any) error {
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: queryPath, Body: q, Repeat: true, MaxBytes: maxPage}, out)
	if hasStatus(err, http.StatusNotFound) {
		return fmt.Errorf("%w (queries need a server with query.enabled)", err)
	}
	return err
}

// Query returns the first limit records of q, reading as many pages as
// that takes; more is whether there are others.
func (c *Client) Query(ctx context.Context, q QueryRequest, limit int) (rows []QueryRow, more bool, err error) {
	rows = []QueryRow{}
	for {
		var page struct {
			Rows []QueryRow `json:"rows"`
			Next string     `json:"next"`
		}
		q.Limit = min(limit-len(rows), queryPage)
		if err := c.queryCall(ctx, q, &page); err != nil {
			return nil, false, err
		}
		rows = append(rows, page.Rows...)
		switch {
		case page.Next == "" || len(rows) >= limit:
			return rows[:min(len(rows), limit)], page.Next != "", nil
		case len(page.Rows) == 0 || page.Next == q.After:
			return nil, false, errors.New("the server's pages do not advance")
		}
		q.After = page.Next
	}
}

// found is an artifact as the commands that act on a query's answer need it.
type found struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	Type       string `json:"type"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
}

// ErrQueryTooMany is returned for a query that selects more files than a
// command may act on.
var ErrQueryTooMany = errors.New("the query selects more files than -limit allows: nothing was done; narrow it, or raise -limit")

// artifacts returns every artifact where selects, at most limit.
func (c *Client) artifacts(ctx context.Context, where string, limit int) ([]found, error) {
	if where == "" {
		return nil, errors.New("a condition is needed: a query without one selects everything")
	}
	if limit < 1 || limit > MaxQueryActLimit {
		return nil, fmt.Errorf("the limit is 1 to %d", MaxQueryActLimit)
	}
	q := QueryRequest{Where: where, Select: []string{"repository", "format", "type", "package", "version", "path", "size", "sha256"}}
	var out []found
	for {
		var page struct {
			Rows []found `json:"rows"`
			Next string  `json:"next"`
		}
		q.Limit = queryPage
		if err := c.queryCall(ctx, q, &page); err != nil {
			return nil, err
		}
		if out = append(out, page.Rows...); len(out) > limit {
			return nil, ErrQueryTooMany
		}
		switch {
		case page.Next == "":
			return out, nil
		case len(page.Rows) == 0 || page.Next == q.After:
			return nil, errors.New("the server's pages do not advance")
		}
		q.After = page.Next
	}
}

const proxyType = "proxy"

// QueryGetOptions configure QueryGet.
type QueryGetOptions struct {
	TransferOptions
	// Where selects the artifacts, and Limit bounds how many.
	Where string
	Limit int
	// Dir is the directory the files are written to, each below the name
	// of its repository; it is made when missing.
	Dir       string
	Overwrite bool
}

// QueryGet downloads the files of hosted repositories a query selects.
// What a proxy holds is named and not downloaded: its client's own path
// to it is not a query's to know.
func (c *Client) QueryGet(ctx context.Context, o QueryGetOptions) ([]Result, error) {
	rows, err := c.artifacts(ctx, o.Where, o.Limit)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("the query matches no file")
	}
	files := make([]download, len(rows))
	results := make([]Result, len(rows))
	for i, a := range rows {
		name := a.Repository + "/" + a.Path
		f := File{Repo: a.Repository, Path: a.Path, Size: a.Size, SHA256: a.SHA256,
			url: latest.ClientPath(a.Format, meta.HostedFile{Path: a.Path, Name: a.Package, Version: a.Version})}
		files[i] = download{f, name, true}
		results[i] = Result{Repo: a.Repository, Path: a.Path, Local: filepath.Join(o.Dir, filepath.FromSlash(name)), Size: a.Size, SHA256: a.SHA256}
		err := checkLocalName(name, runtime.GOOS == "windows")
		if a.Type == proxyType {
			err = errors.New("it is cached from an upstream, and a query downloads only what hosted repositories hold: ask the repository for it as its client does")
		}
		if err != nil {
			results[i].Status, results[i].Error = Failed, err.Error()
		}
	}
	if o.DryRun {
		return o.run(ctx, results, nil), nil
	}
	t, err := openTarget(o.Dir, o.Overwrite)
	if err != nil {
		return nil, err
	}
	defer t.root.Close()
	return o.run(ctx, results, func(ctx context.Context, i int, r *Result) error {
		return c.get(ctx, t, files[i], r)
	}), nil
}

// QueryRemoveOptions configure QueryRemove.
type QueryRemoveOptions struct {
	TransferOptions
	Where string
	Limit int
}

// QueryRemove deletes what a query selects among hosted repositories, the
// way it is deleted one by one: a file of a generic repository by its path,
// and of any other the whole version it belongs to, through the admin API.
// So the server's permissions, its trash can and its audit log apply as
// they do there. Everything is found before anything is deleted, also the
// files of those versions that the query did not select: the results name
// them after the others, Unselected. With DryRun the results say what would
// be deleted.
func (c *Client) QueryRemove(ctx context.Context, o QueryRemoveOptions) ([]Result, error) {
	rows, err := c.artifacts(ctx, o.Where, o.Limit)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("the query matches no file")
	}
	// version is one delete of a version, shared by its files.
	type version struct {
		once sync.Once
		err  error
	}
	versions := map[[3]string]*version{}
	var keys [][3]string
	named := map[[2]string]bool{}
	results := make([]Result, len(rows))
	for i, a := range rows {
		results[i] = Result{Repo: a.Repository, Path: a.Path, Size: a.Size, SHA256: a.SHA256}
		switch {
		case a.Type == proxyType:
			results[i].Status, results[i].Error = Failed, "it is cached from an upstream: a query deletes only what hosted repositories hold"
		case a.Format != config.FormatGeneric && a.Version == "":
			results[i].Status, results[i].Error = Failed, "it belongs to no version, and only versions and files of generic repositories are deleted"
		case a.Format != config.FormatGeneric:
			k := [3]string{a.Repository, a.Package, a.Version}
			if versions[k] == nil {
				versions[k] = &version{}
				keys = append(keys, k)
			}
			results[i].Package, results[i].Version = a.Package, a.Version
			named[[2]string{a.Repository, a.Path}] = true
		}
	}
	others, err := c.versionFiles(ctx, o.Parallel, keys, named)
	if err != nil {
		return nil, err
	}
	for _, a := range others {
		rows = append(rows, a)
		results = append(results, Result{Repo: a.Repository, Path: a.Path, Size: a.Size, SHA256: a.SHA256, Package: a.Package, Version: a.Version, Unselected: true})
	}
	return o.run(ctx, results, func(ctx context.Context, i int, r *Result) error {
		a := rows[i]
		path := repositoryPath(a.Repository, a.Path)
		v := versions[[3]string{a.Repository, a.Package, a.Version}]
		if v != nil {
			path = "/api/v1/hosted/" + url.PathEscape(a.Repository) + "/packages/" + url.PathEscape(a.Package) + "/versions/" + url.PathEscape(a.Version)
		}
		remove := func() error {
			lost := false // An attempt may have deleted it without saying so.
			return c.retry(ctx, func(int) error {
				resp, err := c.send(ctx, request{method: http.MethodDelete, path: path})
				if err == nil {
					_ = resp.Body.Close()
				} else if !lost || !hasStatus(err, http.StatusNotFound) {
					lost = lost || !hasStatus(err, http.StatusTooManyRequests, http.StatusServiceUnavailable)
					return err
				}
				return nil
			})
		}
		var err error
		if v == nil {
			err = remove()
		} else {
			v.once.Do(func() { v.err = needsViewer(remove(), "deleting a version") })
			err = v.err
		}
		if err == nil {
			r.Status = Deleted
		}
		return err
	}), nil
}

// versionFiles returns the files of the versions keys names (repository,
// package, version) that named does not hold yet: what the delete of those
// versions removes besides the files a query selected. It asks package by
// package, for as many versions at a time as one condition takes.
func (c *Client) versionFiles(ctx context.Context, parallel int, keys [][3]string, named map[[2]string]bool) ([]found, error) {
	var packages [][2]string
	of := map[[2]string][]string{}
	wanted := map[[3]string]bool{}
	for _, k := range keys {
		p := [2]string{k[0], k[1]}
		if of[p] == nil {
			packages = append(packages, p)
		}
		of[p] = append(of[p], queryText(k[2]))
		wanted[k] = true
	}
	var conditions []string
	for _, p := range packages {
		for vs := range slices.Chunk(of[p], meta.MaxQueryValues) {
			conditions = append(conditions, "repository = "+queryText(p[0])+" and package = "+queryText(p[1])+" and version in ("+strings.Join(vs, ", ")+")")
		}
	}
	answers, errs := make([][]found, len(conditions)), make([]error, len(conditions))
	each(ctx, parallel, len(conditions), func(i int) bool {
		answers[i], errs[i] = c.artifacts(ctx, conditions[i], MaxQueryActLimit)
		return errs[i] == nil
	})
	if err := errors.Join(ctx.Err(), errors.Join(errs...)); err != nil {
		return nil, fmt.Errorf("finding every file of the versions to delete: %w", err)
	}
	var out []found
	for _, files := range answers {
		for _, a := range files {
			f := [2]string{a.Repository, a.Path}
			if a.Type == proxyType || !wanted[[3]string{a.Repository, a.Package, a.Version}] || named[f] {
				continue
			}
			named[f] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// queryText is s as a text of the query language, in quotes.
func queryText(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// PropertiesChange sets and removes properties on the versions and files a
// query selects among hosted repositories.
type PropertiesChange struct {
	Where  string            `json:"where"`
	Set    map[string]string `json:"set,omitempty"`
	Remove []string          `json:"remove,omitempty"`
	// DryRun is sent as it is: the server changes nothing unless it is
	// false.
	DryRun bool `json:"dry_run"`
	Limit  int  `json:"limit,omitempty"`
}

// PropertiesChanged is what became of a PropertiesChange: the Status of an
// item is "planned", "applied", "forbidden" or "failed".
type PropertiesChanged struct {
	DryRun  bool           `json:"dry_run"`
	Summary map[string]int `json:"summary"`
	Items   []struct {
		Repository string `json:"repository"`
		Package    string `json:"package,omitempty"`
		Version    string `json:"version,omitempty"`
		Path       string `json:"path,omitempty"`
		Status     string `json:"status"`
		Error      string `json:"error,omitempty"`
	} `json:"items"`
}

// ChangeProperties sends a PropertiesChange. Sending it again does what
// sending it once does.
func (c *Client) ChangeProperties(ctx context.Context, p PropertiesChange) (PropertiesChanged, error) {
	var out PropertiesChanged
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: queryPath + "/properties", Body: p, Repeat: true, MaxBytes: maxPage}, &out)
	if hasStatus(err, http.StatusNotFound) {
		err = fmt.Errorf("%w (queries need a server with query.enabled)", err)
	}
	return out, err
}

// Properties returns the properties of a version of a hosted package, or
// with version "" of the file of a generic repository at the path name.
func (c *Client) Properties(ctx context.Context, repo, name, version string) (map[string]string, error) {
	path := "/api/v1/hosted/" + url.PathEscape(repo) + "/properties/" + latest.EscapePath(name)
	if version != "" {
		path = "/api/v1/hosted/" + url.PathEscape(repo) + "/packages/" + url.PathEscape(name) + "/versions/" + url.PathEscape(version) + "/properties"
	}
	var out struct {
		Properties map[string]string `json:"properties"`
	}
	if err := c.Do(ctx, Call{Method: http.MethodGet, Path: path, MaxBytes: maxPage}, &out); err != nil {
		return nil, err
	}
	if out.Properties == nil {
		out.Properties = map[string]string{}
	}
	return out.Properties, nil
}
