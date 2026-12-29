package client

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// Bounds of how many files are transferred at a time.
const (
	DefaultParallel = 4
	MaxParallel     = 32
)

// Status is what became of a file.
type Status string

// Statuses.
const (
	Uploaded     Status = "uploaded"
	Replaced     Status = "replaced"
	Downloaded   Status = "downloaded"
	Unchanged    Status = "unchanged"
	Deleted      Status = "deleted"
	Planned      Status = "planned"
	Failed       Status = "failed"
	NotAttempted Status = "not_attempted"
)

// Result is what became of one file.
type Result struct {
	Status Status `json:"status"`
	Repo   string `json:"repository"`
	Path   string `json:"path"`
	// Local is the file on this machine, for a transfer.
	Local  string `json:"local,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	// Package and Version name the version a query deletes the file with:
	// a version is deleted whole. Unselected says that the query did not
	// select the file itself.
	Package    string `json:"package,omitempty"`
	Version    string `json:"version,omitempty"`
	Unselected bool   `json:"unselected,omitempty"`
	Error      string `json:"error,omitempty"`
}

// TransferOptions are what Put, Get and Remove have in common.
type TransferOptions struct {
	// Parallel is how many files are worked on at a time, at least 1.
	Parallel int
	// DryRun says what would be done and does none of it.
	DryRun bool
	// Done, when set, is called with each result as it is known, one at a
	// time. The results returned have all of them, in order.
	Done func(Result)
}

// each calls f for 0 to n-1, parallel at a time, until it returns false or
// ctx is done, and returns once all calls have.
func each(ctx context.Context, parallel, n int, f func(i int) bool) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	next, stopped := 0, false
	take := func() (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		if stopped || next == n || ctx.Err() != nil {
			return 0, false
		}
		next++
		return next - 1, true
	}
	for range min(max(parallel, 1), n) {
		wg.Go(func() {
			for i, ok := take(); ok; i, ok = take() {
				if !f(i) {
					mu.Lock()
					stopped = true
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
}

// run works through results, whose every element starts as what is planned.
// One failure does not stop the others, except that of the credentials:
// every other file would fail as well, and the server counts it as an
// attempt to guess.
func (o TransferOptions) run(ctx context.Context, results []Result, work func(ctx context.Context, i int, r *Result) error) []Result {
	var mu sync.Mutex
	report := func(r Result) {
		if o.Done != nil {
			mu.Lock()
			defer mu.Unlock()
			o.Done(r)
		}
	}
	for i := range results {
		if results[i].Status == "" {
			results[i].Status = NotAttempted
		}
	}
	each(ctx, o.Parallel, len(results), func(i int) bool {
		r := &results[i]
		if r.Status == Failed {
			report(*r)
			return true
		}
		if o.DryRun {
			r.Status = Planned
			report(*r)
			return true
		}
		err := work(ctx, i, r)
		if err != nil {
			r.Status, r.Error = Failed, err.Error()
			if ctx.Err() != nil {
				r.Error = "interrupted"
			}
		}
		report(*r)
		return !hasStatus(err, http.StatusUnauthorized)
	})
	for _, r := range results {
		if r.Status == NotAttempted {
			report(r)
		}
	}
	return results
}

// PutOptions configure Put.
type PutOptions struct {
	TransferOptions
	// Sources are files, directories and patterns.
	Sources []string
	// Target is REPO/FOLDER/, or REPO/PATH for a single file.
	Target string
	// ContentType is stored with each file; "" leaves it to the server.
	ContentType string
}

// Put uploads files to a generic repository. The error says why nothing was
// sent; what became of each file is in its result.
func (c *Client) Put(ctx context.Context, o PutOptions) ([]Result, error) {
	repo, folder, _ := strings.Cut(o.Target, "/")
	if err := checkRepo(repo); err != nil {
		return nil, fmt.Errorf("%q: %w", o.Target, err)
	}
	if hasWildcard(folder) {
		return nil, fmt.Errorf("%q: a target takes no wildcard", o.Target)
	}
	name := "" // The file's, when the target names one.
	if folder != "" {
		if err := checkSegments(strings.TrimSuffix(folder, "/")); err != nil {
			return nil, fmt.Errorf("%q: %w", o.Target, err)
		}
		if !strings.HasSuffix(folder, "/") {
			name = folder
		}
	}
	var files []source
	single := len(o.Sources) == 1
	for _, arg := range o.Sources {
		found, one, closeAll, err := sources(arg)
		defer closeAll()
		if err != nil {
			return nil, err
		}
		single = single && one
		files = append(files, found...)
	}
	if name != "" && !single {
		return nil, fmt.Errorf("%q names one file: end it in \"/\" to put several files below it", o.Target)
	}
	results := make([]Result, len(files))
	from := map[string]string{}
	for i, f := range files {
		p := cmp.Or(name, folder+f.name)
		if err := checkStorable(p); err != nil {
			return nil, fmt.Errorf("%s: %w", f.local, err)
		}
		if other, dup := from[p]; dup {
			return nil, fmt.Errorf("%s and %s would both be %s/%s", other, f.local, repo, p)
		}
		from[p] = f.local
		results[i] = Result{Repo: repo, Path: p, Local: f.local}
	}
	if len(results) == 0 {
		return nil, errors.New("there is nothing to put")
	}
	if err := c.requireGeneric(ctx, repo, results[0].Path); err != nil {
		return nil, err
	}
	return o.run(ctx, results, func(ctx context.Context, i int, r *Result) error {
		return c.put(ctx, files[i], o.ContentType, r)
	}), nil
}

func (c *Client) put(ctx context.Context, src source, contentType string, r *Result) error {
	f, err := src.open()
	if err != nil {
		return err
	}
	defer f.Close()
	if r.SHA256, r.Size, err = hashOf(ctx, f); err != nil {
		return err
	}
	h := http.Header{"X-Checksum-Sha256": {r.SHA256}}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	err = c.retry(ctx, func(int) error {
		// A section of its own: the transport may still read the one of an
		// attempt that failed.
		body := io.NewSectionReader(f, 0, r.Size)
		resp, err := c.send(ctx, request{method: http.MethodPut, path: repositoryPath(r.Repo, r.Path), header: h,
			body: readerFunc(func(p []byte) (int, error) {
				n, err := body.Read(p)
				if err != nil && !errors.Is(err, io.EOF) {
					err = &finalError{err}
				}
				return n, err
			}), size: r.Size})
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("X-Checksum-Sha256"); got != r.SHA256 {
			return errors.New("the server did not confirm the file's SHA-256: is the URL that of a stowhouse?")
		}
		r.Status = Uploaded
		if resp.StatusCode == http.StatusOK {
			r.Status = Replaced
		}
		return nil
	})
	if hasStatus(err, http.StatusConflict) {
		// The same file is there: from an earlier run, or from an attempt
		// whose answer was lost.
		resp, herr := c.send(ctx, request{method: http.MethodHead, path: repositoryPath(r.Repo, r.Path)})
		if herr == nil {
			_ = resp.Body.Close()
			if resp.Header.Get("X-Checksum-Sha256") == r.SHA256 {
				r.Status = Unchanged
				return nil
			}
		}
	}
	return err
}

// GetOptions configure Get.
type GetOptions struct {
	TransferOptions
	Specs []Spec
	// Dir is the directory the files are written to, made when missing.
	Dir string
	// Overwrite replaces files that are there with other content.
	Overwrite bool
}

// download is a file to get.
type download struct {
	file File
	// name is its path below the target directory.
	name string
	// listed is whether the server listed it, so that file is complete.
	listed bool
}

// Get downloads files. The error says why nothing was; what became of each
// file is in its result.
func (c *Client) Get(ctx context.Context, o GetOptions) ([]Result, error) {
	var files []download
	for _, s := range o.Specs {
		if s.Glob == nil {
			files = append(files, download{File{Repo: s.Repo, Path: s.Path, url: s.Path}, path.Base(s.Path), false})
			continue
		}
		found, err := c.List(ctx, s.Repo, s.Glob, o.Parallel)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s, err)
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("%s matches no file", s)
		}
		for _, f := range found {
			files = append(files, download{f, strings.TrimPrefix(f.Path, s.Glob.Base), true})
		}
	}
	results := make([]Result, len(files))
	first := map[string]int{}
	for i, d := range files {
		results[i] = Result{Repo: d.file.Repo, Path: d.file.Path, Local: filepath.Join(o.Dir, filepath.FromSlash(d.name)), Size: d.file.Size, SHA256: d.file.SHA256}
		err := checkLocalName(d.name, runtime.GOOS == "windows")
		if at, dup := first[d.name]; dup {
			err = fmt.Errorf("%s/%s would be written to the same file", files[at].file.Repo, files[at].file.Path)
		} else {
			first[d.name] = i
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

func (c *Client) get(ctx context.Context, t *target, d download, r *Result) error {
	have, haveSize, err := t.existing(ctx, d.name)
	if err != nil {
		return err
	}
	unchanged := func() error {
		r.Status = Unchanged
		return t.present(d.name)
	}
	if d.listed {
		if len(d.file.SHA256) != 64 {
			return errors.New("the server states no SHA-256 for the file, so what comes cannot be checked")
		}
		if have == d.file.SHA256 {
			return unchanged()
		}
		if have != "" && !t.overwrite {
			return errExists
		}
	}
	h := http.Header{"Accept-Encoding": {"identity"}}
	if have != "" {
		h.Set("If-None-Match", `"`+have+`"`)
	}
	once := func(int) error {
		resp, err := c.send(ctx, request{method: http.MethodGet, path: repositoryPath(d.file.Repo, d.file.url), header: h})
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		stated := statedDigest(resp.Header)
		if resp.StatusCode == http.StatusNotModified {
			if have == "" || d.listed {
				return errors.New("the file changed while it was asked for: run the command again")
			}
			r.SHA256, r.Size = have, haveSize
			return unchanged()
		}
		size := resp.ContentLength
		switch {
		case resp.StatusCode != http.StatusOK:
			return fmt.Errorf("the server answered %d, which is no whole file", resp.StatusCode)
		case d.listed && stated != "" && stated != d.file.SHA256:
			return errors.New("the file changed since it was listed: run the command again")
		case d.listed:
			stated, size = d.file.SHA256, d.file.Size
		case stated == "":
			return errors.New("the server states no SHA-256 for the file, so what comes cannot be checked")
		case size < 0:
			return errors.New("the server does not state the file's size")
		case have != "" && !t.overwrite:
			return errExists
		}
		r.SHA256, r.Size = stated, size
		if err := t.write(d.name, stated, resp.Body, size); err != nil {
			return err
		}
		r.Status = Downloaded
		return nil
	}
	err = c.retry(ctx, once)
	if !d.listed && hasStatus(err, http.StatusNotFound) {
		if f, ok := c.stored(ctx, d.file); ok {
			d.file, d.listed = f, true
			return c.get(ctx, t, d, r)
		}
	}
	return err
}

// stored finds a file by the path the server lists it under, where that is
// not the one clients download it from (PyPI, Cargo). It takes the viewer
// scope; without it, there is none.
func (c *Client) stored(ctx context.Context, f File) (File, bool) {
	k, err := c.kind(ctx, f.Repo, f.Path)
	if err != nil || k.generic || k.format == "" {
		return File{}, false
	}
	found, err := c.list(ctx, f.Repo, k, exactly(f.Path), 1)
	if err != nil || len(found) != 1 || found[0].url == f.url {
		return File{}, false
	}
	return found[0], true
}

// statedDigest is the SHA-256 the server states of an answer's content: in
// a header of its own, or as the entity tag, which is the digest wherever
// stowhouse serves a stored file.
func statedDigest(h http.Header) string {
	for _, s := range []string{h.Get("X-Checksum-Sha256"), strings.Trim(h.Get("ETag"), `"`)} {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return strings.ToLower(s)
		}
	}
	return ""
}

// RemoveOptions configure Remove.
type RemoveOptions struct {
	TransferOptions
	Specs []Spec
	// Recursive allows patterns.
	Recursive bool
}

// ErrNotRecursive refuses a pattern without RemoveOptions.Recursive.
var ErrNotRecursive = errors.New("a pattern or a folder may name many files: give -recursive to delete them, and first -dry-run to see them")

// Remove deletes files of generic repositories, exactly those the results
// name. The error says why none was.
func (c *Client) Remove(ctx context.Context, o RemoveOptions) ([]Result, error) {
	for _, s := range o.Specs {
		if s.Glob != nil && !o.Recursive {
			return nil, fmt.Errorf("%s: %w", s, ErrNotRecursive)
		}
	}
	checked := map[string]bool{}
	seen := map[[2]string]bool{}
	var results []Result
	add := func(f File) {
		if k := [2]string{f.Repo, f.Path}; !seen[k] {
			seen[k] = true
			results = append(results, Result{Repo: f.Repo, Path: f.Path, Size: f.Size, SHA256: f.SHA256})
		}
	}
	// Everything is found before anything is deleted.
	for _, s := range o.Specs {
		hint := s.Path
		if s.Glob != nil {
			hint = s.Glob.Base + "x"
		}
		if !checked[s.Repo] {
			if err := c.requireGeneric(ctx, s.Repo, hint); err != nil {
				return nil, err
			}
			checked[s.Repo] = true
		}
		if s.Glob != nil {
			found, err := c.list(ctx, s.Repo, repositoryKind{generic: true}, s.Glob, o.Parallel)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s, err)
			}
			if len(found) == 0 {
				return nil, fmt.Errorf("%s matches no file", s)
			}
			for _, f := range found {
				add(f)
			}
			continue
		}
		f := File{Repo: s.Repo, Path: s.Path}
		if o.DryRun {
			resp, err := c.send(ctx, request{method: http.MethodHead, path: repositoryPath(s.Repo, s.Path)})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s, err)
			}
			_ = resp.Body.Close()
			f.Size, f.SHA256 = max(resp.ContentLength, 0), statedDigest(resp.Header)
		}
		add(f)
	}
	return o.run(ctx, results, func(ctx context.Context, _ int, r *Result) error {
		lost := false // An attempt may have deleted it without saying so.
		return c.retry(ctx, func(int) error {
			resp, err := c.send(ctx, request{method: http.MethodDelete, path: repositoryPath(r.Repo, r.Path)})
			if err == nil {
				_ = resp.Body.Close()
			} else if !lost || !hasStatus(err, http.StatusNotFound) {
				lost = lost || !hasStatus(err, http.StatusTooManyRequests, http.StatusServiceUnavailable)
				return err
			}
			r.Status = Deleted
			return nil
		})
	}), nil
}
