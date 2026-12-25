package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/latest"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// maxListing bounds one folder of a generic repository: the server
	// stops at 100 000 files.
	maxListing = 256 << 20
	// maxPage bounds a page of the API's listings and searches.
	maxPage  = 64 << 20
	pageSize = "500"
	// maxFolder is the longest folder a listing is followed into, so that
	// an answer cannot lead on for ever.
	maxFolder = 4096
)

// File is a file, or a folder, of a repository.
type File struct {
	Repo   string     `json:"repository"`
	Path   string     `json:"path"`
	Folder bool       `json:"folder,omitempty"`
	Size   int64      `json:"size"`
	SHA256 string     `json:"sha256,omitempty"`
	Time   *time.Time `json:"created_at,omitempty"`
	// url is the path below the repository where clients download it.
	url string
}

// repositoryKind is what the client can tell of a repository.
type repositoryKind struct {
	generic bool
	// format is "" when the caller may not know it.
	format string
}

// kind finds out whether a repository is generic, with no more rights than
// reading path in it. The route that names the latest version says so for the
// two formats that have none (ADR 0094), at the cost of no query; a
// group, which it does not serve, shows itself by the folder at its root,
// which only the generic format lists.
func (c *Client) kind(ctx context.Context, repo, path string) (repositoryKind, error) {
	if err := checkRepo(repo); err != nil {
		return repositoryKind{}, fmt.Errorf("%q: %w", repo, err)
	}
	fail := func(err error) (repositoryKind, error) {
		return repositoryKind{}, fmt.Errorf("repository %s: %w", repo, err)
	}
	err := c.Do(ctx, Call{Method: http.MethodGet, Path: "/api/v1/hosted/" + url.PathEscape(repo) + "/packages/" + url.PathEscape(path) + "/latest", MaxBytes: maxPage}, &struct{}{})
	var k repositoryKind
	var se *StatusError
	errors.As(err, &se)
	switch {
	case hasStatus(err, http.StatusBadRequest) && strings.Contains(se.Message, "repository "+repo+" is generic"):
		return repositoryKind{generic: true, format: config.FormatGeneric}, nil
	case hasStatus(err, http.StatusBadRequest) && strings.Contains(se.Message, "repository "+repo+" holds images"):
		return repositoryKind{format: config.FormatOCI}, nil
	case hasStatus(err, http.StatusBadRequest):
		// Of a format with versions, such as apt with several distributions.
	case hasStatus(err, http.StatusNotFound, http.StatusForbidden):
		_, err := c.folder(ctx, repo, "")
		switch {
		case err == nil || errors.Is(err, errTruncated):
			return repositoryKind{generic: true, format: config.FormatGeneric}, nil
		case !hasStatus(err, http.StatusNotFound, http.StatusBadRequest, http.StatusMethodNotAllowed) && !errors.Is(err, errNotListing):
			return fail(err)
		}
	case err != nil:
		return fail(err)
	}
	k.format, err = c.format(ctx, repo)
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if err != nil {
		k.format = "" // The caller may not see it; the kind is known all the same.
	}
	return k, nil
}

// format asks the admin API for a repository's format, which takes the
// viewer scope.
func (c *Client) format(ctx context.Context, repo string) (string, error) {
	var out struct {
		Format string
		Config struct{ Format string }
	}
	err := c.Do(ctx, Call{Method: http.MethodGet, Path: "/api/v1/repositories/" + url.PathEscape(repo), MaxBytes: maxPage}, &out)
	if out.Format == "" {
		out.Format = out.Config.Format
	}
	return out.Format, err
}

// publishWith names what publishes to a repository of each format.
var publishWith = map[string]string{
	config.FormatNPM:         "npm publish",
	config.FormatPyPI:        "twine upload or uv publish",
	config.FormatGo:          "the module zip's own PUT",
	config.FormatCargo:       "cargo publish",
	config.FormatMaven:       "mvn deploy or Gradle",
	config.FormatOCI:         "docker, podman, crane or oras push",
	config.FormatApt:         "the package's own PUT",
	config.FormatRPM:         "the package's own PUT",
	config.FormatHelm:        "helm's own upload",
	config.FormatNuGet:       "dotnet nuget push",
	config.FormatConda:       "the package's own PUT",
	config.FormatAPK:         "the package's own PUT",
	config.FormatHuggingFace: "the file's own PUT",
	config.FormatGitLFS:      "git lfs push",
	config.FormatRubyGems:    "gem push",
	config.FormatTerraform:   "the provider's or module's own PUT",
	config.FormatComposer:    "the zip's own PUT",
	config.FormatAnsible:     "ansible-galaxy collection publish",
	config.FormatCRAN:        "curl --upload-file (R has no publish command)",
	config.FormatHex:         "mix hex.publish package",
	config.FormatPub:         "dart pub publish",
	config.FormatSwift:       "swift package-registry publish",
}

// requireGeneric refuses a repository put and rm do not write to.
func (c *Client) requireGeneric(ctx context.Context, repo, path string) error {
	k, err := c.kind(ctx, repo, path)
	switch {
	case err != nil:
		return err
	case k.generic:
		return nil
	case publishWith[k.format] != "":
		return fmt.Errorf("repository %s has format %s, and only generic ones are written here: publish with %s, "+
			"and delete a version with its client or in the web UI (docs/operations.md, Hosted repositories)", repo, k.format, publishWith[k.format])
	}
	return fmt.Errorf("the server has no repository %s that is a generic hosted one, or a group with one to write to; "+
		"to any other, publish with its format's own client, such as npm publish, twine, mvn deploy or docker push", repo)
}

// listingEntry is an entry of a generic repository's folder.
type listingEntry struct {
	Name    string     `json:"name"`
	Path    string     `json:"path"`
	Dir     bool       `json:"dir"`
	Size    int64      `json:"size"`
	SHA256  string     `json:"sha256"`
	Created *time.Time `json:"created"`
}

// errNotListing is an answer that is no generic folder.
var errNotListing = errors.New("the repository lists no folders")

// errTruncated is a folder too large to be listed whole.
var errTruncated = errors.New("the folder holds more files than the server lists at once; name a folder below it, or its files")

// folder lists one folder of a generic repository, dir being "" or ending
// in "/", at the repository's own URL: any token that may read there will
// do, and what it may not read is left out.
func (c *Client) folder(ctx context.Context, repo, dir string) ([]File, error) {
	var out struct {
		Path      *string         `json:"path"`
		Entries   *[]listingEntry `json:"entries"`
		Truncated bool            `json:"truncated"`
	}
	err := c.Do(ctx, Call{Method: http.MethodGet, Path: repositoryPath(repo, dir), MaxBytes: maxListing}, &out)
	switch {
	case errors.Is(err, errNotJSON):
		return nil, errNotListing
	case err != nil:
		return nil, err
	case out.Path == nil || out.Entries == nil || *out.Path != dir:
		return nil, errNotListing
	case out.Truncated:
		return nil, fmt.Errorf("%s/%s: %w", repo, dir, errTruncated)
	}
	files := make([]File, 0, len(*out.Entries))
	for _, e := range *out.Entries {
		if e.Path != dir+e.Name || e.Name == "" || e.Dir != strings.HasSuffix(e.Path, "/") {
			return nil, fmt.Errorf("the listing of %s/%s has an entry %q that is not in it", repo, dir, e.Path)
		}
		files = append(files, File{Repo: repo, Path: e.Path, Folder: e.Dir, Size: e.Size, SHA256: e.SHA256, Time: e.Created, url: e.Path})
	}
	return files, nil
}

// hostedFile is a file as the admin API lists it.
type hostedFile struct {
	Path      string     `json:"path"`
	Package   string     `json:"package"`
	Version   string     `json:"version"`
	Size      int64      `json:"size"`
	SHA256    string     `json:"sha256"`
	CreatedAt *time.Time `json:"created_at"`
}

func (f hostedFile) file(repo, format string) File {
	return File{Repo: repo, Path: f.Path, Size: f.Size, SHA256: f.SHA256, Time: f.CreatedAt,
		url: latest.ClientPath(format, meta.HostedFile{Path: f.Path, Name: f.Package, Version: f.Version})}
}

// api reads the pages of one of the admin API's listings of the hosted
// repository repo, which has format. add gets each page.
func (c *Client) api(ctx context.Context, repo, format, route string, q url.Values, add func(folders []string, files []File)) error {
	q.Set("limit", pageSize)
	for {
		var page struct {
			Folders []struct {
				Path string `json:"path"`
			} `json:"folders"`
			Files     []hostedFile `json:"files"`
			NextAfter string       `json:"next_after"`
		}
		err := c.Do(ctx, Call{Method: http.MethodGet, Path: "/api/v1/hosted/" + url.PathEscape(repo) + route, Query: q, MaxBytes: maxPage}, &page)
		if err != nil {
			return needsViewer(err, "listing a repository that is not generic")
		}
		var folders []string
		for _, f := range page.Folders {
			folders = append(folders, f.Path)
		}
		files := make([]File, len(page.Files))
		for i, f := range page.Files {
			files[i] = f.file(repo, format)
		}
		add(folders, files)
		switch {
		case page.NextAfter == "":
			return nil
		case page.NextAfter <= q.Get("after"):
			return errors.New("the server's pages do not advance")
		}
		q.Set("after", page.NextAfter)
	}
}

// needsViewer explains a refusal of the admin API.
func needsViewer(err error, what string) error {
	switch {
	case hasStatus(err, http.StatusUnauthorized, http.StatusForbidden):
		return fmt.Errorf("%w (%s needs a token with the viewer or admin scope)", err, what)
	case hasStatus(err, http.StatusNotFound):
		return fmt.Errorf("%w (%s needs a hosted repository, a server with ui.enabled, and the viewer or admin scope)", err, what)
	}
	return err
}

// List returns the files g matches in a repository, by path.
func (c *Client) List(ctx context.Context, repo string, g *Glob, parallel int) ([]File, error) {
	k, err := c.kind(ctx, repo, g.Base+"x")
	if err != nil {
		return nil, err
	}
	return c.list(ctx, repo, k, g, parallel)
}

func (c *Client) list(ctx context.Context, repo string, k repositoryKind, g *Glob, parallel int) ([]File, error) {
	var out []File
	keep := func(files []File) {
		for _, f := range files {
			if rel, ok := strings.CutPrefix(f.Path, g.Base); ok && !f.Folder && g.Match(rel) {
				out = append(out, f)
			}
		}
	}
	if !k.generic {
		if k.format == config.FormatOCI {
			return nil, fmt.Errorf("repository %s holds images, which have no files to list: use crane, oras or docker", repo)
		}
		err := c.api(ctx, repo, k.format, "/files", url.Values{"prefix": {g.prefix()}}, func(_ []string, files []File) { keep(files) })
		return out, err
	}
	// A level of folders at a time, in parallel.
	for level := []string{g.Base}; len(level) > 0; {
		found, errs := make([][]File, len(level)), make([]error, len(level))
		each(ctx, parallel, len(level), func(i int) bool {
			found[i], errs[i] = c.folder(ctx, repo, level[i])
			// Gone since its parent was read, or never there.
			if hasStatus(errs[i], http.StatusNotFound) {
				errs[i] = nil
			}
			return errs[i] == nil
		})
		if err := errors.Join(ctx.Err(), errors.Join(errs...)); err != nil {
			return nil, err
		}
		level = nil
		for _, files := range found {
			keep(files)
			for _, f := range files {
				if f.Folder && g.enters(strings.TrimSuffix(f.Path[len(g.Base):], "/")) {
					if len(f.Path) > maxFolder {
						return nil, fmt.Errorf("repository %s lists a folder with a path longer than %d bytes", repo, maxFolder)
					}
					level = append(level, f.Path)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// Folder returns the folders and files directly in the folder dir, "" for
// the root, by path; or the one file dir names.
func (c *Client) Folder(ctx context.Context, repo, dir string) ([]File, error) {
	name := strings.TrimSuffix(dir, "/")
	if name != "" {
		if err := checkSegments(name); err != nil {
			return nil, fmt.Errorf("%q: %w", dir, err)
		}
	}
	k, err := c.kind(ctx, repo, strings.TrimPrefix(name+"/x", "/"))
	if err != nil {
		return nil, err
	}
	if k.format == config.FormatOCI {
		return nil, fmt.Errorf("repository %s holds images, which have no folders: use crane, oras or docker", repo)
	}
	level := func(dir string) ([]File, error) {
		if dir != "" {
			dir += "/"
		}
		if k.generic {
			return c.folder(ctx, repo, dir)
		}
		var out []File
		err := c.api(ctx, repo, k.format, "/tree", url.Values{"path": {dir}}, func(folders []string, files []File) {
			for _, f := range folders {
				out = append(out, File{Repo: repo, Path: f, Folder: true})
			}
			out = append(out, files...)
		})
		slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
		return out, err
	}
	out, err := level(name)
	if !hasStatus(err, http.StatusNotFound) || name == "" || name != dir {
		return out, err
	}
	// Not a folder: a file is in its folder's listing.
	parent, perr := level(strings.TrimSuffix(name[:strings.LastIndexByte(name, '/')+1], "/"))
	for _, f := range parent {
		if f.Path == name && !f.Folder {
			return []File{f}, nil
		}
	}
	if perr != nil && !hasStatus(perr, http.StatusNotFound) {
		return nil, perr
	}
	return nil, err
}

// AssetQuery is a search for stored files by checksum and coordinates (ADR
// 0075), sent as it is given.
type AssetQuery struct {
	Name, Group, Version, SHA256, SHA1, Format, Repo string
	Properties                                       []string
}

// Asset is a file found.
type Asset struct {
	Repository string     `json:"repository"`
	Format     string     `json:"format"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Path       string     `json:"path"`
	Size       int64      `json:"size"`
	SHA256     string     `json:"sha256"`
	SHA1       string     `json:"sha1,omitempty"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
}

// Search returns at most limit files q finds, by name, and whether there
// are more.
func (c *Client) Search(ctx context.Context, q AssetQuery, limit int) (found []Asset, more bool, err error) {
	v := url.Values{}
	for name, value := range map[string]string{"name": q.Name, "group": q.Group, "version": q.Version, "sha256": q.SHA256, "sha1": q.SHA1, "format": q.Format, "repo": q.Repo} {
		if value != "" {
			v.Set(name, value)
		}
	}
	for _, p := range q.Properties {
		v.Add("property", p)
	}
	found = []Asset{}
	for {
		v.Set("limit", strconv.Itoa(min(limit-len(found), 500)))
		var page struct {
			Assets []Asset `json:"assets"`
			Next   string  `json:"next"`
		}
		if err := c.Do(ctx, Call{Method: http.MethodGet, Path: "/api/v1/search/assets", Query: v, MaxBytes: maxPage}, &page); err != nil {
			if q.Repo == "" || !hasStatus(err, http.StatusNotFound) {
				err = needsViewer(err, "searching")
			}
			return nil, false, err
		}
		found = append(found, page.Assets...)
		if page.Next == "" || len(found) >= limit || len(page.Assets) == 0 {
			return found[:min(len(found), limit)], page.Next != "" || len(found) > limit, nil
		}
		v.Set("after", page.Next)
	}
}

// Promotion asks for a version to be copied, or moved, into another hosted
// repository (ADR 0035).
type Promotion struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Package  string `json:"package"`
	Version  string `json:"version"`
	Move     bool   `json:"move,omitempty"`
	DistTags bool   `json:"dist_tags,omitempty"`
}

// Promoted is a promotion carried out.
type Promoted struct {
	ID             int64          `json:"id"`
	From           string         `json:"from"`
	To             string         `json:"to"`
	Package        string         `json:"package"`
	Version        string         `json:"version"`
	Move           bool           `json:"move"`
	Replaced       bool           `json:"replaced"`
	Files          []PromotedFile `json:"files"`
	DryRunFindings []string       `json:"dry_run_findings,omitempty"`
	PolicyReason   string         `json:"policy_reason,omitempty"`
}

// PromotedFile is a file of a promoted version.
type PromotedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// FilesPromotion asks for a generic repository's file, or with a "/" at the
// end of Path every file below a folder, to be copied or moved into another
// hosted one (ADR 0119).
type FilesPromotion struct {
	From string `json:"from"`
	To   string `json:"to"`
	Path string `json:"path"`
	// ToPath is the new path; "" is the same one.
	ToPath string `json:"to_path,omitempty"`
	Move   bool   `json:"move,omitempty"`
}

// FilesPromoted is what became of a FilesPromotion, a failed one too.
type FilesPromoted struct {
	Promoted  int                 `json:"promoted"`
	Unchanged int                 `json:"unchanged"`
	Files     []FilePromotionDone `json:"files"`
}

// FilePromotionDone is what became of one file: Status is "promoted",
// "unchanged", "failed" or "not_attempted".
type FilePromotionDone struct {
	Path           string   `json:"path"`
	ToPath         string   `json:"to_path"`
	SHA256         string   `json:"sha256,omitempty"`
	Size           int64    `json:"size,omitempty"`
	Status         string   `json:"status"`
	Replaced       bool     `json:"replaced,omitempty"`
	PromotionID    int64    `json:"promotion_id,omitempty"`
	Error          string   `json:"error,omitempty"`
	Code           string   `json:"code,omitempty"`
	Rule           string   `json:"rule,omitempty"`
	DryRunFindings []string `json:"dry_run_findings,omitempty"`
}

// PromoteFiles carries p out. It is sent once. With an error the outcome says
// what became of each file, when the server got that far.
func (c *Client) PromoteFiles(ctx context.Context, p FilesPromotion) (FilesPromoted, error) {
	var out FilesPromoted
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: "/api/v1/promotions/files", Body: p, MaxBytes: maxPage, FailureToo: true}, &out)
	return out, err
}

// Promote carries p out. It is sent once: a second one would find the
// version there, or promote again what was replaced since.
func (c *Client) Promote(ctx context.Context, p Promotion) (Promoted, error) {
	var out Promoted
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: "/api/v1/promotions", Body: p, MaxBytes: maxPage}, &out)
	return out, err
}
