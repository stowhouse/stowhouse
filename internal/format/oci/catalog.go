package oci

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// CatalogPath is the catalog's path (ADR 0079). No repository can have the
// name it would take: a repository name does not start with '_'.
const CatalogPath = config.OCIPrefix + "_catalog"

var (
	// maxCatalog is the default and the most names of one catalog page.
	maxCatalog = 1000
	// maxCatalogScan bounds the names one request looks at to find those
	// it may list.
	maxCatalogScan = 100_000
	// catalogBatch is the most names read from the store at once.
	catalogBatch = 1000
)

// CatalogStore is what a Catalog reads: part of meta.OCI.
type CatalogStore interface {
	CatalogOCINames(ctx context.Context, f meta.OCICatalogFilter) ([]meta.OCICatalogName, error)
}

// Catalog serves GET /v2/_catalog: the names, <repository>/<image>, of the
// images its caller may pull from the oci repositories served, in byte
// order, paged with n and last (ADR 0079). It is not one repository's
// handler, so it authenticates the request itself and asks
// auth.Authenticator.Authorize about every name it lists.
type Catalog struct {
	Store CatalogStore
	Auth  *auth.Authenticator
	// Repositories returns the repositories served now, by name, of every
	// format.
	Repositories func() map[string]config.Repository
	Log          *slog.Logger
	// Only, when set, is the one repository listed, a hostname's (ADR
	// 0144): its images are then named without it, as that host's clients
	// name them, in the answer and in last.
	Only string
}

type catalogList struct {
	Repositories []string `json:"repositories"`
}

// ServeHTTP implements http.Handler for GET and HEAD.
func (c *Catalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(APIVersionHeader, APIVersion)
	id, err := c.authenticate(r)
	repos := c.Repositories()
	if errors.Is(err, auth.ErrNoCredentials) && c.anyReadable(repos) {
		if limited := c.Auth.CountAnonymous(r); limited != nil {
			err = limited
		}
	}
	var rl *auth.RateLimitedError
	switch {
	case errors.Is(err, auth.ErrNoCredentials) && c.anyReadable(repos):
		// The challenge tells a client that credentials may show more, as
		// on GET /v2/.
		c.challenge(w)
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		WriteError(w, http.StatusTooManyRequests, CodeTooManyRequests, rl.Message("too many failed authentication attempts; retry later"))
		return
	case err != nil:
		c.challenge(w)
		msg := "authentication required: present a stowhouse token"
		if !errors.Is(err, auth.ErrNoCredentials) {
			msg = "invalid credentials"
		}
		WriteError(w, http.StatusUnauthorized, CodeUnauthorized, msg)
		return
	}
	q := r.URL.Query()
	limit, last := maxCatalog, q.Get("last")
	if v := q.Get("n"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			WriteError(w, http.StatusBadRequest, CodeUnsupported, "n must be a non-negative integer")
			return
		}
		limit = min(n, maxCatalog)
	}
	if !utf8.ValidString(last) || strings.Contains(last, "\x00") {
		WriteError(w, http.StatusBadRequest, CodeUnsupported, "last must be a repository name")
		return
	}
	if c.Only != "" && last != "" {
		last = c.Only + "/" + last
	}
	names, more, err := c.list(r.Context(), id, repos, last, limit)
	if c.Only != "" {
		for i, name := range names {
			names[i] = strings.TrimPrefix(name, c.Only+"/")
		}
	}
	switch {
	case errors.Is(err, errCatalogScan):
		WriteError(w, http.StatusBadRequest, CodeUnsupported,
			"too many images to look through for those this token may read: give the token path patterns that start with a fixed name, or continue from a later last")
		return
	case err != nil:
		if c.Log != nil && r.Context().Err() == nil {
			c.Log.ErrorContext(r.Context(), "oci: catalog", "err", err)
		}
		WriteError(w, http.StatusInternalServerError, CodeUnknown, "the catalog could not be read")
		return
	}
	if more && len(names) > 0 {
		v := url.Values{"n": {strconv.Itoa(limit)}, "last": {names[len(names)-1]}}
		w.Header().Set("Link", "<"+CatalogPath+"?"+v.Encode()+`>; rel="next"`)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, catalogList{Repositories: names})
}

// authenticate returns who asks: the identity the server found in a
// registry token (ADR 0144), or the one of the request's credentials. A
// registry token issued to nobody is a request without credentials.
func (c *Catalog) authenticate(r *http.Request) (auth.Identity, error) {
	if id, ok := auth.Authenticated(r.Context()); ok {
		if id.IsAnonymous() {
			return id, auth.ErrNoCredentials
		}
		return id, nil
	}
	return c.Auth.Authenticate(r)
}

func (c *Catalog) challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
}

// anyReadable reports whether some oci repository is open to anonymous
// reads.
func (c *Catalog) anyReadable(repos map[string]config.Repository) bool {
	for name, repo := range repos {
		if repo.Format == config.FormatOCI && (c.Only == "" || c.Only == name) && c.Auth.Authorize(auth.Identity{}, name, auth.ActionRead, "") == nil {
			return true
		}
	}
	return false
}

// errCatalogScan is a request that looked at maxCatalogScan names without
// finding one to list.
var errCatalogScan = errors.New("oci: catalog: scan limit reached")

// list returns at most limit names after last that id may read, and
// whether more may follow. A page is cut short, with more set, when the
// scan limit is reached; with nothing to put on it the error is
// errCatalogScan, for a page cannot say where to continue without naming
// an image the caller may not know of.
func (c *Catalog) list(ctx context.Context, id auth.Identity, repos map[string]config.Repository, last string, limit int) (names []string, more bool, err error) {
	names = []string{}
	if limit == 0 {
		return names, false, nil
	}
	// The order of the whole names: "a-b/x" is before "a/x", though the
	// repository "a" is before "a-b".
	prefixes := make([]string, 0, len(repos))
	for name, repo := range repos {
		if repo.Format == config.FormatOCI && (c.Only == "" || c.Only == name) {
			prefixes = append(prefixes, name+"/")
		}
	}
	slices.Sort(prefixes)
	scanned := 0
	for _, prefix := range prefixes {
		after, inside := strings.CutPrefix(last, prefix)
		if !inside {
			if last > prefix {
				continue
			}
			after = ""
		}
		repo := repos[strings.TrimSuffix(prefix, "/")]
		it := c.images(id, repo, repos, after, &scanned)
		for {
			it.want = limit + 1 - len(names)
			name, err := it.next(ctx)
			switch {
			case errors.Is(err, errCatalogScan) && len(names) > 0:
				return names, true, nil
			case err != nil:
				return nil, false, err
			}
			if name == "" {
				break
			}
			if len(names) == limit {
				return names, true, nil
			}
			names = append(names, prefix+name)
		}
	}
	return names, false, nil
}

// images is the images of one repository its caller may read, in byte
// order: a merge of the names of its sources (the repository itself, or
// the members of a group).
type images struct {
	c       *Catalog
	id      auth.Identity
	repo    config.Repository
	sources []*nameSource
	// want is how many more names the caller can use, which sizes the
	// reads; scanned counts the names read for the whole request.
	want    int
	scanned *int
}

// nameSource is the names of one hosted or proxy repository after a
// cursor.
type nameSource struct {
	filter meta.OCICatalogFilter
	// prefixes are what is left to list; names what was read and not
	// used.
	prefixes []string
	names    []meta.OCICatalogName
	// hosted is whether the names are claims: a proxy of the same group
	// does not serve them. gone is a group member that is not served now:
	// its type is not known, so its names count as claims and none is
	// listed, as a group's reads treat it.
	hosted, gone bool
	patterns     format.UpstreamFilter
	dockerHub    bool
}

func (c *Catalog) images(id auth.Identity, repo config.Repository, repos map[string]config.Repository, after string, scanned *int) *images {
	it := &images{c: c, id: id, repo: repo, scanned: scanned}
	prefixes := c.Auth.ReadPrefixes(id, repo.Name)
	if len(prefixes) == 0 {
		return it
	}
	add := func(member config.Repository, gone bool) {
		it.sources = append(it.sources, &nameSource{
			filter:   meta.OCICatalogFilter{Repo: member.Name, Cached: member.Type == config.TypeProxy, After: after},
			prefixes: prefixes, hosted: member.Type != config.TypeProxy, gone: gone,
			patterns: format.NewUpstreamFilter(member), dockerHub: member.Type == config.TypeProxy && isDockerHub(member),
		})
	}
	switch {
	case repo.Type == config.TypeGroup && repo.Group != nil:
		for _, name := range repo.Group.Members {
			member, ok := repos[name]
			if !ok {
				member = config.Repository{Name: name}
			}
			add(member, !ok)
		}
	case repo.Type == config.TypeProxy:
		// Path patterns restrict no read of a proxy.
		prefixes = []string{""}
		add(repo, false)
	default:
		add(repo, false)
	}
	return it
}

// next returns the next image name to list, or "" when there is none.
func (it *images) next(ctx context.Context) (string, error) {
	for {
		name, found := "", false
		for _, s := range it.sources {
			if err := it.fill(ctx, s); err != nil {
				return "", err
			}
			if len(s.names) > 0 && (!found || s.names[0].Name < name) {
				name, found = s.names[0].Name, true
			}
		}
		if !found {
			return "", nil
		}
		if it.take(name) && it.readable(name) {
			return name, nil
		}
	}
}

// fill reads s's next names when none is left.
func (it *images) fill(ctx context.Context, s *nameSource) error {
	for len(s.names) == 0 && len(s.prefixes) > 0 {
		if *it.scanned >= maxCatalogScan {
			return errCatalogScan
		}
		s.filter.Prefix = s.prefixes[0]
		s.filter.Limit = min(max(it.want, 100), catalogBatch)
		names, err := it.c.Store.CatalogOCINames(ctx, s.filter)
		if err != nil {
			return err
		}
		*it.scanned += len(names)
		if len(names) < s.filter.Limit {
			s.prefixes = s.prefixes[1:]
		}
		if len(names) > 0 {
			s.names, s.filter.After = names, names[len(names)-1].Name
		}
	}
	return nil
}

// take removes name from the front of every source and reports whether the
// repository serves an image of that name: one a hosted source holds a
// manifest of, or else one a proxy has cached a manifest of and serves, if
// no hosted source has claimed the name and group.exclusive leaves it to
// the proxies (ADR 0041).
func (it *images) take(name string) bool {
	var hosted, claimed, cached bool
	for _, s := range it.sources {
		if len(s.names) == 0 || s.names[0].Name != name {
			continue
		}
		manifests := s.names[0].Manifests && !s.gone
		s.names = s.names[1:]
		if s.hosted {
			claimed, hosted = true, hosted || manifests
			continue
		}
		_, refused := s.patterns.Refusal(imageNames(s.dockerHub, name)...)
		cached = cached || manifests && !refused
	}
	switch {
	case hosted:
		return true
	case claimed || !cached:
		return false
	case it.repo.Group == nil:
		return true
	}
	return !slices.ContainsFunc(it.repo.Group.Exclusive, func(p string) bool { return config.MatchPathPattern(p, name) })
}

// readable reports whether the caller may read image name, asked as the
// repository's handler asks: a proxy's reads name no path.
func (it *images) readable(name string) bool {
	if it.repo.Type == config.TypeProxy {
		name = ""
	}
	return it.c.Auth.Authorize(it.id, it.repo.Name, auth.ActionRead, name) == nil
}
