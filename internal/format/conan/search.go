package conan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/version"
)

const (
	searchPath = conansDir + "search"
	// maxSearchBytes bounds the answer to a search, and maxPattern what is
	// searched for.
	maxSearchBytes = 32 << 20
	maxPattern     = 400
	// maxSearched is how many recipes of one name are looked at, and
	// searching how many at once.
	maxSearched = 2000
	searching   = 8
)

// errUndecided is wrapped by the error of a search policy cannot be asked
// about.
var errUndecided = errors.New("policy cannot decide which recipes to leave out")

// query is what a client searches for.
type query struct {
	// pattern is a file name pattern, matched as conan_server does against
	// the start of each reference: "zlib", "zlib/", "zlib/1.3.1" and so on.
	pattern string
	// name is the one package name pattern can match, "" if it can match
	// more.
	name string
	re   *regexp.Regexp
}

func parseQuery(r *http.Request) (query, error) {
	v := r.URL.Query()
	q := query{pattern: v.Get("q")}
	if q.pattern == "" {
		q.pattern = "*"
	}
	if len(q.pattern) > maxPattern {
		return q, errors.New("the pattern is too long")
	}
	exact := strings.EqualFold(v.Get("ignorecase"), "false")
	prefix := "(?s)"
	if !exact {
		prefix = "(?is)"
	}
	var err error
	if q.re, err = regexp.Compile(prefix + `\A(?:` + translate(q.pattern) + `)\z`); err != nil {
		return q, fmt.Errorf("the pattern %.100q cannot be read", q.pattern)
	}
	if name, _, _ := strings.Cut(q.pattern, "/"); partRule.MatchString(name) {
		if q.name = name; !exact {
			q.name = strings.ToLower(name)
		}
	}
	return q, nil
}

// translate writes a pattern of Python's fnmatch as a regular expression.
func translate(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			j := i + 1
			if j < len(p) && p[j] == '!' {
				j++
			}
			if j < len(p) && p[j] == ']' {
				j++
			}
			end := strings.IndexByte(p[min(j, len(p)):], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			set := p[i+1 : j+end]
			b.WriteByte('[')
			if rest, not := strings.CutPrefix(set, "!"); not {
				b.WriteByte('^')
				set = rest
			}
			b.WriteString(strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`, `^`, `\^`, `&`, `\&`, `~`, `\~`).Replace(set))
			b.WriteByte(']')
			i = j + end
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	return b.String()
}

// matches reports whether the search finds r.
func (q query) matches(r recipe) bool {
	s := r.name
	parts := []string{"/", r.version}
	if r.user != "" {
		parts = append(parts, "@", r.user)
	}
	if r.channel != "" {
		parts = append(parts, "/", r.channel)
	}
	for _, p := range parts {
		if q.re.MatchString(s) {
			return true
		}
		s += p
	}
	return q.re.MatchString(s)
}

// path is the search, below a repository.
func (q query) path() string {
	p := searchPath + "?q=" + url.QueryEscape(q.pattern)
	if !strings.HasPrefix(q.re.String(), "(?i") {
		p += "&ignorecase=False"
	}
	return p
}

// sortRecipes orders references by name, then version, and drops what is
// twice.
func sortRecipes(rs []recipe) []recipe {
	slices.SortFunc(rs, func(a, b recipe) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		if a.version != b.version {
			va, ea := version.ParseConan(a.version)
			vb, eb := version.ParseConan(b.version)
			if ea == nil && eb == nil {
				if c := va.Compare(vb); c != 0 {
					return c
				}
			}
		}
		return strings.Compare(a.String(), b.String())
	})
	return slices.Compact(rs)
}

func writeSearch(w http.ResponseWriter, r *http.Request, rs []recipe) {
	out := struct {
		Results []string `json:"results"`
	}{Results: []string{}}
	for _, rec := range sortRecipes(rs) {
		out.Results = append(out.Results, rec.String())
	}
	writeJSON(w, r, out)
}

// parseSearch reads the answer to a search. dropped is how many of its
// references cannot be.
func parseSearch(b []byte) (rs []recipe, dropped int, err error) {
	var d struct {
		Results []string `json:"results"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, 0, malformed("search: %w", err)
	}
	for _, s := range d.Results {
		if r, ok := parseRecipe(s); ok {
			rs = append(rs, r)
		} else {
			dropped++
		}
	}
	return rs, dropped, nil
}

// search returns the recipes the upstream finds for q. The answer for one
// name is cached: a client asks for it whenever a requirement has a range
// of versions.
func (h *Handler) search(ctx context.Context, q query) ([]recipe, error) {
	req := upstream.DocumentRequest{Key: q.path(), URL: q.path(), NoStore: true}
	if q.name != "" {
		req = upstream.DocumentRequest{Key: searchPath + "/" + q.name, URL: searchPath + "?q=" + url.QueryEscape(q.name+"/*")}
	}
	req.MaxBytes, req.Header = maxSearchBytes, http.Header{"Accept": {"application/json"}}
	doc, err := h.deps.Upstream.Document(ctx, req)
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return nil, fmt.Errorf("conan: reading the answer to a search: %w", err)
	}
	rs, dropped, err := parseSearch(b)
	if dropped > 0 {
		h.log.WarnContext(ctx, "conan: references left out of a search", "repo", h.repo, "count", dropped)
	}
	if q.name != "" && (err != nil || len(rs) == 0) {
		// Whoever asks chooses the name: nothing is kept of one that is
		// nobody's.
		if _, ferr := h.deps.Upstream.ForgetCopy(ctx, req.Key, doc); ferr != nil {
			h.log.WarnContext(ctx, "conan: dropping an empty answer", "repo", h.repo, "err", ferr)
		}
	}
	return rs, err
}

// serveSearch answers the recipes that match, without those policy refuses.
// Of a search for one name every version is judged by its revisions, since
// that is how a client resolves a range; of a wider one only the names and
// the versions are, by the rules that need no more.
func (h *Handler) serveSearch(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	q, err := parseQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return nil
	}
	if h.outside(q.name) {
		writeSearch(w, r, nil)
		return nil
	}
	found, err := h.search(ctx, q)
	if err != nil {
		return err
	}
	var kept []recipe
	var withheld []string
	for _, rec := range sortRecipes(found) {
		if !q.matches(rec) {
			continue
		}
		if _, refused := h.patterns.Refusal(rec.packageName()); refused {
			withheld = append(withheld, rec.withheld())
			continue
		}
		kept = append(kept, rec)
	}
	var without map[recipe]bool
	switch {
	case len(kept) == 0 || !h.deps.Policy.JudgesMetadata():
	case q.name != "":
		without, err = h.judgeVersions(w, r, kept)
	default:
		without, err = h.screen(ctx, kept)
	}
	if err != nil {
		return err
	}
	kept = slices.DeleteFunc(kept, func(rec recipe) bool {
		if without[rec] {
			withheld = append(withheld, rec.withheld())
		}
		return without[rec]
	})
	if format.GroupRead(r, h.repo) {
		format.SetList(w.Header(), format.HeaderRefusedVersions, withheld)
	}
	writeSearch(w, r, kept)
	return nil
}

// withheld names r for a group.
func (r recipe) withheld() string { return r.packageName() + "@" + r.version }

// outside reports whether the upstream is not to be asked about name at
// all. A pattern of upstream.include that has a user in it may let recipes
// of any name in.
func (h *Handler) outside(name string) bool {
	if name == "" {
		return false
	}
	if _, refused := h.excludes.Refusal(name); refused {
		return true
	}
	_, refused := h.patterns.Refusal(name)
	return refused && !h.users
}

// judgeVersions returns which of the recipes, all of one name, have no
// revision that policy allows.
func (h *Handler) judgeVersions(w http.ResponseWriter, r *http.Request, rs []recipe) (map[recipe]bool, error) {
	if len(rs) > maxSearched {
		return nil, malformed("it has more than %d versions of %s", maxSearched, rs[0].name)
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	results := make([]*judged, len(rs))
	errs := make([]error, len(rs))
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(searching, len(rs)) {
		wg.Go(func() {
			for i := range next {
				results[i], errs[i] = h.judgeRecipe(ctx, rs[i])
				if errs[i] != nil {
					cancel()
				}
			}
		})
	}
	for i := range rs {
		next <- i
	}
	close(next)
	wg.Wait()
	// What cancelled the others comes before their being cancelled.
	var failed error
	for _, err := range errs {
		if err != nil && (failed == nil || errors.Is(failed, context.Canceled)) {
			failed = err
		}
	}
	if failed != nil {
		return nil, failed
	}
	out := map[recipe]bool{}
	would := 0
	for i, j := range results {
		out[rs[i]] = len(j.allowed) == 0
		would += j.would
		h.listed(r, j.refused)
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	return out, nil
}

// judgeRecipe judges the revisions of rec. One that has none any more has
// none that is allowed.
func (h *Handler) judgeRecipe(ctx context.Context, rec recipe) (*judged, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	revs, err := h.revisions(ctx, target{recipe: rec})
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		return &judged{}, nil
	}
	if err != nil {
		return nil, err
	}
	return h.judge(ctx, rec, revs)
}

// screen returns which of the recipes are refused by name or version.
func (h *Handler) screen(ctx context.Context, rs []recipe) (map[recipe]bool, error) {
	if inquiry.Active(ctx) {
		return map[recipe]bool{}, nil
	}
	versions := map[string][]string{}
	var names []string
	for _, rec := range rs {
		n := rec.packageName()
		if versions[n] == nil {
			names = append(names, n)
		}
		versions[n] = append(versions[n], rec.version)
	}
	screened, err := h.deps.Policy.Screen(ctx, ecosystem, names, func(map[string]bool) map[string][]string { return versions })
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", errUndecided, err)
	}
	out := map[recipe]bool{}
	for _, rec := range rs {
		n := rec.packageName()
		out[rec] = screened.Names[n] || screened.Versions[n][rec.version]
	}
	return out, nil
}
