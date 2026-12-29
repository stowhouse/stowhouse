package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// AssetFormats are the formats an asset search can be narrowed to.
var AssetFormats = []string{config.FormatNPM, config.FormatPyPI, config.FormatGo, config.FormatCargo, config.FormatMaven,
	config.FormatGeneric, config.FormatOCI, config.FormatApt, config.FormatRPM, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatAPK, config.FormatHuggingFace, config.FormatGitLFS, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex}

const (
	// assetSearchTimeout bounds one asset search, however many pages it
	// reads from the store.
	assetSearchTimeout = 10 * time.Second
	// assetRefetch is how many rows are read at once after a first page of
	// which some were hidden.
	assetRefetch = 1000
	// maxAssetCursorBytes is the longest cursor taken: four texts, each as
	// long as a stored one gets, escaped and encoded.
	maxAssetCursorBytes = 32 << 10
)

// AssetQuery selects stored files by checksum and coordinates (ADR 0075).
// One of SHA256, SHA1, Name, Group and Properties is required; what is given
// must all match, text without regard to ASCII case.
type AssetQuery struct {
	// SHA256 and SHA1 are checksums in hexadecimal; SHA256 also takes the
	// form "sha256:<hex>".
	SHA256, SHA1 string
	// Name is a package's name, whole or the part after its group; Group
	// the part of the name before its last "/" or ":"; Version the file's
	// version. Each may end in "*", for how it starts.
	Name, Group, Version string
	// Properties are custom properties (ADR 0098) the file's version has,
	// each "key=value"; case matters. Only hosted repositories have any.
	Properties []string
	// Format, when set, is one of AssetFormats.
	Format string
	// Repo, when set, searches only that repository; a group searches its
	// members (Search says under which name).
	Repo string
	// Sort is one of meta.AssetSorts, or one with "-" before it for the
	// reverse; "" is by name.
	Sort string
	// After is the Next of the page before, of the same search.
	After string
	// Limit is the page size, 0 meaning DefaultPageLimit.
	Limit int
}

// AssetPage is one page of an asset search.
type AssetPage struct {
	// Assets have no Member, and the Path a client would ask for.
	Assets []meta.Asset
	// Next is the After of the next page, or "" on the last one.
	Next string
}

// assetCursor is AssetPage.Next decoded: the order it is of, and where the
// last asset of the page is in it. It holds nothing the page does not show.
type assetCursor struct {
	Sort    string    `json:"o"`
	Name    string    `json:"n"`
	Version string    `json:"v"`
	Repo    string    `json:"r"`
	Path    string    `json:"p"`
	Size    int64     `json:"s"`
	Created time.Time `json:"c"`
}

func encodeAssetCursor(sort string, c meta.AssetCursor) (string, error) {
	b, err := json.Marshal(assetCursor{Sort: sort, Name: c.Name, Version: c.Version, Repo: c.Repo, Path: c.Path, Size: c.Size, Created: c.CreatedAt.UTC()})
	return base64.RawURLEncoding.EncodeToString(b), err
}

func decodeAssetCursor(sort, s string) (*meta.AssetCursor, error) {
	bad := &InvalidError{Field: "after", Msg: "is not the next of a page of this search"}
	if len(s) > maxAssetCursorBytes {
		return nil, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, bad
	}
	var c assetCursor
	if err := json.Unmarshal(b, &c); err != nil || c.Name == "" || c.Created.Year() < 1 || c.Created.Year() > 9999 {
		return nil, bad
	}
	if c.Sort != sort {
		return nil, &InvalidError{Field: "after", Msg: "is of a search in another order"}
	}
	return &meta.AssetCursor{Name: c.Name, Version: c.Version, Repo: c.Repo, Path: c.Path, Size: c.Size, CreatedAt: c.Created}, nil
}

// parse checks q and returns the store's query of it, without repositories.
func (q AssetQuery) parse() (meta.AssetQuery, error) {
	var out meta.AssetQuery
	fail := func(field, format string, args ...any) (meta.AssetQuery, error) {
		return meta.AssetQuery{}, &InvalidError{Field: field, Msg: fmt.Sprintf(format, args...)}
	}
	if q.SHA256 == "" && q.SHA1 == "" && q.Name == "" && q.Group == "" && len(q.Properties) == 0 {
		return fail("name", "a sha256, a sha1, a name, a group or a property is required")
	}
	var err error
	if out.Properties, err = parsePropertyTerms(q.Properties); err != nil {
		return fail("property", "%s", strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": "))
	}
	if q.SHA256 != "" {
		if out.SHA256, err = blob.ParseHex(strings.TrimPrefix(strings.ToLower(q.SHA256), blob.Algorithm+":")); err != nil {
			return fail("sha256", "must be a SHA-256 of 64 hexadecimal digits")
		}
	}
	if q.SHA1 != "" {
		// All zeros is how the store says "not known".
		if out.SHA1, err = meta.ParseSHA1(q.SHA1); err != nil || out.SHA1.IsZero() {
			return fail("sha1", "must be a SHA-1 of 40 hexadecimal digits")
		}
	}
	out.Name, out.NamePrefix = strings.CutSuffix(q.Name, "*")
	out.Group, out.GroupPrefix = strings.CutSuffix(q.Group, "*")
	out.Version, out.VersionPrefix = strings.CutSuffix(q.Version, "*")
	for _, v := range []struct {
		field, text string
		prefix      bool
		min         int
	}{{"name", out.Name, out.NamePrefix, meta.MinAssetPrefixBytes}, {"group", out.Group, out.GroupPrefix, meta.MinAssetPrefixBytes},
		{"version", out.Version, out.VersionPrefix, 1}} {
		switch {
		case v.prefix && len(v.text) < v.min:
			return fail(v.field, `needs at least %d bytes before the "*"`, v.min)
		case len(v.text) > meta.MaxAssetQueryBytes:
			return fail(v.field, "must be at most %d bytes", meta.MaxAssetQueryBytes)
		case strings.ContainsRune(v.text, 0) || strings.ToValidUTF8(v.text, "") != v.text:
			return fail(v.field, "must be valid UTF-8 without NUL")
		}
	}
	if err := oneOf("format", q.Format, AssetFormats); err != nil {
		return meta.AssetQuery{}, err
	}
	if out.Sort, out.Desc, err = parseSort(q.Sort, meta.AssetSorts); err != nil {
		return meta.AssetQuery{}, err
	}
	out.Sort = cmp.Or(out.Sort, meta.AssetSortName)
	if q.After != "" {
		if out.After, err = decodeAssetCursor(q.sort(), q.After); err != nil {
			return meta.AssetQuery{}, err
		}
	}
	return out, nil
}

// parsePropertyTerms reads "key=value" terms.
func parsePropertyTerms(terms []string) (meta.Properties, error) {
	if len(terms) == 0 {
		return nil, nil
	}
	if len(terms) > meta.MaxPropertyTerms {
		return nil, fmt.Errorf("can be given at most %d times", meta.MaxPropertyTerms)
	}
	out := meta.Properties{}
	for _, t := range terms {
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return nil, errors.New("must be <key>=<value>")
		}
		if err := meta.CheckPropertyKey(k); err != nil {
			return nil, err
		}
		if err := meta.CheckPropertyValue(k, v); err != nil {
			return nil, err
		}
		if _, ok := out[k]; ok {
			return nil, fmt.Errorf("names %s twice: a file has one value of it", k)
		}
		out[k] = v
	}
	return out, nil
}

// sort is the order a cursor is of.
func (q AssetQuery) sort() string { return cmp.Or(q.Sort, string(meta.AssetSortName)) }

// Assets returns a page of the files q selects, of those the repositories
// id may read hold: what hosted repositories store and what proxies have
// cached, never what only an upstream has. As in Search, a Limited caller
// finds what a group it may read serves under the group's name, and never
// learns the member. Policy is not asked: a file is listed that it refuses.
//
// Rows a caller may not have are left out before anything is counted, and
// Next is made of the last file shown, so neither tells of the others.
func (s *Service) Assets(ctx context.Context, id session.Identity, q AssetQuery) (AssetPage, error) {
	if err := authorizeSome(id); err != nil {
		return AssetPage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return AssetPage{}, err
	}
	mq, err := q.parse()
	if err != nil {
		return AssetPage{}, err
	}
	names, groups, err := s.searchRepositories(ctx, id, q.Repo)
	if err != nil {
		return AssetPage{}, err
	}
	all, err := s.admin.List(ctx)
	if err != nil {
		return AssetPage{}, fmt.Errorf("api: search assets: %w", err)
	}
	byName := repositoriesByName(all)
	add := func(to []meta.SBOMRepo, name string) []meta.SBOMRepo {
		r, ok := byName[name]
		if !ok || r.Config.Type == config.TypeGroup || q.Format != "" && r.Config.Format != q.Format {
			return to
		}
		return append(to, contentOf(r.Config))
	}
	for _, n := range names {
		mq.Repos = add(mq.Repos, n)
	}
	served := map[string]*assetGroupFilter{}
	for _, g := range groups {
		ag := meta.AssetGroup{Name: g.Name}
		f := &assetGroupFilter{group: byName[g.Name].Config}
		for _, m := range g.Members {
			ag.Members = add(ag.Members, m)
			if r := byName[m].Config; r.Type == config.TypeProxy {
				f.proxies = append(f.proxies, r)
			}
		}
		mq.Groups, served[g.Name] = append(mq.Groups, ag), f
	}

	found, err := s.assets(ctx, mq, limit+1, func(a meta.Asset) bool {
		return a.Member == "" || served[a.Repo].serves(a)
	})
	switch {
	case errors.Is(err, meta.ErrAssetSearchTimeout):
		return AssetPage{}, &InvalidError{Field: "name", Msg: "the search took too long and was given up; " +
			"give a checksum, a whole name, a rarer property or one repository"}
	case errors.Is(err, meta.ErrInvalid) && q.After != "":
		// parse checked the rest: text in the cursor no column can hold.
		return AssetPage{}, &InvalidError{Field: "after", Msg: "is not the next of a page of this search"}
	case err != nil:
		return AssetPage{}, fmt.Errorf("api: search assets: %w", err)
	}
	page := AssetPage{Assets: found}
	if len(found) > limit {
		page.Assets = found[:limit]
		if page.Next, err = encodeAssetCursor(q.sort(), found[limit-1].Cursor()); err != nil {
			return AssetPage{}, fmt.Errorf("api: search assets: %w", err)
		}
	}
	for i := range page.Assets {
		a := &page.Assets[i]
		a.Member, a.Path = "", assetPath(*a)
	}
	return page, nil
}

// assets returns the first n assets of q that visible accepts, reading on
// past those it does not, or fewer when there are no more.
func (s *Service) assets(ctx context.Context, q meta.AssetQuery, n int, visible func(meta.Asset) bool) ([]meta.Asset, error) {
	bounded, cancel := context.WithTimeout(ctx, assetSearchTimeout)
	defer cancel()
	out := make([]meta.Asset, 0, n)
	for q.Limit = n; ; q.Limit = max(n, assetRefetch) {
		rows, err := s.store.SearchAssets(bounded, q)
		if err != nil {
			if bounded.Err() != nil && ctx.Err() == nil {
				return nil, meta.ErrAssetSearchTimeout
			}
			return nil, err
		}
		for _, a := range rows {
			if visible(a) {
				if out = append(out, a); len(out) == n {
					return out, nil
				}
			}
		}
		if len(rows) < q.Limit {
			return out, nil
		}
		c := rows[len(rows)-1].Cursor()
		q.After = &c
	}
}

// contentOf says how the hosted or proxy repository r holds its content.
func contentOf(r config.Repository) meta.SBOMRepo {
	image, hosted := r.Format == config.FormatOCI, r.Type == config.TypeHosted
	content := meta.SBOMContentCached
	switch {
	case image && hosted:
		content = meta.SBOMContentOCI
	case image:
		content = meta.SBOMContentCachedOCI
	case hosted:
		content = meta.SBOMContentHosted
	}
	return meta.SBOMRepo{Name: r.Name, Ecosystem: r.Ecosystem(), Content: content}
}

// assetGroupFilter decides what of its proxy members' caches a group
// serves, beyond what the store does (meta.AssetQuery.Repos): a member may
// have cached a package through its own URL that the group refuses.
type assetGroupFilter struct {
	group config.Repository
	// proxies are the group's proxy members in its order.
	proxies []config.Repository
}

// serves reports whether the group serves a, found in one of its members.
func (f *assetGroupFilter) serves(a meta.Asset) bool {
	at := slices.IndexFunc(f.proxies, func(r config.Repository) bool { return r.Name == a.Member })
	if at < 0 {
		return true // Hosted: every name is the member's own.
	}
	// The indexes an apt or rpm member cached are not the group's, which
	// makes its own.
	k := meta.ArtifactKey{Filename: a.Path}
	switch f.group.Format {
	case config.FormatApt:
		if !(apt.Format{}).DescribesCached(k) {
			return false
		}
	case config.FormatRPM:
		if !(rpm.Format{}).DescribesCached(k) {
			return false
		}
	}
	names := func(r config.Repository) []string {
		if r.Format == config.FormatOCI {
			return oci.UpstreamNames(r, a.Name)
		}
		return []string{a.Name}
	}
	for _, n := range names(f.proxies[at]) {
		for _, p := range f.group.Group.Exclusive {
			if config.MatchPathPattern(p, n) || format.MatchPackage(f.group.Format, p, n) {
				return false
			}
		}
	}
	// A member that refuses the name (upstream.include and exclude) ends
	// the group's answer: those after it are not asked.
	for _, r := range f.proxies[:at+1] {
		if _, refused := format.NewUpstreamFilter(r).Refusal(names(r)...); refused {
			return false
		}
	}
	return true
}

// assetPath is a's path as a client asks for it: an apt or rpm proxy keeps
// a file under its path with the checksum its index gave, as an apk proxy
// does, and a conda,
// Terraform, Composer or Conan proxy under its name alone.
func assetPath(a meta.Asset) string {
	switch a.Ecosystem {
	case config.FormatApt:
		if p, _, ok := apt.CachedPoolPath(a.Path); ok {
			return p
		}
	case config.FormatRPM:
		if p, _, ok := rpm.CachedFilePath(a.Path); ok {
			return p
		}
	case config.FormatConda:
		if p, _, ok := conda.FileOf(a.Name, a.Version, a.Path); ok {
			return p
		}
	case config.FormatTerraform:
		if p, ok := terraform.CachedZip(a.Name, a.Version, a.Path); ok {
			return p
		}
	case config.FormatComposer:
		if p, ok := composer.CachedPath(a.Name, a.Version, a.Path); ok {
			return p
		}
	case config.FormatConan:
		if p, ok := conan.CachedPath(a.Name, a.Version, a.Path); ok {
			return p
		}
	case config.FormatAPK:
		if p, ok := apk.CachedPath(a.Path); ok {
			return p
		}
	case config.FormatPub:
		if p, ok := pub.CachedPath(a.Name, a.Version, a.Path); ok {
			return p
		}
	case config.FormatSwift:
		if p, ok := swift.CachedPath(a.Name, a.Version, a.Path); ok {
			return p
		}
	}
	return a.Path
}

// assetJSON is one file found.
type assetJSON struct {
	Repository string    `json:"repository"`
	Format     string    `json:"format"`
	Name       string    `json:"name"`
	Group      string    `json:"group,omitempty"`
	Version    string    `json:"version,omitempty"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	SHA1       string    `json:"sha1,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// assetsPageJSON is one page of the asset search.
type assetsPageJSON struct {
	Assets []assetJSON `json:"assets"`
	Next   string      `json:"next,omitempty"`
}

// ParseAssetQuery reads an asset search from query parameters. Texts are
// trimmed of spaces around them, which come with a pasted checksum.
func ParseAssetQuery(q url.Values) (AssetQuery, error) {
	limit, err := queryInt(q, "limit")
	if err == nil && (limit > MaxPageLimit || limit == 0 && q.Has("limit")) {
		err = &InvalidError{Field: "limit", Msg: fmt.Sprintf("must be between 1 and %d", MaxPageLimit)}
	}
	if err != nil {
		return AssetQuery{}, err
	}
	get := func(name string) string { return strings.TrimSpace(q.Get(name)) }
	return AssetQuery{SHA256: get("sha256"), SHA1: get("sha1"), Name: get("name"), Group: get("group"), Version: get("version"), Properties: q["property"],
		Format: get("format"), Repo: q.Get("repo"), Sort: get("sort"), After: get("after"), Limit: clampInt(limit, MaxPageLimit)}, nil
}

// searchAssets answers GET /api/v1/search/assets.
func (h *Handler) searchAssets(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q, err := ParseAssetQuery(r.URL.Query())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.Assets(r.Context(), id, q)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := assetsPageJSON{Assets: make([]assetJSON, len(page.Assets)), Next: page.Next}
	for i, a := range page.Assets {
		group, _ := meta.SplitAssetName(a.Name)
		out.Assets[i] = assetJSON{Repository: a.Repo, Format: a.Ecosystem, Name: a.Name, Group: group, Version: a.Version, Path: a.Path,
			Size: a.Size, SHA256: a.Digest.Hex(), SHA1: a.SHA1.Hex(), CreatedAt: a.CreatedAt}
	}
	writeJSON(w, http.StatusOK, out)
}
