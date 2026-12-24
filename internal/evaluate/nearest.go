package evaluate

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"golang.org/x/mod/module"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/cargo"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/latest"
	"github.com/stowhouse/stowhouse/internal/version"
)

// The search for the nearest allowed version (ADR 0133). What it asks about
// is one version. When that is allowed there is nothing to search; when it
// is refused or missing, its neighbours are the versions the repository
// lists, in the format's own order, and they are judged as Evaluate judges,
// outward from the version asked about, until one is allowed on each side
// or MaxNeighbours of a side have been judged.

// MaxNeighbours is how many versions are judged on each side of the one
// asked about.
const MaxNeighbours = 20

// nearestFormats are the formats a client asks one document of for the
// versions of a package.
var nearestFormats = []string{config.FormatNPM, config.FormatPyPI, config.FormatGo, config.FormatCargo, config.FormatMaven, config.FormatNuGet, config.FormatRubyGems}

// Neighbour is a version judged in a search.
type Neighbour struct {
	Coordinates string   `json:"coordinates"`
	Outcome     Outcome  `json:"outcome"`
	Rule        string   `json:"rule,omitempty"`
	Reason      string   `json:"reason"`
	Missing     []string `json:"missing,omitempty"`
}

// Neighbours is the answer of a search.
type Neighbours struct {
	// Asked is the answer for the version asked about.
	Asked Result `json:"asked"`
	// Nearest is Newer or Older, whichever has fewer versions between it
	// and the one asked about; Newer when they have as many.
	Nearest string `json:"nearest,omitempty"`
	// Newer and Older are the first allowed versions on each side.
	Newer string `json:"newer,omitempty"`
	Older string `json:"older,omitempty"`
	// Candidates is how many versions there were to choose from.
	Candidates int `json:"candidates"`
	// Judged are the versions judged, by distance, the newer first.
	Judged []Neighbour `json:"judged"`
	// Limited is whether a side without an allowed version has versions
	// that were not judged.
	Limited bool `json:"limited"`
	// Note says why there is no search, or no answer.
	Note string `json:"note,omitempty"`
}

// Nearest answers which version next to i is allowed, for c, whom the
// caller has found allowed to read repo.
func (s *Service) Nearest(ctx context.Context, c Caller, repo string, i Item, fetch bool) (Neighbours, error) {
	if i.File != "" {
		return Neighbours{}, fmt.Errorf("%w: %s: ask about a version, without '#'", ErrInvalid, i)
	}
	a, base, done, err := s.begin(ctx, c, repo, fetch, []Item{i})
	if err != nil {
		return Neighbours{}, err
	}
	defer done()
	out, err := a.nearest(base, i)
	if err == nil {
		err = ctx.Err()
	}
	return out, err
}

func (a *asker) nearest(ctx context.Context, i Item) (Neighbours, error) {
	eco := i.Coordinates.Ecosystem
	list := listings[eco]
	if list == nil {
		return Neighbours{}, fmt.Errorf("%w: the nearest allowed version is found in repositories of these formats only: %s", ErrInvalid, strings.Join(nearestFormats, ", "))
	}
	if len(latest.Order(eco, []string{i.Coordinates.Version})) == 0 {
		return Neighbours{}, fmt.Errorf("%w: %s: the version has no place in the order of %s versions", ErrInvalid, i, eco)
	}
	out := Neighbours{Asked: a.item(ctx, i), Judged: []Neighbour{}}
	switch out.Asked.Outcome {
	case Refused, NotFound:
	case Allowed:
		out.Note = "the version asked about is allowed"
		return out, nil
	case Unknown:
		out.Note = "whether the version asked about is allowed is not known, so no other was looked for"
		return out, nil
	default:
		out.Note = "the version asked about could not be judged, so no other was looked for"
		return out, nil
	}
	versions, fail := a.listed(ctx, i.Coordinates, list)
	if fail != nil {
		out.Note = "the versions of the package could not be listed: " + fail.Reason
		if len(fail.Missing) > 0 {
			out.Note += " (" + strings.Join(fail.Missing, ", ") + ")"
		}
		return out, nil
	}
	newer, older := neighbours(i.Coordinates, versions)
	out.Candidates = len(newer) + len(older)
	a.outward(ctx, i.Coordinates, newer, older, &out)
	if out.Nearest == "" {
		switch {
		case out.Candidates == 0:
			out.Note = "the repository lists no other version of the package that could replace it"
		case out.Limited:
			out.Note = fmt.Sprintf("none of the %d versions judged is allowed; versions further away were not judged", len(out.Judged))
		default:
			out.Note = "no other version of the package is allowed"
		}
		for _, n := range out.Judged {
			if n.Outcome == Unknown {
				out.Note += "; whether some are is not known without asking the upstream (fetch)"
				break
			}
		}
	}
	return out, nil
}

// outward judges newer and older, each by distance, until both sides have
// an allowed version or are used up.
func (a *asker) outward(ctx context.Context, c coord.Coordinates, newer, older []string, out *Neighbours) {
	type side struct {
		versions []string
		found    *string
		at       int
	}
	sides := []*side{{versions: newer, found: &out.Newer}, {versions: older, found: &out.Older}}
	const steps = Workers / 2 // Of both sides at once.
	for from := 0; from < MaxNeighbours; from += steps {
		var items []Item
		var of []*side
		var at []int
		for n := from; n < from+steps; n++ {
			for _, s := range sides {
				if *s.found == "" && n < len(s.versions) {
					items = append(items, Item{Coordinates: coord.Coordinates{Ecosystem: c.Ecosystem, Name: c.Name, Version: s.versions[n]}})
					of, at = append(of, s), append(at, n)
				}
			}
		}
		if len(items) == 0 {
			break
		}
		for n, r := range a.items(ctx, items) {
			if *of[n].found != "" {
				continue // Judged along with one that is nearer.
			}
			out.Judged = append(out.Judged, Neighbour{Coordinates: r.Coordinates, Outcome: r.Outcome, Rule: r.Rule, Reason: r.Reason, Missing: r.Missing})
			if r.Outcome == Allowed {
				*of[n].found, of[n].at = r.Coordinates, at[n]
			}
		}
	}
	for _, s := range sides {
		out.Limited = out.Limited || *s.found == "" && len(s.versions) > MaxNeighbours
	}
	switch n, o := sides[0], sides[1]; {
	case out.Newer != "" && (out.Older == "" || n.at <= o.at):
		out.Nearest = out.Newer
	default:
		out.Nearest = out.Older
	}
}

// neighbours returns the versions newer and older than c's, each by its
// distance from it. Prereleases are among them only when c's version is one.
func neighbours(c coord.Coordinates, versions []string) (newer, older []string) {
	key := func(v string) string { return v }
	switch c.Ecosystem {
	case config.FormatPyPI:
		key = func(v string) string {
			if r, ok := version.PEP440Release(v); ok {
				return r
			}
			return v
		}
	case config.FormatNuGet:
		key = nuget.NormalizeVersion
	case config.FormatRubyGems:
		// Another platform's gem is no replacement.
		_, platform, _ := rubygems.SplitVersion(c.Version)
		var same []string
		for _, v := range versions {
			if _, p, ok := rubygems.SplitVersion(v); ok && p == platform {
				same = append(same, v)
			}
		}
		versions = same
	}
	asked := key(c.Version)
	seen := map[string]bool{asked: true}
	all := []string{c.Version}
	for _, v := range versions {
		if k := key(v); !seen[k] {
			seen[k] = true
			all = append(all, v)
		}
	}
	stored := map[string]string{}
	if c.Ecosystem == config.FormatRubyGems {
		for n, v := range all {
			all[n], _, _ = rubygems.SplitVersion(v)
			stored[all[n]] = v
		}
		asked = all[0]
	}
	ordered := latest.Order(c.Ecosystem, all)
	at := 0
	for at < len(ordered) && key(ordered[at].Version) != asked {
		at++
	}
	if at == len(ordered) {
		return nil, nil
	}
	pre := ordered[at].Prerelease
	add := func(to []string, o latest.Ordered) []string {
		if o.Prerelease && !pre {
			return to
		}
		if s, ok := stored[o.Version]; ok {
			return append(to, s)
		}
		return append(to, o.Version)
	}
	for n := at - 1; n >= 0; n-- {
		newer = add(newer, ordered[n])
	}
	for _, o := range ordered[at+1:] {
		older = add(older, o)
	}
	return newer, older
}

// listing is how a format's repositories list the versions of a package.
type listing struct {
	// path is the document's, below the mount and escaped; ok is false for
	// a name that has none.
	path func(name string) (p string, ok bool)
	// accept is the Accept header of the request.
	accept string
	// parse returns the versions in the document that can still be chosen:
	// not the yanked and unlisted ones.
	parse func(name string, doc []byte) ([]string, error)
}

// listings are the listing of each of nearestFormats, by ecosystem.
var listings = map[string]*listing{
	config.FormatNPM: {
		path: func(name string) (string, bool) {
			p, _, _, _ := npm.CachedPaths(name, "0.0.0")
			return p, true
		},
		accept: "application/vnd.npm.install-v1+json",
		parse: func(_ string, doc []byte) ([]string, error) {
			var d struct {
				Versions map[string]struct{} `json:"versions"`
			}
			err := json.Unmarshal(doc, &d)
			out := make([]string, 0, len(d.Versions))
			for v := range d.Versions {
				out = append(out, v)
			}
			return out, err
		},
	},
	config.FormatPyPI: {
		path: func(name string) (string, bool) {
			return pypi.CachedProjectPath(pypiProject(coord.Coordinates{Name: name})), true
		},
		accept: pypi.SimpleJSON,
		parse: func(name string, doc []byte) ([]string, error) {
			vs, err := pypi.ListedVersions(doc, pypiProject(coord.Coordinates{Name: name}))
			var out []string
			for _, v := range vs {
				if !v.Yanked {
					out = append(out, v.Version)
				}
			}
			return out, err
		},
	},
	config.FormatGo: {
		path: func(name string) (string, bool) {
			m, err := module.EscapePath(name)
			return m + "/@v/list", err == nil
		},
		parse: func(_ string, doc []byte) ([]string, error) { return strings.Fields(string(doc)), nil },
	},
	config.FormatCargo: {
		path: func(name string) (string, bool) { return escapeSegments(cargo.IndexPath(name)), name != "" },
		parse: func(_ string, doc []byte) ([]string, error) {
			var out []string
			for line := range bytes.Lines(doc) {
				var l struct {
					Vers   string `json:"vers"`
					Yanked bool   `json:"yanked"`
				}
				if len(bytes.TrimSpace(line)) == 0 {
					continue
				}
				if err := json.Unmarshal(line, &l); err != nil {
					return nil, err
				}
				if !l.Yanked {
					out = append(out, l.Vers)
				}
			}
			return out, nil
		},
	},
	config.FormatMaven: {
		path: func(name string) (string, bool) {
			group, artifact, ok := strings.Cut(name, ":")
			return escapeSegments(strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/maven-metadata.xml"), ok
		},
		parse: func(_ string, doc []byte) ([]string, error) {
			var d struct {
				Versions []string `xml:"versioning>versions>version"`
			}
			err := xml.Unmarshal(doc, &d)
			return d.Versions, err
		},
	},
	config.FormatNuGet: {
		path: func(name string) (string, bool) {
			return "v3/registration/" + escapeSegments(nuget.NormalizeID(name)) + "/index.json", true
		},
		parse: func(_ string, doc []byte) ([]string, error) {
			var d struct {
				Items []struct {
					Items []struct {
						CatalogEntry struct {
							Version string `json:"version"`
							Listed  *bool  `json:"listed"`
						} `json:"catalogEntry"`
					} `json:"items"`
				} `json:"items"`
			}
			err := json.Unmarshal(doc, &d)
			var out []string
			for _, p := range d.Items {
				for _, l := range p.Items {
					if e := l.CatalogEntry; e.Listed == nil || *e.Listed {
						out = append(out, e.Version)
					}
				}
			}
			return out, err
		},
	},
	config.FormatRubyGems: {
		path:  func(name string) (string, bool) { return "info/" + escapeSegments(name), true },
		parse: func(_ string, doc []byte) ([]string, error) { return rubygems.ListedVersions(doc) },
	},
}

var errNoListing = errors.New("the list of versions cannot be read")

// listed reads the versions of c's package that the repository has, allowed
// or not. fail is why they are not known.
func (a *asker) listed(ctx context.Context, c coord.Coordinates, l *listing) (versions []string, fail *Result) {
	p, ok := l.path(c.Name)
	if !ok || strings.Contains("/"+p+"/", "/../") || strings.Contains("/"+p+"/", "/./") {
		return nil, &Result{Outcome: NotFound, Reason: "no package of this name can exist in the repository"}
	}
	hdr := http.Header{}
	if l.accept != "" {
		hdr.Set("Accept", l.accept)
	}
	page := &limited{left: maxPage}
	got := a.ask(ctx, p, hdr, inquiry.Options{Fetch: a.fetch, Listing: true}, page)
	if page.over {
		return nil, &Result{Outcome: Failed, Reason: errNoListing.Error()}
	}
	missed := false
	for _, e := range got.events {
		// A member of a group that was not asked may have more versions.
		missed = missed || e.Kind == inquiry.Missed
	}
	if got.status == http.StatusNotFound && !missed && !got.stale {
		return nil, nil
	}
	if got.status != http.StatusOK || missed {
		r := a.answer(got)
		return nil, &r
	}
	versions, err := l.parse(c.Name, page.b.Bytes())
	if err != nil {
		return nil, &Result{Outcome: Failed, Reason: errNoListing.Error()}
	}
	return versions, nil
}
