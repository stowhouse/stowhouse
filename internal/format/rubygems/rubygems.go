// Package rubygems serves gem repositories (ADR 0100): the compact index
// Bundler and gem install read, the gems, and the marshalled indexes the
// other commands of gem still need.
//
// Under /repository/<name>/ every kind of repository answers GET and HEAD
// of
//
//   - versions: every gem with its versions and the MD5 of its info file,
//     which grows at its end. Clients ask for the part they do not have.
//   - info/<gem>: the versions of a gem, with their dependencies and the
//     SHA-256 of each .gem file.
//   - names: the names of all gems.
//   - gems/<name>-<version>[-<platform>].gem: a gem.
//   - quick/Marshal.4.8/<name>-<version>[-<platform>].gemspec.rz: its
//     gemspec.
//   - specs.4.8.gz, latest_specs.4.8.gz and prerelease_specs.4.8.gz: the
//     name, version and platform of every gem.
//
// Policy coordinates are rubygems:<name>@<version>, or
// <version>-<platform> for a gem built for a platform, which is a version
// of its own.
package rubygems

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// IntegrityRule is the rule name on the audit event of a gem refused
// because it does not have the checksum its info file states.
const IntegrityRule = config.RuleRubyGemsChecksum

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatRubyGems

const (
	// AnyPlatform is the platform of a gem that is built for none.
	AnyPlatform = "ruby"

	pathVersions = "versions"
	pathNames    = "names"
	infoDir      = "info/"
	gemsDir      = "gems/"
	gemExt       = ".gem"
	quickDir     = "quick/Marshal.4.8/"
	quickExt     = ".gemspec.rz"
	specsExt     = "specs.4.8.gz"
	apiGems      = "api/v1/gems"
	apiYank      = "api/v1/gems/yank"

	// ContentType is what a gem is stored and served as.
	ContentType = "application/octet-stream"

	textContentType = "text/plain; charset=utf-8"

	maxNameLen = 150 // the longest on rubygems.org
	// maxTokenLen bounds a version with its platform. The longest on
	// rubygems.org has 93 characters.
	maxTokenLen = 160
	// maxSplits is how many ways to split a file's name are looked at.
	maxSplits = 8
)

// immutableCaching is the Cache-Control of a gem whose bytes its checksum
// fixes. It is not "public": responses to authenticated requests stay out
// of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// errMalformed is wrapped by errors for an upstream index that cannot be
// used.
var errMalformed = errors.New("rubygems: malformed index")

// Format is the rubygems format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatRubyGems }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func isNameByte(c byte) bool { return isAlnum(c) || c == '.' || c == '_' || c == '-' }

func all(s string, ok func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}

// validName reports whether s can name a gem: letters, digits, '.', '_'
// and '-'. Names are case-sensitive.
func validName(s string) bool {
	return s != "" && len(s) <= maxNameLen && s != "." && s != ".." && all(s, isNameByte)
}

// validVersion reports whether s is a version without a platform.
func validVersion(s string) bool {
	return s != "" && len(s) <= maxTokenLen && isDigit(s[0]) && s[len(s)-1] != '.' && !strings.Contains(s, "..") &&
		all(s, func(c byte) bool { return isAlnum(c) || c == '.' })
}

// validRequired is validVersion for a version a gem requires, which old
// gems write with a '-' too.
func validRequired(s string) bool {
	return s != "" && len(s) <= maxTokenLen && isDigit(s[0]) && all(s, func(c byte) bool { return isAlnum(c) || c == '.' || c == '-' })
}

func validPlatform(s string) bool {
	return s != "" && len(s) <= maxTokenLen && s[0] != '-' && all(s, isNameByte)
}

// token is a version as the index writes it, with its platform unless that
// is ruby.
func token(version, platform string) string {
	if platform == "" || platform == AnyPlatform {
		return version
	}
	return version + "-" + platform
}

// SplitVersion splits the version of a gem's coordinates into the version
// and the platform, which is "ruby" when it names none.
func SplitVersion(v string) (version, platform string, ok bool) {
	version, platform, built := strings.Cut(v, "-")
	if !built {
		return version, AnyPlatform, validVersion(version)
	}
	return version, platform, len(v) <= maxTokenLen && validVersion(version) && validPlatform(platform)
}

func validToken(v string) bool {
	_, _, ok := SplitVersion(v)
	return ok
}

// gemRef is a version of a gem for one platform.
type gemRef struct{ name, token string }

// full is what the files of the gem are named by.
func (g gemRef) full() string { return g.name + "-" + g.token }

func (g gemRef) path() string { return gemsDir + g.full() + gemExt }

func (g gemRef) coordinates() coord.Coordinates { return coords(g.name, g.token) }

func coords(name, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: version}
}

// splits returns what full, "<name>-<version>[-<platform>]", may be of.
// Names may hold a '-' before a digit, so there can be several: only an
// index tells which there is.
func splits(full string) []gemRef {
	var out []gemRef
	for i := 1; i+1 < len(full) && len(out) < maxSplits; i++ {
		if full[i] != '-' || !isDigit(full[i+1]) {
			continue
		}
		if g := (gemRef{full[:i], full[i+1:]}); validName(g.name) && validToken(g.token) {
			out = append(out, g)
		}
	}
	return out
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps a file of version vers of the gem name. Bundle
// import and replication check a record's files with it.
func HostedFilePath(name, vers, path string) bool {
	g := gemRef{name, vers}
	return validName(name) && validToken(vers) && path == g.path()
}

// FileOf returns where a hosted repository keeps the gem that a proxy
// cached as version vers of name, and its content type.
func FileOf(name, vers string) (path, contentType string, ok bool) {
	p := gemRef{name, vers}.path()
	return p, ContentType, HostedFilePath(name, vers, p)
}

// What a path asks for.
type routeKind int

const (
	routeNone routeKind = iota
	routeRoot
	routeVersions
	routeNames
	routeInfo
	routeSpecs
	routeQuick
	routeGem
	routePush
	routeYank
)

type route struct {
	kind routeKind
	// name is the gem of an info file.
	name string
	// specs is the marshalled index asked for.
	specs int
	// full names a gem's file, and refs are what it may be of.
	full string
	refs []gemRef
}

func parsePath(p string) route {
	switch p {
	case "":
		return route{kind: routeRoot}
	case pathVersions:
		return route{kind: routeVersions}
	case pathNames:
		return route{kind: routeNames}
	case apiGems:
		return route{kind: routePush}
	case apiYank:
		return route{kind: routeYank}
	}
	if i := slices.Index(specsFiles[:], p); i >= 0 {
		return route{kind: routeSpecs, specs: i}
	}
	if name, ok := strings.CutPrefix(p, infoDir); ok && validName(name) {
		return route{kind: routeInfo, name: name}
	}
	for _, f := range []struct {
		kind     routeKind
		dir, ext string
	}{{routeQuick, quickDir, quickExt}, {routeGem, gemsDir, gemExt}} {
		if full, ok := strings.CutPrefix(p, f.dir); ok {
			if full, ok = strings.CutSuffix(full, f.ext); ok {
				if refs := splits(full); len(refs) > 0 {
					return route{kind: f.kind, full: full, refs: refs}
				}
			}
		}
	}
	return route{}
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// serveRoot answers a request of the repository itself. RubyGems up to 3.4
// (Ruby 3.1 and 3.2 come with one) asks for it with HEAD, and reads the
// compact index only of a server that answers 200. Of any other it reads the
// marshalled indexes, which list versions that only the info files leave out.
func serveRoot(w http.ResponseWriter, r *http.Request) {
	bytesDocument([]byte("A RubyGems repository: use its URL as a source of gem and Bundler.\n")).serve(w, r, textContentType)
}

func notServed(w http.ResponseWriter) {
	format.WriteTextError(w, http.StatusNotFound, "not found: this repository serves the compact index (versions, info/<gem>, names), gems/<file>.gem and what else gem reads of a repository")
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

func refusedMessage(g gemRef, res policy.Result) string {
	return "gem " + g.full() + " is refused by stowhouse policy rule " + refusalText(res)
}

// orderMembers returns a group's members as they are asked: every one that
// is not a proxy first. One that is not served now counts as hosted, its
// type being unknown.
func orderMembers(all []format.Member) []format.Member {
	slices.SortStableFunc(all, func(a, b format.Member) int {
		pa, pb := a.Type == config.TypeProxy, b.Type == config.TypeProxy
		switch {
		case pa == pb:
			return 0
		case pb:
			return -1
		}
		return 1
	})
	return all
}
