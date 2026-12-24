// Package conda serves conda channels (ADR 0092): for every platform a
// repodata.json that lists the packages, and the packages themselves.
//
// Under /repository/<name>/ every kind of repository answers
//
//   - GET or HEAD <subdir>/repodata.json and <subdir>/repodata.json.zst:
//     the packages policy allows for a platform ("linux-64", "noarch").
//     The document is always generated, record by record, never passed
//     through.
//   - GET or HEAD <subdir>/<name>-<version>-<build>.conda, or .tar.bz2: a
//     package.
//
// A proxy answers the same below label/<label>/, the channel's labels. The
// other forms of the index (repodata.json.bz2, current_repodata.json,
// sharded repodata, channeldata.json, run_exports.json) are answered 404,
// on which every client reads one of the two that are served.
//
// Policy coordinates are conda:<name>@<version>-<build>.<subdir>: two
// builds of one version, and the same build for two platforms, are
// packages of their own. The .conda and the .tar.bz2 file of a build are
// two files of one version.
package conda

import (
	"errors"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// IntegrityRule is the rule name on the audit event of a package refused
// because it does not have the digest its repodata record states.
const IntegrityRule = config.RuleCondaDigest

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatConda

const (
	repodataFile = "repodata.json"
	zstSuffix    = ".zst"
	labelDir     = "label/"

	// noarch is the subdir of packages for every platform. conda refuses a
	// channel without it.
	noarch = "noarch"

	// ExtConda is the extension of the newer kind of package file.
	ExtConda = ".conda"
	// ExtTarBz2 is the extension of the older kind.
	ExtTarBz2 = ".tar.bz2"

	// ContentTypeConda is what a .conda package is stored and served as.
	ContentTypeConda = "application/octet-stream"
	// ContentTypeTarBz2 is what a .tar.bz2 package is stored and served as.
	ContentTypeTarBz2 = "application/x-bzip2"

	maxNameLen   = 128
	maxPartLen   = 64
	maxSubdirLen = 32
	maxLabelLen  = 64
)

// immutableCaching is the Cache-Control of a package whose bytes its
// record's digest fixes. It is not "public": responses to authenticated
// requests stay out of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// errMalformed is wrapped by errors for a repodata.json that cannot be
// used.
var errMalformed = errors.New("conda: malformed repodata")

// Format is the conda format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatConda }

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

// build is what tells one build of a package from another.
type build struct {
	name, version, build string
}

// stem is the build's file name without its extension.
func (b build) stem() string { return b.name + "-" + b.version + "-" + b.build }

// coords returns the policy coordinates of b in subdir.
func (b build) coords(subdir string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: b.name, Version: b.version + "-" + b.build + "." + subdir}
}

// SplitVersion splits the version of a conda package's coordinates. A
// conda version or build holds no '-' and a subdir no '.', so there is one
// way to.
func SplitVersion(v string) (version, buildString, subdir string, ok bool) {
	v, subdir, ok = cutLast(v, '.')
	if !ok || !ValidSubdir(subdir) {
		return "", "", "", false
	}
	version, buildString, ok = strings.Cut(v, "-")
	return version, buildString, subdir, ok && validPart(version) && validPart(buildString)
}

func cutLast(s string, sep byte) (before, after string, ok bool) {
	i := strings.LastIndexByte(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// validName reports whether s can name a package: lowercase letters,
// digits, '.', '_' and '-', starting with neither '.' nor '-'. Clients
// lowercase the names they look for, so another spelling would only be
// taken for the package it resembles.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen || s[0] == '.' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validPart reports whether s can be a version or a build string.
func validPart(s string) bool {
	if s == "" || len(s) > maxPartLen || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '+' && c != '!' {
			return false
		}
	}
	return true
}

// ValidSubdir reports whether s can be a platform's directory: "noarch",
// or "<system>-<machine>".
func ValidSubdir(s string) bool {
	if s == noarch {
		return true
	}
	system, machine, ok := strings.Cut(s, "-")
	if !ok || system == "" || machine == "" || len(s) > maxSubdirLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && i != len(system) {
			return false
		}
	}
	return true
}

func validLabel(s string) bool {
	if s == "" || len(s) > maxLabelLen || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// parseFile parses a package's file name.
func parseFile(file string) (b build, ext string, ok bool) {
	stem, ok := strings.CutSuffix(file, ExtConda)
	ext = ExtConda
	if !ok {
		if stem, ok = strings.CutSuffix(file, ExtTarBz2); !ok {
			return build{}, "", false
		}
		ext = ExtTarBz2
	}
	b, ok = parseStem(stem)
	return b, ext, ok
}

func parseStem(stem string) (build, bool) {
	rest, bs, ok := cutLast(stem, '-')
	if !ok {
		return build{}, false
	}
	name, vers, ok := cutLast(rest, '-')
	b := build{name: name, version: vers, build: bs}
	return b, ok && validName(name) && validPart(vers) && validPart(bs)
}

// packageRef is what a package's path names.
type packageRef struct {
	build
	subdir, ext string
}

func (p packageRef) file() string { return p.stem() + p.ext }

func (p packageRef) path() string { return p.subdir + "/" + p.file() }

func (p packageRef) coordinates() coord.Coordinates { return p.coords(p.subdir) }

func (p packageRef) contentType() string {
	if p.ext == ExtConda {
		return ContentTypeConda
	}
	return ContentTypeTarBz2
}

// parsePackagePath parses p, "<subdir>/<file>".
func parsePackagePath(p string) (packageRef, bool) {
	subdir, file, ok := strings.Cut(p, "/")
	if !ok || !ValidSubdir(subdir) {
		return packageRef{}, false
	}
	b, ext, ok := parseFile(file)
	return packageRef{build: b, subdir: subdir, ext: ext}, ok
}

// parseIndexPath parses p, the path of one of the two served forms of a
// subdir's repodata.
func parseIndexPath(p string) (subdir string, zst, ok bool) {
	subdir, file, ok := strings.Cut(p, "/")
	file, zst = strings.CutSuffix(file, zstSuffix)
	return subdir, zst, ok && file == repodataFile && ValidSubdir(subdir)
}

// cutLabel cuts "label/<label>/" from the front of p.
func cutLabel(p string) (dir, rest string, ok bool) {
	rest, ok = strings.CutPrefix(p, labelDir)
	if !ok {
		return "", p, true
	}
	label, rest, ok := strings.Cut(rest, "/")
	return labelDir + label + "/", rest, ok && validLabel(label)
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps a file of version vers of package name. Bundle
// import and replication check a record's files with it.
func HostedFilePath(name, vers, path string) bool {
	p, ok := parsePackagePath(path)
	return ok && p.coordinates() == coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// FileOf returns where a hosted repository keeps the package that a proxy
// cached as version vers of name under filename, and its content type.
func FileOf(name, vers, filename string) (p, contentType string, ok bool) {
	_, _, subdir, ok := SplitVersion(vers)
	if !ok {
		return "", "", false
	}
	p = path.Join(subdir, filename)
	ref, ok := parsePackagePath(p)
	return p, ref.contentType(), ok && HostedFilePath(name, vers, p)
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// notServed answers a path that is neither repodata nor a package. Clients
// ask for the other forms of the index first and read a 404 as "use
// repodata.json".
func notServed(w http.ResponseWriter) {
	format.WriteTextError(w, http.StatusNotFound, "not found: this repository serves <subdir>/"+repodataFile+", <subdir>/"+repodataFile+zstSuffix+" and the packages they list")
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

func refusedMessage(p packageRef, res policy.Result) string {
	return "conda package " + p.path() + " is refused by stowhouse policy rule " + refusalText(res)
}

// licences is a record's licence as policy and the licence report take it.
func licences(l string) []string {
	if l == "" {
		return nil
	}
	return []string{l}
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
