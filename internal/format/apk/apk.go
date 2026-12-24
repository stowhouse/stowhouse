// Package apk serves Alpine's apk v2 package repositories (ADR 0118): for
// every architecture an APKINDEX.tar.gz that lists the packages, signed
// with an RSA key, and the packages themselves.
//
// Under /repository/<name>/ every kind of repository answers
//
//   - GET or HEAD <arch>/APKINDEX.tar.gz: the packages policy allows, signed
//     with the repository's own keys.
//   - GET or HEAD <arch>/<name>-<version>.apk: a package.
//   - GET or HEAD keys/: the file names of the public keys, one a line, and
//     keys/<file>: such a key, as a client keeps it in /etc/apk/keys.
//
// A proxy and a group answer the same below the directories the upstream
// has ("v3.22/main/x86_64/..."). A hosted repository has none.
//
// An index states the directory it is in as the architecture of each of its
// packages, as Alpine's own do, also of one that is for every architecture
// (noarch): a client looks for the file there.
//
// apk v3's own formats (Packages.adb, and packages in the ADB format) are
// not served. apk 3 reads the older ones.
//
// Policy coordinates are apk:<name>@<version>.<arch>.
package apk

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

// IntegrityRule is the rule name on the audit event of a package refused
// because it is not the one its index lists.
const IntegrityRule = config.RuleAPKChecksum

// StandInRule is that of one refused for another it says it provides.
const StandInRule = config.RuleAPKProvides

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatAPK

const (
	indexFile = "APKINDEX.tar.gz"
	// adbIndex is the index of apk v3, which a client asks for only when its
	// repositories file says "v3".
	adbIndex = "Packages.adb"
	// keysDir is where the public keys are. No architecture has the name.
	keysDir = "keys"
	ext     = ".apk"

	// noarch is the architecture of a package for every one.
	noarch = "noarch"

	// ContentType is what a package is stored and served as.
	ContentType = "application/octet-stream"
	// indexContentType is that of an index: gzip members of tar files.
	indexContentType = "application/gzip"

	maxNameLen    = 128
	maxVersionLen = 128
	maxArchLen    = 32
	// maxDirLen and maxDirDepth bound the directories above an architecture.
	maxDirLen   = 200
	maxDirDepth = 8
)

// immutableCaching is the Cache-Control of a package whose bytes its
// record's checksum fixes. It is not "public": responses to authenticated
// requests stay out of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// errMalformed is wrapped by errors for an index that cannot be used.
var errMalformed = errors.New("apk: malformed index")

// Format is the apk format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatAPK }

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

// wrongFormat is the error of a repository of another format.
func wrongFormat(repo config.Repository) error {
	return errors.New("apk: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatAPK)
}

// packageRef is what a package's path names.
type packageRef struct {
	// dir is the directories above the architecture, with a trailing slash,
	// or "".
	dir, arch, name, version string
}

func (p packageRef) file() string { return p.name + "-" + p.version + ext }

func (p packageRef) path() string { return p.dir + p.arch + "/" + p.file() }

func (p packageRef) coordinates() coord.Coordinates { return coords(p.name, p.version, p.arch) }

func coords(name, version, arch string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: version + "." + arch}
}

// SplitVersion splits the version of an apk package's coordinates. An
// architecture has no '.', so there is one way to.
func SplitVersion(v string) (version, arch string, ok bool) {
	i := strings.LastIndexByte(v, '.')
	if i < 0 {
		return "", "", false
	}
	return v[:i], v[i+1:], validVersion(v[:i]) && validArch(v[i+1:])
}

// validName reports whether s can name a package.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen || !isWord(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isWord(s[i]) && !strings.ContainsRune("+.-", rune(s[i])) {
			return false
		}
	}
	return true
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// validVersion reports whether s can be a version. It is wider than what
// apk 3 accepts (version.ValidAPK), which an upload must be: old Alpine
// releases have some that only apk 2 does.
func validVersion(s string) bool {
	if s == "" || len(s) > maxVersionLen || s[0] < '0' || s[0] > '9' {
		return false
	}
	base, rev, hasRev := strings.Cut(s, "-")
	for i := 0; i < len(base); i++ {
		if !isWord(base[i]) && base[i] != '.' && base[i] != '~' {
			return false
		}
	}
	digits, isRev := strings.CutPrefix(rev, "r")
	return !hasRev || isRev && digits != "" && strings.Trim(digits, "0123456789") == ""
}

// validArch reports whether s can be an architecture's directory.
func validArch(s string) bool {
	if s == "" || len(s) > maxArchLen || s == keysDir || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// parseFile parses a package's file name. A version has a '-' only before
// its revision, so there is one way to.
func parseFile(file string) (name, vers string, ok bool) {
	stem, ok := strings.CutSuffix(file, ext)
	if !ok {
		return "", "", false
	}
	i := strings.LastIndexByte(stem, '-')
	if i > 0 && strings.HasPrefix(stem[i:], "-r") {
		i = strings.LastIndexByte(stem[:i], '-')
	}
	if i <= 0 {
		return "", "", false
	}
	name, vers = stem[:i], stem[i+1:]
	return name, vers, validName(name) && validVersion(vers)
}

// splitPath splits p into the directories above the architecture, the
// architecture and the file.
func splitPath(p string) (dir, arch, file string, ok bool) {
	rest, file, ok := cutLast(p, '/')
	if !ok {
		return "", "", "", false
	}
	above, arch, nested := cutLast(rest, '/')
	if !nested {
		above, arch = "", rest
	}
	if !validArch(arch) {
		return "", "", "", false
	}
	if above == "" {
		return "", arch, file, !nested
	}
	segs := strings.Split(above, "/")
	if len(above) > maxDirLen || len(segs) > maxDirDepth || slices.ContainsFunc(segs, func(s string) bool { return !validSegment(s) }) {
		return "", "", "", false
	}
	return above + "/", arch, file, true
}

func validSegment(s string) bool {
	if s == "" || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isWord(s[i]) && s[i] != '.' && s[i] != '-' {
			return false
		}
	}
	return true
}

func cutLast(s string, sep byte) (before, after string, ok bool) {
	i := strings.LastIndexByte(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// parsePackagePath parses p, "[<dir>/]<arch>/<name>-<version>.apk".
func parsePackagePath(p string) (packageRef, bool) {
	dir, arch, file, ok := splitPath(p)
	if !ok {
		return packageRef{}, false
	}
	name, vers, ok := parseFile(file)
	return packageRef{dir: dir, arch: arch, name: name, version: vers}, ok
}

// parseIndexPath parses p, the path of an index.
func parseIndexPath(p string) (dir, arch string, ok bool) {
	dir, arch, file, ok := splitPath(p)
	return dir, arch, ok && file == indexFile
}

// parseHostedPath parses the path of a package in a hosted repository.
func parseHostedPath(p string) (packageRef, bool) {
	ref, ok := parsePackagePath(p)
	return ref, ok && ref.dir == ""
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps version vers of package name. Bundle import and
// replication check a record's files with it.
func HostedFilePath(name, vers, path string) bool {
	p, ok := parseHostedPath(path)
	return ok && p.coordinates() == coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// cachedName is the file name a proxy caches a package under. Two branches
// of Alpine may each have a build of one version of a package, which differ.
func cachedName(p packageRef, sum checksum) string { return p.path() + "#" + sum.hex() }

// CachedPath returns the path below a proxy of the package cached under
// filename.
func CachedPath(filename string) (path string, ok bool) {
	path, sum, ok := strings.Cut(filename, "#")
	if !ok || len(sum) != 2*checksumSize {
		return "", false
	}
	_, ok = parsePackagePath(path)
	return path, ok
}

// FileOf returns where a hosted repository keeps the package that a proxy
// cached as version vers of name under filename.
func FileOf(name, vers, filename string) (string, bool) {
	p, ok := CachedPath(filename)
	if !ok {
		return "", false
	}
	ref, _ := parsePackagePath(p)
	ref.dir = ""
	return ref.path(), HostedFilePath(name, vers, ref.path())
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// notServed answers a path that is neither an index, a key nor a package.
func notServed(w http.ResponseWriter, p string) {
	msg := "not found: this repository serves <arch>/" + indexFile + ", the packages it lists, and " + keysDir + "/"
	if strings.HasSuffix(p, "/"+adbIndex) {
		msg = "not found: this repository has no " + adbIndex + ", the index of apk v3; apk 3 reads " + indexFile + " unless the line in /etc/apk/repositories starts with v3"
	}
	format.WriteTextError(w, http.StatusNotFound, msg)
}

// refusedMessage is a refusal as shown to a client.
func refusedMessage(p packageRef, res policy.Result) string {
	rule := res.Rule
	if rule == "" {
		rule = string(res.Verdict)
	}
	return "apk package " + p.path() + " is refused by stowhouse policy rule " + rule + ": " + res.Reason
}

// licences is a package's licence as policy and the licence report take it.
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
	rank := func(m format.Member) int {
		if m.Type == config.TypeProxy {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(all, func(a, b format.Member) int { return rank(a) - rank(b) })
	return all
}
