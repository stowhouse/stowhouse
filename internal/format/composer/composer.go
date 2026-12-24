// Package composer serves Composer repositories of PHP packages (ADR 0102).
//
// Under /repository/<name>/ every kind of repository answers GET and HEAD of
//
//   - packages.json: where the rest is.
//   - p2/<vendor>/<package>.json: the releases of a package, and
//     p2/<vendor>/<package>~dev.json its branches, in the minified form of
//     Composer 2 (metadata.go).
//   - dists/<vendor>/<package>/<version>.zip: a version's zip. A proxy
//     lists its zips at dists/<vendor>/<package>/<version>/<id>.zip, where
//     id says of which commit it is, and serves at the shorter path the one
//     it lists now.
//
// and a proxy whose upstream has one, or a group of such, POST of
// api/security-advisories/, which composer audit asks. A hosted repository
// takes a PUT of a zip at its path.
//
// Composer knows a repository's credentials by its host, so links are
// absolute URLs on the host the repository is on and are fetched with them.
//
// Policy coordinates are composer:<vendor>/<package>@<version>, the name in
// lowercase and the version as the repository spells it, which is how
// composer.lock does. A branch ("dev-main", "2.x-dev") is another package
// with every commit, so a proxy adds the commit to its version:
// "dev-main#<reference>".
package composer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatComposer

const (
	rootPath       = "packages.json"
	metadataDir    = "p2/"
	distsDir       = "dists/"
	advisoriesPath = "api/security-advisories/"

	jsonSuffix = ".json"
	devSuffix  = "~dev"
	zipSuffix  = ".zip"

	// ZipContentType is what zips are stored and served as.
	ZipContentType = "application/zip"

	maxNameLen    = 200
	maxVersionLen = 200
)

// Format is the composer format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatComposer }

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

func formatError(repo config.Repository) error {
	return errors.New("composer: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatComposer)
}

func coords(name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// nameRule is Composer's rule for a package name.
var nameRule = regexp.MustCompile(`^[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*$`)

func validName(name string) bool { return len(name) <= maxNameLen && nameRule.MatchString(name) }

// validVersion reports whether v is a version that this package can keep
// and serve: one that Composer reads, and that is a path. A branch's name
// may have slashes.
func validVersion(v string) bool {
	if len(v) > maxVersionLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`#%?\"<>:*|@`, c) >= 0 {
			return false
		}
	}
	for seg := range strings.SplitSeq(v, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	_, err := version.NormalizeComposer(v)
	return err == nil
}

// kind is what a path asks for.
type kind int

const (
	kindNone kind = iota
	kindRoot
	kindMetadata
	kindDist
	kindAdvisories
)

// ref is a parsed path. Its name is in lowercase.
type ref struct {
	kind kind
	name string
	// dev is set for the metadata of a package's branches.
	dev bool
	// version is a zip's; "" only for an upload that leaves it to the
	// composer.json.
	version string
	// id is which zip of the version, "" for the one there is now.
	id string
}

// coords are the coordinates of what f names, as far as its path tells.
func (f ref) coords() coord.Coordinates {
	v := f.version
	if f.id != "" && version.ComposerBranch(v) {
		v += "#" + referenceOf(f.id)
	}
	return coords(f.name, v)
}

// idRule matches a dist's id: the commit, or "h" and a hash that stands for
// what the repository says instead, and the zip's SHA-1 if it is stated.
var idRule = regexp.MustCompile(`^h?[0-9a-f]{40,64}(?:-[0-9a-f]{40})?$`)

// referenceOf is the part of a dist's id that tells the commit.
func referenceOf(id string) string {
	id, _, _ = strings.Cut(id, "-")
	return id
}

// metadataPath is the path of a package's metadata.
func metadataPath(name string, dev bool) string {
	if dev {
		name += devSuffix
	}
	return metadataDir + name + jsonSuffix
}

// distPath is the path of a zip.
func distPath(name, vers, id string) string {
	if id != "" {
		vers += "/" + id
	}
	return distsDir + name + "/" + vers + zipSuffix
}

func escapePath(p string) string {
	seg := strings.Split(p, "/")
	for i, s := range seg {
		seg[i] = url.PathEscape(s)
	}
	return strings.Join(seg, "/")
}

// path is the path of the zip f names.
func (f ref) path() string { return distPath(f.name, f.version, f.id) }

// relPath returns the decoded path of r below mount.
func relPath(r *http.Request, mount string) (string, bool) {
	return strings.CutPrefix(r.URL.Path, mount)
}

// parsePath parses p, a decoded path below a repository. The kind of a path
// that names nothing is kindNone.
func parsePath(p string) ref {
	switch p {
	case rootPath:
		return ref{kind: kindRoot}
	case advisoriesPath, strings.TrimSuffix(advisoriesPath, "/"):
		return ref{kind: kindAdvisories}
	}
	if rest, ok := strings.CutPrefix(p, metadataDir); ok {
		name, ok := strings.CutSuffix(rest, jsonSuffix)
		name, dev := strings.CutSuffix(name, devSuffix)
		if name = strings.ToLower(name); !ok || !validName(name) {
			return ref{}
		}
		return ref{kind: kindMetadata, name: name, dev: dev}
	}
	rest, ok := strings.CutPrefix(p, distsDir)
	stem, zip := strings.CutSuffix(rest, zipSuffix)
	seg := strings.SplitN(stem, "/", 3)
	if !ok || !zip || len(seg) < 2 {
		return ref{}
	}
	f := ref{kind: kindDist, name: strings.ToLower(seg[0] + "/" + seg[1])}
	if !validName(f.name) {
		return ref{}
	}
	if len(seg) == 2 {
		return f
	}
	f.version = seg[2]
	if i := strings.LastIndexByte(f.version, '/'); i > 0 && idRule.MatchString(f.version[i+1:]) {
		f.version, f.id = f.version[:i], f.version[i+1:]
	}
	if !validVersion(f.version) {
		return ref{}
	}
	return f
}

const notFoundMessage = "not found: a composer repository has packages.json, p2/<vendor>/<package>.json and dists/<vendor>/<package>/<version>.zip"

// writeError answers with msg as JSON. Composer prints a body's "warning".
func writeError(w http.ResponseWriter, status int, msg string) {
	hdr := w.Header()
	hdr.Del("Content-Length")
	hdr.Del("ETag")
	hdr.Set("Content-Type", "application/json")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	body := map[string]string{"error": msg}
	if status != http.StatusNotFound {
		// Composer asks every repository for every name it does not find in
		// one before it: a 404 is no news.
		body["warning"] = msg
	}
	b, _ := json.Marshal(body)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// writeJSON answers GET or HEAD with b. setCaching sets the caching headers
// of a document that has links in it.
func writeJSON(w http.ResponseWriter, r *http.Request, b []byte, setCaching func(http.Header)) {
	hdr := w.Header()
	setCaching(hdr)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", "application/json")
	// A 304 must not confirm another dry-run header. There is no
	// Last-Modified: Composer would keep its copy by it, and what policy
	// allows changes when the package does not.
	id := sha256.New()
	_, _ = id.Write(b)
	_, _ = id.Write([]byte(hdr.Get(format.PolicyHeader)))
	tag := `"` + hex.EncodeToString(id.Sum(nil)) + `"`
	hdr.Set("ETag", tag)
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// refusedMessage is what a client is told of a version policy refuses.
func refusedMessage(c coord.Coordinates, res policy.Result) string {
	why := string(res.Verdict)
	if res.Rule != "" {
		why = "rule " + res.Rule
	}
	return c.Name + " " + c.Version + " is refused by stowhouse policy " + why + ": " + res.Reason
}

// root is packages.json as this package writes it.
type root struct {
	Packages          []struct{}      `json:"packages"`
	MetadataURL       string          `json:"metadata-url"`
	Available         []string        `json:"available-packages,omitempty"`
	AvailablePatterns []string        `json:"available-package-patterns,omitempty"`
	Advisories        *rootAdvisories `json:"security-advisories,omitempty"`
}

// rootAdvisories says where a repository's security advisories are: in the
// packages' metadata, in short, and at a URL to ask, in full.
type rootAdvisories struct {
	Metadata bool   `json:"metadata"`
	APIURL   string `json:"api-url,omitempty"`
}

// newRoot is the packages.json of the repository at base.
func newRoot(base string) root {
	return root{Packages: []struct{}{}, MetadataURL: base + "/" + metadataDir + "%package%" + jsonSuffix}
}

// setAdvisories says that the repository at base has security advisories.
func (d *root) setAdvisories(base string, metadata bool) {
	d.Advisories = &rootAdvisories{Metadata: metadata, APIURL: base + "/" + advisoriesPath}
}

func (d root) write(w http.ResponseWriter, r *http.Request, setCaching func(http.Header)) {
	b, err := json.Marshal(d)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, r, append(b, '\n'), setCaching)
}
