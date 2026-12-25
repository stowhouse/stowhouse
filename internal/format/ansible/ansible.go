// Package ansible serves Ansible Galaxy collection repositories, as
// ansible-galaxy reads them and publishes to them through the Galaxy v3
// API (ADR 0153).
//
// Under /repository/<name>/ every kind of repository answers GET and HEAD of
//
//   - the mount itself and api/: the API root, whose available_versions
//     names v3, which is how the client finds the rest.
//   - api/v3/collections/<namespace>/<name>/: the collection, with its
//     highest version.
//   - api/v3/collections/<namespace>/<name>/versions/: its versions, in
//     pages (limit, offset).
//   - api/v3/collections/<namespace>/<name>/versions/<version>/: one
//     version, with the download_url and the SHA-256 of its tarball, its
//     dependencies and requires_ansible.
//   - download/<namespace>-<name>-<version>.tar.gz: the tarball.
//
// A hosted repository takes a POST of api/v3/artifacts/collections/ (the
// multipart form of ansible-galaxy collection publish), answers the import
// task it names at api/v3/imports/collections/<task>/ as completed, takes
// a PUT of a tarball at its download path and a DELETE of a version.
//
// Roles, which the older v1 API serves from GitHub repositories, are not
// served: the API root names v3 alone.
//
// Policy coordinates are ansible:<namespace>.<name>@<version>, the name as
// a playbook writes a collection's.
//
// Errors are the JSON of the v3 API, {"errors": [{"status", "code",
// "title", "detail"}]}, of which ansible-galaxy prints the detail.
package ansible

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatAnsible

const (
	apiDir         = "api/"
	v3Dir          = "api/v3/"
	collectionsDir = v3Dir + "collections/"
	publishPath    = v3Dir + "artifacts/collections/"
	importsDir     = v3Dir + "imports/collections/"
	downloadDir    = "download/"
	tarSuffix      = ".tar.gz"

	// TarContentType is what tarballs are stored and served as.
	TarContentType = "application/gzip"

	maxSegmentLen = 64
	maxVersionLen = 128
	// DefaultPageSize is how many versions a page lists when the request
	// names no limit; maxPageSize is the most one may ask for.
	DefaultPageSize = 100
	maxPageSize     = 1000
)

// Format is the ansible format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatAnsible }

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
	return errors.New("ansible: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatAnsible)
}

// TokenAuth returns next with the credential of ansible-galaxy taken for
// the request's stowhouse token: the client sends the token of its
// configuration as "Authorization: Token <token>", a scheme no other
// client uses, which becomes the bearer credential. Bearer (a server with
// auth_url) and Basic (username and password) are read as they are.
func TokenAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values("Authorization")
		if len(vals) == 1 {
			if scheme, tok, ok := strings.Cut(strings.TrimSpace(vals[0]), " "); ok && strings.EqualFold(scheme, "Token") && auth.ValidToken(strings.TrimSpace(tok)) {
				r2 := r.Clone(r.Context())
				r2.Header.Set("Authorization", "Bearer "+strings.TrimSpace(tok))
				next.ServeHTTP(w, r2)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// segmentRule is Galaxy's rule for a namespace and for a collection name.
var segmentRule = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func validSegment(s string) bool {
	return len(s) <= maxSegmentLen && segmentRule.MatchString(s) && !strings.Contains(s, "__")
}

// validVersion reports whether v is a version a collection may have:
// Semantic Versioning, without build metadata that a path could not tell
// from another version's.
func validVersion(v string) bool {
	if v == "" || len(v) > maxVersionLen || strings.ContainsAny(v, "+/") {
		return false
	}
	_, err := version.ParseSemVer(v)
	return err == nil
}

// Name returns the package name of a collection: "namespace.name".
func Name(namespace, name string) string { return namespace + "." + name }

// SplitName is the reverse of Name. ok is false for a name that is not a
// collection's.
func SplitName(full string) (namespace, name string, ok bool) {
	namespace, name, ok = strings.Cut(full, ".")
	return namespace, name, ok && validSegment(namespace) && validSegment(name)
}

func coords(namespace, name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: Name(namespace, name), Version: vers}
}

// kind is what a path asks for.
type kind int

const (
	kindNone kind = iota
	kindRoot
	kindAPIRoot
	kindCollection
	kindVersions
	kindVersion
	kindDownload
	kindPublish
	kindImport
)

// ref is a parsed path.
type ref struct {
	kind      kind
	namespace string
	name      string
	// version is set for kindVersion, kindDownload and kindImport.
	version string
}

func (f ref) fullName() string {
	if f.namespace == "" {
		return ""
	}
	return Name(f.namespace, f.name)
}

func (f ref) coords() coord.Coordinates { return coords(f.namespace, f.name, f.version) }

// tarName is the file name of a version's tarball, as ansible-galaxy
// collection build writes it.
func tarName(namespace, name, vers string) string {
	return namespace + "-" + name + "-" + vers + tarSuffix
}

// downloadPath is where a version's tarball is served and kept.
func downloadPath(namespace, name, vers string) string {
	return downloadDir + tarName(namespace, name, vers)
}

// parseTarName reads a tarball's file name. A namespace and a name have no
// '-', so the first two separate the three parts.
func parseTarName(file string) (namespace, name, vers string, ok bool) {
	stem, ok := strings.CutSuffix(file, tarSuffix)
	seg := strings.SplitN(stem, "-", 3)
	if !ok || len(seg) != 3 || !validSegment(seg[0]) || !validSegment(seg[1]) || !validVersion(seg[2]) {
		return "", "", "", false
	}
	return seg[0], seg[1], seg[2], true
}

// collectionPath, versionsPath and versionPath are the API paths of a
// collection, below a repository.
func collectionPath(namespace, name string) string {
	return collectionsDir + namespace + "/" + name + "/"
}

func versionsPath(namespace, name string) string {
	return collectionPath(namespace, name) + "versions/"
}

func versionPath(namespace, name, vers string) string {
	return versionsPath(namespace, name) + url.PathEscape(vers) + "/"
}

// parsePath parses p, a decoded path below a repository. A path may lack
// its last slash. The kind of a path that names nothing is kindNone.
func parsePath(p string) ref {
	if rest, ok := strings.CutPrefix(p, downloadDir); ok {
		ns, name, vers, ok := parseTarName(rest)
		if !ok {
			return ref{}
		}
		return ref{kind: kindDownload, namespace: ns, name: name, version: vers}
	}
	p = strings.TrimSuffix(p, "/")
	switch p {
	case "":
		return ref{kind: kindRoot}
	case strings.TrimSuffix(apiDir, "/"):
		return ref{kind: kindAPIRoot}
	case strings.TrimSuffix(publishPath, "/"):
		return ref{kind: kindPublish}
	}
	if rest, ok := strings.CutPrefix(p, importsDir); ok {
		ns, name, vers, ok := parseTarName(rest + tarSuffix)
		if !ok {
			return ref{}
		}
		return ref{kind: kindImport, namespace: ns, name: name, version: vers}
	}
	rest, ok := strings.CutPrefix(p, collectionsDir)
	if !ok {
		return ref{}
	}
	seg := strings.Split(rest, "/")
	if len(seg) < 2 || !validSegment(seg[0]) || !validSegment(seg[1]) {
		return ref{}
	}
	f := ref{namespace: seg[0], name: seg[1]}
	switch {
	case len(seg) == 2:
		f.kind = kindCollection
	case len(seg) == 3 && seg[2] == "versions":
		f.kind = kindVersions
	case len(seg) == 4 && seg[2] == "versions" && validVersion(seg[3]):
		f.kind, f.version = kindVersion, seg[3]
	default:
		return ref{}
	}
	return f
}

// relPath returns the decoded path of r below mount. The mount without its
// slash is the mount.
func relPath(r *http.Request, mount string) (string, bool) {
	if r.URL.Path+"/" == mount {
		return "", true
	}
	return strings.CutPrefix(r.URL.Path, mount)
}

const notFoundMessage = "not found: an ansible repository has api/, api/v3/collections/<namespace>/<name>/, its versions/ and versions/<version>/, and download/<namespace>-<name>-<version>.tar.gz"

// apiError is one error of the v3 API.
type apiError struct {
	Status string `json:"status"`
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// writeError answers with msg in the JSON of the v3 API.
func writeError(w http.ResponseWriter, status int, msg string) {
	hdr := w.Header()
	hdr.Del("Content-Length")
	hdr.Del("ETag")
	hdr.Set("Content-Type", "application/json")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	code := "error"
	switch status {
	case http.StatusNotFound:
		code = "not_found"
	case http.StatusForbidden:
		code = "permission_denied"
	case http.StatusUnauthorized:
		code = "not_authenticated"
	case http.StatusConflict:
		code = "conflict"
	case http.StatusBadRequest:
		code = "invalid"
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // The detail is printed by a command, not shown by a browser.
	_ = enc.Encode(struct {
		Errors []apiError `json:"errors"`
	}{[]apiError{{Status: strconv.Itoa(status), Code: code, Title: http.StatusText(status), Detail: msg}}})
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

// writeJSON answers GET or HEAD with v. setCaching sets the caching
// headers of a document that has links in it.
func writeJSON(w http.ResponseWriter, r *http.Request, v any, setCaching func(http.Header)) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	b = append(b, '\n')
	hdr := w.Header()
	setCaching(hdr)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", "application/json")
	// A 304 must not confirm another dry-run header.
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

// apiRoot is the API root document. v3 is where the v3 API is below the
// document's own URL.
type apiRoot struct {
	AvailableVersions map[string]string `json:"available_versions"`
	Description       string            `json:"description"`
}

// writeRoot answers the API root at the mount (kindRoot) or at api/.
func writeRoot(w http.ResponseWriter, r *http.Request, k kind, setCaching func(http.Header)) {
	v3 := "v3/"
	if k == kindRoot {
		v3 = v3Dir
	}
	writeJSON(w, r, apiRoot{AvailableVersions: map[string]string{"v3": v3}, Description: "stowhouse"}, setCaching)
}

// link is a reference to another document.
type link struct {
	Href    string `json:"href"`
	Version string `json:"version,omitempty"`
}

// collectionDoc is api/v3/collections/<namespace>/<name>/.
type collectionDoc struct {
	Href           string `json:"href"`
	Namespace      string `json:"namespace"`
	Name           string `json:"name"`
	Deprecated     bool   `json:"deprecated"`
	VersionsURL    string `json:"versions_url"`
	HighestVersion link   `json:"highest_version"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// versionEntry is one version of a versions page.
type versionEntry struct {
	Version         string  `json:"version"`
	Href            string  `json:"href"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
	RequiresAnsible *string `json:"requires_ansible"`
}

// versionsDoc is a page of a collection's versions.
type versionsDoc struct {
	Meta struct {
		Count int `json:"count"`
	} `json:"meta"`
	Links struct {
		First    *string `json:"first"`
		Previous *string `json:"previous"`
		Next     *string `json:"next"`
		Last     *string `json:"last"`
	} `json:"links"`
	Data []versionEntry `json:"data"`
}

// signature is one detached signature of a version's MANIFEST.json.
type signature struct {
	Signature         string `json:"signature"`
	PubkeyFingerprint string `json:"pubkey_fingerprint,omitempty"`
}

// versionDoc is api/v3/collections/<namespace>/<name>/versions/<version>/.
type versionDoc struct {
	Version         string  `json:"version"`
	Href            string  `json:"href"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
	RequiresAnsible *string `json:"requires_ansible"`
	Artifact        struct {
		Filename string `json:"filename"`
		SHA256   string `json:"sha256"`
		Size     int64  `json:"size"`
	} `json:"artifact"`
	Collection struct {
		Name string `json:"name"`
		Href string `json:"href"`
	} `json:"collection"`
	DownloadURL string `json:"download_url"`
	Name        string `json:"name"`
	Namespace   struct {
		Name string `json:"name"`
	} `json:"namespace"`
	Signatures []signature `json:"signatures"`
	Metadata   Metadata    `json:"metadata"`
}

// Metadata is what a version's document says of the collection: the
// collection_info of its MANIFEST.json, less what the document has
// elsewhere.
type Metadata struct {
	Authors       []string          `json:"authors"`
	Contents      []json.RawMessage `json:"contents"`
	Dependencies  map[string]string `json:"dependencies"`
	Description   string            `json:"description"`
	Documentation string            `json:"documentation"`
	Homepage      string            `json:"homepage"`
	Issues        string            `json:"issues"`
	License       []string          `json:"license"`
	LicenseFile   string            `json:"license_file,omitempty"`
	Repository    string            `json:"repository"`
	Tags          []string          `json:"tags"`
}

// normalize fills the lists and the map a client iterates over.
func (m *Metadata) normalize() {
	if m.Authors == nil {
		m.Authors = []string{}
	}
	if m.Dependencies == nil {
		m.Dependencies = map[string]string{}
	}
	if m.License == nil {
		m.License = []string{}
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	m.Contents = []json.RawMessage{}
}

// licences are the licences a policy rule judges: the SPDX identifiers the
// collection lists. A collection that names only a licence file declares
// none anyone knows.
func (m Metadata) licences() []string {
	var out []string
	for _, l := range m.License {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// newVersionDoc is the document of a version of the repository at base,
// without its dates.
func newVersionDoc(base, namespace, name, vers string) versionDoc {
	var d versionDoc
	d.Version, d.Name = vers, name
	d.Href = base + "/" + versionPath(namespace, name, vers)
	d.Collection.Name, d.Collection.Href = name, base+"/"+collectionPath(namespace, name)
	d.Namespace.Name = namespace
	d.Artifact.Filename = tarName(namespace, name, vers)
	d.DownloadURL = base + "/" + downloadDir + url.PathEscape(d.Artifact.Filename)
	d.Signatures = []signature{}
	return d
}

// page is the part of a list that a request asks for.
type page struct{ limit, offset int }

// readPage reads limit and offset of a versions request.
func readPage(r *http.Request) page {
	p := page{limit: DefaultPageSize}
	q := r.URL.Query()
	if n, err := strconv.ParseInt(q.Get("limit"), 10, 32); err == nil && n > 0 {
		if n > maxPageSize {
			n = maxPageSize
		}
		p.limit = int(n)
	}
	if n, err := strconv.ParseInt(q.Get("offset"), 10, 32); err == nil && n > 0 {
		p.offset = int(n)
	}
	return p
}

// newVersionsDoc is the page pg of entries, the versions of a collection
// of the repository at base, newest first.
func newVersionsDoc(base, namespace, name string, entries []versionEntry, pg page) versionsDoc {
	var d versionsDoc
	d.Meta.Count = len(entries)
	at := func(offset int) *string {
		s := base + "/" + versionsPath(namespace, name) + "?limit=" + strconv.Itoa(pg.limit) + "&offset=" + strconv.Itoa(offset)
		return &s
	}
	d.Links.First = at(0)
	last := 0
	if n := len(entries); n > 0 {
		last = (n - 1) / pg.limit * pg.limit
	}
	d.Links.Last = at(last)
	if pg.offset > 0 {
		d.Links.Previous = at(max(pg.offset-pg.limit, 0))
	}
	lo, hi := min(pg.offset, len(entries)), min(pg.offset+pg.limit, len(entries))
	if hi < len(entries) {
		d.Links.Next = at(hi)
	}
	d.Data = append([]versionEntry{}, entries[lo:hi]...)
	return d
}

// compareVersions orders versions as Semantic Versioning does, one that is
// none before the others.
func compareVersions(a, b string) int {
	c, err := version.CompareSemVer(a, b)
	if err != nil {
		_, ea := version.ParseSemVer(a)
		_, eb := version.ParseSemVer(b)
		switch {
		case ea != nil && eb == nil:
			return -1
		case ea == nil && eb != nil:
			return 1
		}
		return strings.Compare(a, b)
	}
	if c == 0 {
		return strings.Compare(a, b)
	}
	return c
}

// prerelease reports whether v is a pre-release, which a client installs
// only when it is asked for.
func prerelease(v string) bool { return strings.Contains(v, "-") }

// highest returns the highest of versions: of the releases when there is
// one, else of the pre-releases. "" for none.
func highest(versions []string) string {
	best := ""
	for _, v := range versions {
		switch {
		case best == "":
			best = v
		case prerelease(best) != prerelease(v):
			if prerelease(best) {
				best = v
			}
		case compareVersions(v, best) > 0:
			best = v
		}
	}
	return best
}
