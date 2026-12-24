// Package conan serves remotes of the Conan 2 client: recipes and binary
// packages of C and C++ libraries (ADR 0110).
//
// Under /repository/<name>/ every kind of repository answers what the
// client asks a remote:
//
//   - v1/ping, v2/users/authenticate and v2/users/check_credentials.
//   - v2/conans/search?q=<pattern>: the recipes whose reference matches.
//   - v2/conans/<name>/<version>/<user>/<channel>/..., "_" standing for a
//     user or a channel the reference does not have: latest and revisions,
//     the recipe revisions; search, the binaries; and below
//     revisions/<rrev>/ the files of a recipe (files), and of its binaries
//     (packages/<package id>/revisions/<prev>/files).
//
// A hosted repository takes PUT of files, and DELETE of what the client
// removes. The Conan 1 client, which asks for more of v1, is not served.
//
// Policy coordinates are conan:<name>@<version>#<recipe revision>, the name
// being <user>/<channel>/<name> for a reference that has a user or a
// channel. A recipe revision is what a client locks, and never changes; its
// binaries are judged with it.
package conan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatConan

// Files of a recipe and of a binary. An archive's name goes on with one of
// archiveSuffixes.
const (
	recipeFile    = "conanfile.py"
	infoFile      = "conaninfo.txt"
	manifestFile  = "conanmanifest.txt"
	exportArchive = "conan_export"
	sourceArchive = "conan_sources"
	binaryArchive = "conan_package"
	metadataDir   = "metadata/"

	conansDir = "v2/conans/"
	// none stands for the user or the channel a reference lacks.
	none = "_"
)

var archiveSuffixes = []string{".tgz", ".txz", ".tzst"}

// maxFilePath bounds the path of a file in metadata/.
const maxFilePath = 400

// Format is the conan format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatConan }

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
	return errors.New("conan: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatConan)
}

// Rules of the parts of a path. A client takes only lowercase references
// unless it is told to take others.
var (
	partRule     = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,100}$`)
	revisionRule = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
	packageRule  = regexp.MustCompile(`^[0-9a-f]{32,64}$`)
)

// recipe is a reference to a recipe, without its revision. user and
// channel are "" when the reference has none.
type recipe struct{ name, version, user, channel string }

func (r recipe) valid() bool {
	return partRule.MatchString(r.name) && partRule.MatchString(r.version) &&
		(r.user == "" || r.user != none && partRule.MatchString(r.user)) &&
		(r.channel == "" || r.channel != none && partRule.MatchString(r.channel))
}

// packageName is the name r has in coordinates, token paths and patterns.
func (r recipe) packageName() string {
	if r.user == "" && r.channel == "" {
		return r.name
	}
	return cmp.Or(r.user, none) + "/" + cmp.Or(r.channel, none) + "/" + r.name
}

// recipeOf returns the recipe of the package name and version of
// coordinates, and its revision, "" if the version has none.
func recipeOf(name, vers string) (r recipe, rrev string, ok bool) {
	vers, rrev, revised := strings.Cut(vers, "#")
	r = recipe{name: name, version: vers}
	if seg := strings.Split(name, "/"); len(seg) == 3 {
		r = recipe{name: seg[2], version: vers, user: fromPath(seg[0]), channel: fromPath(seg[1])}
	}
	return r, rrev, r.valid() && r.packageName() == name && (!revised || revisionRule.MatchString(rrev))
}

func fromPath(s string) string {
	if s == none {
		return ""
	}
	return s
}

// String is the reference as Conan writes it.
func (r recipe) String() string {
	s := r.name + "/" + r.version
	if r.user != "" {
		s += "@" + r.user
	}
	if r.channel != "" {
		s += "/" + r.channel
	}
	return s
}

// parseRecipe reads a reference in the answer to a search. Artifactory
// writes "@_/_" for one without user and channel.
func parseRecipe(s string) (recipe, bool) {
	ref, at, _ := strings.Cut(s, "@")
	var r recipe
	r.name, r.version, _ = strings.Cut(ref, "/")
	user, channel, _ := strings.Cut(at, "/")
	r.user, r.channel = fromPath(user), fromPath(channel)
	return r, r.valid()
}

// dir is the path of r.
func (r recipe) dir() string {
	return conansDir + r.name + "/" + r.version + "/" + cmp.Or(r.user, none) + "/" + cmp.Or(r.channel, none)
}

func (r recipe) coords(rrev string) coord.Coordinates {
	v := r.version
	if rrev != "" {
		v += "#" + rrev
	}
	return coord.Coordinates{Ecosystem: ecosystem, Name: r.packageName(), Version: v}
}

// kind is what a path asks for.
type kind int

const (
	kindNone kind = iota
	kindPing
	kindAuthenticate
	kindCredentials
	kindSearch
	kindLatest      // of a recipe, or of a binary when target.pkg is set
	kindRevisions   // of a recipe, or of a binary
	kindRevision    // one of a recipe, or of a binary
	kindFiles       // of a recipe revision, or of a binary's
	kindFile        // likewise
	kindPackages    // the binaries of a recipe revision
	kindPackage     // one of them, with all its revisions
	kindSearchInfos // the binaries of a recipe, or of a revision of it
)

// target is a parsed path.
type target struct {
	kind kind
	recipe
	// rrev is the recipe revision, pkg a package id and prev the package
	// revision.
	rrev, pkg, prev string
	// file is the name of a file below files/.
	file string
}

func (t target) coords() coord.Coordinates {
	if t.name == "" {
		return coord.Coordinates{Ecosystem: ecosystem}
	}
	return t.recipe.coords(t.rrev)
}

// revisionDir is the path of the recipe revision t is in.
func (t target) revisionDir() string { return t.dir() + "/revisions/" + t.rrev }

// filesDir is the path of the files of the recipe revision, or of the
// binary's revision, that t is in.
func (t target) filesDir() string { return t.revisionDir() + "/" + t.unit() }

// unit is filesDir below revisionDir.
func (t target) unit() string {
	if t.pkg == "" {
		return "files/"
	}
	return "packages/" + t.pkg + "/revisions/" + t.prev + "/files/"
}

// path is the path of the file t names.
func (t target) path() string { return t.filesDir() + t.file }

func (t target) withFile(name string) target {
	t.kind, t.file = kindFile, name
	return t
}

// recipeOnly is t without a binary.
func (t target) recipeOnly() target {
	t.pkg, t.prev = "", ""
	return t
}

// String names t in messages.
func (t target) String() string {
	s := t.recipe.String()
	if t.rrev != "" {
		s += "#" + t.rrev
	}
	if t.pkg != "" {
		s += ":" + t.pkg
	}
	if t.prev != "" {
		s += "#" + t.prev
	}
	return s
}

// archiveOf returns which archive file is, "" for none.
func archiveOf(file string) string {
	for _, s := range archiveSuffixes {
		if stem, ok := strings.CutSuffix(file, s); ok && (stem == exportArchive || stem == sourceArchive || stem == binaryArchive) {
			return stem
		}
	}
	return ""
}

// validFile reports whether a recipe, or a binary, has a file name.
func validFile(name string, binary bool) bool {
	switch a := archiveOf(name); {
	case name == manifestFile:
		return true
	case a != "":
		return (a == binaryArchive) == binary
	case name == recipeFile:
		return !binary
	case name == infoFile:
		return binary
	}
	rest, ok := strings.CutPrefix(name, metadataDir)
	if !ok || len(name) > maxFilePath {
		return false
	}
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\\' || r == '\uFFFD' })
}

// relPath returns the decoded path of r below mount.
func relPath(r *http.Request, mount string) (string, bool) {
	return strings.CutPrefix(r.URL.Path, mount)
}

// parsePath parses p, a decoded path below a repository. The kind of a path
// that names nothing is kindNone.
func parsePath(p string) target {
	switch p {
	case "v1/ping", "v2/ping":
		return target{kind: kindPing}
	case "v1/users/authenticate", "v2/users/authenticate":
		return target{kind: kindAuthenticate}
	case "v1/users/check_credentials", "v2/users/check_credentials":
		return target{kind: kindCredentials}
	case "v1/conans/search", "v2/conans/search":
		return target{kind: kindSearch}
	}
	rest, ok := strings.CutPrefix(p, conansDir)
	seg := strings.SplitN(rest, "/", 5)
	if !ok || len(seg) != 5 {
		return target{}
	}
	t := target{recipe: recipe{name: seg[0], version: seg[1], user: fromPath(seg[2]), channel: fromPath(seg[3])}}
	if !t.valid() {
		return target{}
	}
	t.kind = t.parseBelow(seg[4])
	return t
}

// parseBelow parses what follows a reference.
func (t *target) parseBelow(p string) kind {
	switch p {
	case "latest":
		return kindLatest
	case "revisions":
		return kindRevisions
	case "search":
		return kindSearchInfos
	}
	rest, ok := strings.CutPrefix(p, "revisions/")
	rrev, below, deeper := strings.Cut(rest, "/")
	if !ok || !revisionRule.MatchString(rrev) {
		return kindNone
	}
	t.rrev = rrev
	switch {
	case !deeper:
		return kindRevision
	case below == "search":
		return kindSearchInfos
	case below == "packages":
		return kindPackages
	}
	if k := t.parseFiles(below); k != kindNone {
		return k
	}
	rest, ok = strings.CutPrefix(below, "packages/")
	pkg, below, deeper := strings.Cut(rest, "/")
	if !ok || !packageRule.MatchString(pkg) {
		return kindNone
	}
	t.pkg = pkg
	switch {
	case !deeper:
		return kindPackage
	case below == "latest":
		return kindLatest
	case below == "revisions":
		return kindRevisions
	}
	rest, ok = strings.CutPrefix(below, "revisions/")
	prev, below, deeper := strings.Cut(rest, "/")
	if !ok || !revisionRule.MatchString(prev) {
		return kindNone
	}
	t.prev = prev
	if !deeper {
		return kindRevision
	}
	return t.parseFiles(below)
}

func (t *target) parseFiles(p string) kind {
	if p == "files" {
		return kindFiles
	}
	file, ok := strings.CutPrefix(p, "files/")
	if !ok || !validFile(file, t.pkg != "") {
		return kindNone
	}
	t.file = file
	return kindFile
}

func escapePath(p string) string {
	seg := strings.Split(p, "/")
	for i, s := range seg {
		seg[i] = url.PathEscape(s)
	}
	return strings.Join(seg, "/")
}

const notFoundMessage = "not found: this is a remote for the Conan 2 client, which has no such path"

// writeError answers with msg as text, which the client prints.
func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Del("Content-Length")
	w.Header().Del("ETag")
	w.Header().Set("Cache-Control", "no-store")
	format.WriteTextError(w, status, msg)
}

func methodNotAllowed(w http.ResponseWriter, allow, msg string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, msg)
}

func reading(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead
}

// writeJSON answers GET or HEAD with v. The client refuses any other
// Content-Type than this.
func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", "application/json")
	hdr.Set("X-Content-Type-Options", "nosniff")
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

// refusedMessage is what a client is told of a recipe policy refuses.
func refusedMessage(c coord.Coordinates, res policy.Result) string {
	why := string(res.Verdict)
	if res.Rule != "" {
		why = "rule " + res.Rule
	}
	return c.Name + " " + c.Version + " is refused by stowhouse policy " + why + ": " + res.Reason
}

// revision is one of a recipe or of a binary.
type revision struct {
	id string
	// time is when it was uploaded, zero when it is not known, and stated
	// is that time as a client is told it.
	time   time.Time
	stated string
}

// timeLayouts are how remotes write the time of a revision: conan_server
// as Python does, Artifactory without the colon of the offset.
var timeLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02T15:04:05.999999999"}

func parseTime(s string) time.Time {
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// formatTime writes t so that every Python the client runs on can read it.
func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000-07:00") }

// newestFirst sorts revisions as a remote lists them.
func newestFirst(revs []revision) {
	slices.SortStableFunc(revs, func(a, b revision) int { return cmp.Or(b.time.Compare(a.time), strings.Compare(b.id, a.id)) })
}

type jsonRevision struct {
	Revision string `json:"revision"`
	Time     string `json:"time"`
}

func (r revision) json() jsonRevision {
	return jsonRevision{Revision: r.id, Time: cmp.Or(r.stated, formatTime(cmp.Or(r.time, time.Unix(0, 0))))}
}

func writeRevisions(w http.ResponseWriter, r *http.Request, revs []revision) {
	out := struct {
		Revisions []jsonRevision `json:"revisions"`
	}{Revisions: []jsonRevision{}}
	for _, rev := range revs {
		out.Revisions = append(out.Revisions, rev.json())
	}
	writeJSON(w, r, out)
}

func writeFiles(w http.ResponseWriter, r *http.Request, names []string) {
	out := map[string]struct{}{}
	for _, n := range names {
		out[n] = struct{}{}
	}
	writeJSON(w, r, map[string]any{"files": out})
}

// serveUser answers what a client asks about itself and the server, for
// any kind of repository, and reports whether t is that. The server's
// guard has checked the credentials.
func serveUser(w http.ResponseWriter, r *http.Request, t target) bool {
	if t.kind != kindPing && t.kind != kindAuthenticate && t.kind != kindCredentials {
		return false
	}
	if !reading(r) {
		methodNotAllowed(w, "GET, HEAD", "method not allowed")
		return true
	}
	body := ""
	if t.kind != kindPing {
		id := auth.IdentityFrom(r.Context())
		if id.IsAnonymous() {
			w.Header().Set("WWW-Authenticate", `Basic realm="stowhouse"`)
			writeError(w, http.StatusUnauthorized, "log in with a stowhouse token as the password: conan remote login <remote> <any name> -p <token>")
			return true
		}
		body = id.Name()
		if t.kind == kindAuthenticate {
			// What the client sends as a bearer token from now on: the one
			// it has just shown.
			token, err := auth.Extract(r.Header)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "log in with a stowhouse token as the password")
				return true
			}
			body = token
		}
	}
	hdr := w.Header()
	hdr.Set("X-Conan-Server-Capabilities", "revisions")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body)) //nolint:gosec // Plain text, not to be sniffed: the client's own token or name.
	}
	return true
}
