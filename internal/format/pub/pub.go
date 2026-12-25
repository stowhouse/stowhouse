// Package pub serves repositories of Dart and Flutter packages, as `dart pub`
// and `flutter pub` read them: the hosted pub repository specification,
// version 2 (ADR 0150).
//
// Under /repository/<name>/ every kind of repository answers GET and HEAD of
//
//   - api/packages/<package>: the versions of a package, each with its
//     pubspec, when it was published, and the URL and SHA-256 of its archive.
//   - api/packages/<package>/versions/<version>: one of them. Clients older
//     than Dart 2.8 ask for it.
//   - api/packages/<package>/advisories: the security advisories of a
//     package, in the OSV format.
//   - packages/<package>/versions/<version>.tar.gz: the archive. It is also
//     at api/archives/<package>-<version>.tar.gz, where pub.dev has it.
//
// A hosted repository and a group also answer what `dart pub publish` asks:
// GET api/packages/versions/new, which says where the archive goes, the POST
// of it there, and the GET that the answer to the POST names.
//
// The URL of an archive is absolute, as the client wants it, and is that of
// the repository the client asked. Policy coordinates are
// pub:<package>@<version>.
package pub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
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
const ecosystem = config.FormatPub

const (
	// ContentType is what the documents of the API are served as, and what
	// clients ask for.
	ContentType = "application/vnd.pub.v2+json"
	// ArchiveContentType is what archives are stored and served as.
	ArchiveContentType = "application/octet-stream"

	archiveSuffix = ".tar.gz"

	maxNameLen    = 64
	maxVersionLen = 128
)

// Format is the pub format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatPub }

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
	return errors.New("pub: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatPub)
}

func coords(name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// kind is what a path asks for.
type kind int

const (
	kindNone kind = iota
	kindListing
	kindVersion
	kindAdvisories
	kindArchive
	// The three steps of a publish.
	kindNew
	kindUpload
	kindFinish
)

// The paths of a publish.
const (
	newPath    = "api/packages/versions/new"
	uploadPath = "api/packages/versions/newUpload"
	finishPath = "api/packages/versions/newUploadFinish"
)

// ref is a parsed path.
type ref struct {
	kind    kind
	name    string
	version string
}

func (f ref) coords() coord.Coordinates { return coords(f.name, f.version) }

// listingPath, versionPath, advisoriesPath and archivePath are where a
// repository serves what they name.
func listingPath(name string) string { return "api/packages/" + name }

func versionPath(name, vers string) string {
	return "api/packages/" + name + "/versions/" + vers
}

func advisoriesPath(name string) string { return "api/packages/" + name + "/advisories" }

func archivePath(name, vers string) string {
	return "packages/" + name + "/versions/" + vers + archiveSuffix
}

// archiveName is the name of the archive of a version.
func archiveName(name, vers string) string { return name + "-" + vers + archiveSuffix }

// parsePath parses p, a decoded path below a repository. The kind of a path
// that names nothing is kindNone.
func parsePath(p string) ref {
	switch p {
	case newPath:
		return ref{kind: kindNew}
	case uploadPath:
		return ref{kind: kindUpload}
	case finishPath:
		return ref{kind: kindFinish}
	}
	if len(p) > 512 {
		return ref{}
	}
	seg := strings.Split(p, "/")
	f := ref{}
	switch {
	case len(seg) == 3 && seg[0] == "api" && seg[1] == "packages":
		f = ref{kind: kindListing, name: seg[2]}
	case len(seg) == 4 && seg[0] == "api" && seg[1] == "packages" && seg[3] == "advisories":
		f = ref{kind: kindAdvisories, name: seg[2]}
	case len(seg) == 5 && seg[0] == "api" && seg[1] == "packages" && seg[3] == "versions":
		f = ref{kind: kindVersion, name: seg[2], version: seg[4]}
	case len(seg) == 3 && seg[0] == "api" && seg[1] == "archives":
		// A name has no '-', so the first one ends it.
		file, ok := strings.CutSuffix(seg[2], archiveSuffix)
		name, vers, cut := strings.Cut(file, "-")
		if !ok || !cut {
			return ref{}
		}
		f = ref{kind: kindArchive, name: name, version: vers}
	case len(seg) == 4 && seg[0] == "packages" && seg[2] == "versions":
		vers, ok := strings.CutSuffix(seg[3], archiveSuffix)
		if !ok {
			return ref{}
		}
		f = ref{kind: kindArchive, name: seg[1], version: vers}
	}
	if !validName(f.name) || f.version != "" && !validVersion(f.version) || f.kind >= kindVersion && f.kind <= kindArchive && f.kind != kindAdvisories && f.version == "" {
		return ref{}
	}
	return f
}

// validName reports whether s can be the name of a package: a Dart
// identifier of up to 64 letters, digits and '_'.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// validVersion reports whether s is a version as pub spells it: SemVer 2
// without a leading 'v'.
func validVersion(s string) bool {
	if s == "" || len(s) > maxVersionLen || s[0] < '0' || s[0] > '9' || strings.TrimSpace(s) != s {
		return false
	}
	_, err := version.ParseSemVer(s)
	return err == nil
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// versionDoc is a version of a package as the API describes it.
type versionDoc struct {
	Version       string          `json:"version"`
	Retracted     bool            `json:"retracted,omitempty"`
	ArchiveURL    string          `json:"archive_url"`
	ArchiveSHA256 string          `json:"archive_sha256,omitempty"`
	Pubspec       json.RawMessage `json:"pubspec"`
	Published     string          `json:"published,omitempty"`
}

// listingDoc is the document of a package.
type listingDoc struct {
	Name              string       `json:"name"`
	Latest            *versionDoc  `json:"latest,omitempty"`
	Versions          []versionDoc `json:"versions"`
	IsDiscontinued    bool         `json:"isDiscontinued,omitempty"`
	ReplacedBy        string       `json:"replacedBy,omitempty"`
	AdvisoriesUpdated string       `json:"advisoriesUpdated,omitempty"`
}

// advisoriesDoc is the document of a package's security advisories. Each is
// an OSV record.
type advisoriesDoc struct {
	Advisories        []json.RawMessage `json:"advisories"`
	AdvisoriesUpdated *string           `json:"advisoriesUpdated"`
}

// compareVersions orders versions as pub does: by SemVer, and those that
// differ only in build metadata by that.
func compareVersions(a, b string) int {
	c, err := version.CompareSemVer(a, b)
	if err != nil || c == 0 {
		return strings.Compare(a, b)
	}
	return c
}

// sortVersions puts vs in the order pub.dev lists them in: oldest first.
func sortVersions(vs []versionDoc) {
	slices.SortStableFunc(vs, func(a, b versionDoc) int { return compareVersions(a.Version, b.Version) })
}

// latest returns the version that `latest` names: prefer, if it is in vs,
// otherwise the highest that is no pre-release and not retracted, otherwise
// the highest. vs is sorted and not empty.
func latest(vs []versionDoc, prefer string) *versionDoc {
	best := -1
	for i, v := range vs {
		if v.Version == prefer {
			return &vs[i]
		}
		if sv, err := version.ParseSemVer(v.Version); err == nil && len(sv.Pre) == 0 && !v.Retracted {
			best = i
		}
	}
	if best < 0 {
		best = len(vs) - 1
	}
	return &vs[best]
}

// writeDocument answers a request with v as JSON.
func writeDocument(w http.ResponseWriter, r *http.Request, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, r, append(b, '\n'))
}

// writeJSON answers a request with b, a document of the API. It is
// revalidated each time: what it lists changes with policy.
func writeJSON(w http.ResponseWriter, r *http.Request, b []byte) {
	hdr := w.Header()
	// A 304 must not confirm another dry-run header.
	sum := sha256.Sum256(append(b[:len(b):len(b)], hdr.Get(format.PolicyHeader)...))
	tag := `"` + hex.EncodeToString(sum[:16]) + `"`
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("ETag", tag)
	hdr.Set("X-Content-Type-Options", "nosniff")
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", ContentType)
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) //nolint:gosec // G705: a JSON document, served as one.
	}
}

// errorDoc is the body of an error, as the specification has it. The client
// prints the message.
type errorDoc struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// writeError answers status with msg in the body the client reads.
func writeError(w http.ResponseWriter, status int, msg string) {
	var d errorDoc
	d.Error.Code, d.Error.Message = format.ErrorCode(status), msg
	b, _ := json.Marshal(d)
	hdr := w.Header()
	hdr.Del("Content-Length")
	hdr.Del("ETag")
	hdr.Set("Content-Type", ContentType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

const notFoundMessage = "not found: this repository serves the pub repository API below api/packages/ and archives below packages/"

// refusedMessage is what a client is told of a version policy refuses.
func refusedMessage(c coord.Coordinates, res policy.Result) string {
	why := string(res.Verdict)
	if res.Rule != "" {
		why = "rule " + res.Rule
	}
	return c.Name + " " + c.Version + " is refused by stowhouse policy " + why + ": " + res.Reason
}

// Challenge wraps next, a pub repository behind its guard, so that a request
// without credentials is asked for a token the way the client understands
// (`WWW-Authenticate: Bearer realm="pub", message="..."`): it prints the
// message, which says how to add one. A client that sent Basic credentials
// keeps the challenge it got.
func Challenge(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&challengeWriter{ResponseWriter: w}, r)
	})
}

// challengeMessage is what `dart pub` prints with a 401 or a 403.
const challengeMessage = "This repository needs a stowhouse token. Add one with: dart pub token add <the repository URL>"

type challengeWriter struct {
	http.ResponseWriter
	wrote bool
}

func (c *challengeWriter) WriteHeader(code int) {
	if !c.wrote {
		c.wrote = true
		if code == http.StatusUnauthorized {
			c.Header().Set("WWW-Authenticate", `Bearer realm="pub", message="`+challengeMessage+`"`)
		}
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *challengeWriter) Write(p []byte) (int, error) {
	c.wrote = true
	return c.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the client's writer.
func (c *challengeWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
