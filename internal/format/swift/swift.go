// Package swift serves Swift package registries, as SwiftPM reads them: the
// Swift Package Registry Service specification, version 1 (SE-0292, SE-0321,
// SE-0391; ADR 0149).
//
// Under /repository/<name>/ every kind of repository answers
//
//   - GET <scope>/<name>: the releases of a package.
//   - GET <scope>/<name>/<version>: one of them, with the SHA-256 of its
//     source archive and, if it was signed, the signature.
//   - GET <scope>/<name>/<version>/Package.swift: its manifest, or with
//     ?swift-version=<v> the one for that version of Swift, and in Link
//     headers which of those there are.
//   - GET <scope>/<name>/<version>.zip: the source archive.
//   - GET identifiers?url=<url>: the packages whose metadata names that
//     source repository.
//   - POST login: whether the credentials sent are good.
//
// A hosted repository and a group also take PUT <scope>/<name>/<version>,
// what `swift package-registry publish` sends.
//
// Scopes and names are compared without case and kept in lowercase. Policy
// coordinates are swift:<scope>.<name>@<version>. Errors are problem
// details (RFC 7807), and every answer has Content-Version: 1.
package swift

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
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
const ecosystem = config.FormatSwift

const (
	// The media types of the API's first version, which clients name in
	// Accept.
	acceptPrefix = "application/vnd.swift.registry.v"
	// AcceptJSON is asked for a document.
	AcceptJSON = acceptPrefix + "1+json"
	// AcceptZip is asked for a source archive.
	AcceptZip = acceptPrefix + "1+zip"
	// AcceptSwift is asked for a manifest.
	AcceptSwift = acceptPrefix + "1+swift"

	// What the answers are served as.
	jsonContentType = "application/json"
	// ZipContentType is what a source archive is served as.
	ZipContentType     = "application/zip"
	swiftContentType   = "text/x-swift"
	problemContentType = "application/problem+json"

	// SignatureFormat is the one signature format there is (SE-0391).
	SignatureFormat = "cms-1.0.0"

	hdrVersion         = "Content-Version"
	hdrSignature       = "X-Swift-Package-Signature"
	hdrSignatureFormat = "X-Swift-Package-Signature-Format"

	archiveSuffix = ".zip"
	manifestName  = "Package.swift"

	maxScopeLen   = 39
	maxNameLen    = 100
	maxVersionLen = 128
	// maxURLLen bounds the URL of a source repository.
	maxURLLen = 2048
)

// Format registers Swift package registries with the server.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatSwift }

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
	return errors.New("swift: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatSwift)
}

func coords(id, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: id, Version: vers}
}

// kind is what a path asks for.
type kind int

const (
	kindNone kind = iota
	kindListing
	kindVersion
	kindManifest
	kindArchive
	kindIdentifiers
	kindLogin
)

// ref is a parsed path. scope and name are in lowercase.
type ref struct {
	kind        kind
	scope, name string
	version     string
}

// id is the package's identifier, "<scope>.<name>".
func (f ref) id() string { return f.scope + "." + f.name }

func (f ref) coords() coord.Coordinates { return coords(f.id(), f.version) }

// Where a repository serves what the functions name.
func listingPath(scope, name string) string { return scope + "/" + name }

func versionPath(scope, name, vers string) string { return scope + "/" + name + "/" + vers }

func archivePath(scope, name, vers string) string {
	return scope + "/" + name + "/" + vers + archiveSuffix
}

func manifestPath(scope, name, vers string) string {
	return scope + "/" + name + "/" + vers + "/" + manifestName
}

func (f ref) listingPath() string  { return listingPath(f.scope, f.name) }
func (f ref) versionPath() string  { return versionPath(f.scope, f.name, f.version) }
func (f ref) archivePath() string  { return archivePath(f.scope, f.name, f.version) }
func (f ref) manifestPath() string { return manifestPath(f.scope, f.name, f.version) }

// archiveName is the name a source archive is downloaded under.
func (f ref) archiveName() string { return f.name + "-" + f.version + archiveSuffix }

// parsePath parses p, a decoded path below a repository. The kind of a path
// that names nothing is kindNone. A listing and a version may end in
// ".json", as the specification allows.
func parsePath(p string) ref {
	switch p {
	case "identifiers":
		return ref{kind: kindIdentifiers}
	case "login":
		return ref{kind: kindLogin}
	}
	if len(p) > 512 {
		return ref{}
	}
	seg := strings.Split(p, "/")
	if len(seg) < 2 || len(seg) > 4 {
		return ref{}
	}
	f := ref{kind: kindListing, scope: strings.ToLower(seg[0]), name: strings.ToLower(seg[1])}
	switch {
	case len(seg) == 2:
		f.name = strings.TrimSuffix(f.name, ".json")
	case len(seg) == 3:
		if v, ok := strings.CutSuffix(seg[2], archiveSuffix); ok {
			f.kind, f.version = kindArchive, v
		} else {
			f.kind, f.version = kindVersion, strings.TrimSuffix(seg[2], ".json")
		}
	case seg[3] == manifestName:
		f.kind, f.version = kindManifest, seg[2]
	default:
		return ref{}
	}
	if !validScope(f.scope) || !validName(f.name) || f.kind != kindListing && !validVersion(f.version) {
		return ref{}
	}
	return f
}

// validScope reports whether s can be a scope: up to 39 letters and digits,
// with single hyphens between them.
func validScope(s string) bool { return validPart(s, maxScopeLen, false) }

// validName reports whether s can be the name of a package: up to 100
// letters and digits, with single hyphens or underscores between them.
func validName(s string) bool { return validPart(s, maxNameLen, true) }

func validPart(s string, limit int, underscore bool) bool {
	if s == "" || len(s) > limit {
		return false
	}
	sep := true // A separator may not come first, last, or after another.
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			sep = false
		case (c == '-' || underscore && c == '_') && !sep:
			sep = true
		default:
			return false
		}
	}
	return !sep
}

// validVersion reports whether s is a version this package can keep: SemVer
// 2 without a leading 'v'. One that ends in ".zip" or ".json" is none: its
// path would be that of another version's archive or document.
func validVersion(s string) bool {
	if s == "" || len(s) > maxVersionLen || s[0] < '0' || s[0] > '9' || strings.TrimSpace(s) != s ||
		strings.HasSuffix(s, archiveSuffix) || strings.HasSuffix(s, ".json") {
		return false
	}
	_, err := version.ParseSemVer(s)
	return err == nil
}

// splitID splits "<scope>.<name>" and puts both in lowercase.
func splitID(id string) (scope, name string, ok bool) {
	scope, name, ok = strings.Cut(strings.ToLower(id), ".")
	return scope, name, ok && validScope(scope) && validName(name)
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// negotiate reads the Accept header of a request for a document of the
// kind ext ("json", "zip" or "swift"). status is 0 when the request can be
// answered: it names the first version of the API with that kind, or names
// no version of it at all, as a browser or curl does. A version that is no
// number is a 400, and another number, or only other kinds, a 415.
func negotiate(r *http.Request, ext string) (status int, msg string) {
	var other string
	named := false
	for _, v := range r.Header.Values("Accept") {
		for part := range strings.SplitSeq(v, ",") {
			mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil {
				continue
			}
			rest, ok := strings.CutPrefix(mt, acceptPrefix)
			if !ok {
				if mt == "*/*" || mt == "application/*" || mt == "application/json" && ext == "json" {
					return 0, ""
				}
				continue
			}
			named = true
			vers, kind, _ := strings.Cut(rest, "+")
			n, err := strconv.ParseUint(vers, 10, 32)
			switch {
			case err != nil || n == 0:
				return http.StatusBadRequest, "the Accept header names no version of the registry API: " + clip(mt)
			case n != 1:
				other = "this registry serves version 1 of the registry API, not version " + vers
			case kind == ext || kind == "":
				return 0, ""
			default:
				other = "this is served as " + acceptPrefix + "1+" + ext + ", not as " + clip(mt)
			}
		}
	}
	if named {
		return http.StatusUnsupportedMediaType, other
	}
	return 0, ""
}

func clip(s string) string {
	if len(s) > 100 {
		return s[:100]
	}
	return s
}

// problem is the body of an error: problem details (RFC 7807).
type problem struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// writeError answers status with msg as problem details, which the client
// prints.
func writeError(w http.ResponseWriter, status int, msg string) {
	b, _ := json.Marshal(problem{Status: status, Title: http.StatusText(status), Detail: msg})
	hdr := w.Header()
	hdr.Del("Content-Length")
	hdr.Del("ETag")
	hdr.Del("Link")
	hdr.Set("Content-Type", problemContentType)
	hdr.Set("Content-Language", "en")
	hdr.Set(hdrVersion, "1")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// writeDocument answers a request with v as JSON. It is revalidated each
// time: what it lists changes with policy.
func writeDocument(w http.ResponseWriter, r *http.Request, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeBody(w, r, jsonContentType, append(b, '\n'))
}

// writeBody answers a request with b, a document or a manifest.
func writeBody(w http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	hdr := w.Header()
	// A 304 must not confirm another dry-run header or other links.
	sum := sha256.Sum256(slices.Concat(b, []byte(hdr.Get(format.PolicyHeader)), []byte(strings.Join(hdr.Values("Link"), ","))))
	tag := `"` + hex.EncodeToString(sum[:16]) + `"`
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("ETag", tag)
	hdr.Set(hdrVersion, "1")
	hdr.Set("X-Content-Type-Options", "nosniff")
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) //nolint:gosec // G705: JSON, or a manifest served as text/x-swift, never HTML.
	}
}

const notFoundMessage = "not found: this repository serves the Swift package registry API, <scope>/<name> and below"

// refusedMessage is what a client is told of a version policy refuses.
func refusedMessage(c coord.Coordinates, res policy.Result) string {
	why := string(res.Verdict)
	if res.Rule != "" {
		why = "rule " + res.Rule
	}
	return c.Name + " " + c.Version + " is refused by stowhouse policy " + why + ": " + res.Reason
}

// releasesDoc is the answer to a request for the releases of a package.
type releasesDoc struct {
	Releases map[string]releaseDoc `json:"releases"`
}

// releaseDoc is one of them. A release with a problem is not available.
type releaseDoc struct {
	URL     string          `json:"url,omitempty"`
	Problem json.RawMessage `json:"problem,omitempty"`
}

// versionDoc is the answer to a request for a release.
type versionDoc struct {
	ID          string          `json:"id"`
	Version     string          `json:"version"`
	Resources   []resourceDoc   `json:"resources"`
	Metadata    json.RawMessage `json:"metadata"`
	PublishedAt string          `json:"publishedAt,omitempty"`
}

// resourceDoc is a file of a release. There is one kind: the source
// archive.
type resourceDoc struct {
	Name     string      `json:"name"`
	Type     string      `json:"type"`
	Checksum string      `json:"checksum"`
	Signing  *signingDoc `json:"signing,omitempty"`
}

// signingDoc is the signature of a source archive (SE-0391).
type signingDoc struct {
	Signature string `json:"signatureBase64Encoded"`
	Format    string `json:"signatureFormat"`
}

const resourceName = "source-archive"

// identifiersDoc is the answer to a lookup by the URL of a source
// repository.
type identifiersDoc struct {
	Identifiers []string `json:"identifiers"`
}

// compareVersions orders versions by SemVer, and those that differ only in
// build metadata by that.
func compareVersions(a, b string) int {
	c, err := version.CompareSemVer(a, b)
	if err != nil || c == 0 {
		return strings.Compare(a, b)
	}
	return c
}

// latestOf returns the version that rel="latest-version" names: the
// highest that is no pre-release, otherwise the highest. vs is not empty.
func latestOf(vs []string) string {
	vs = slices.Clone(vs)
	slices.SortFunc(vs, compareVersions)
	for i := len(vs) - 1; i >= 0; i-- {
		if sv, err := version.ParseSemVer(vs[i]); err == nil && len(sv.Pre) == 0 {
			return vs[i]
		}
	}
	return vs[len(vs)-1]
}

// link is one value of a Link header.
func link(target, rel string, params ...string) string {
	var b strings.Builder
	b.WriteString("<" + target + `>; rel="` + rel + `"`)
	for i := 0; i+1 < len(params); i += 2 {
		b.WriteString("; " + params[i] + `="` + params[i+1] + `"`)
	}
	return b.String()
}

// linkable reports whether u, a URL from a package's metadata, can stand in
// a Link header: an http or https URL without what would end the header's
// value early.
func linkable(u string) bool {
	if u == "" || len(u) > maxURLLen || strings.ContainsAny(u, "<>\"\\ \t\r\n") {
		return false
	}
	for i := 0; i < len(u); i++ {
		if u[i] < 0x21 || u[i] > 0x7e {
			return false
		}
	}
	p, err := url.Parse(u)
	return err == nil && (p.Scheme == "https" || p.Scheme == "http") && p.Host != ""
}

// setLinks sets the Link header of a listing or a release: the latest
// release, the releases beside this one, and the source repositories the
// metadata names, the first as the canonical one.
func setLinks(hdr http.Header, base string, f ref, versions []string, repositories []string) {
	var links []string
	if len(versions) > 0 {
		links = append(links, link(base+"/"+versionPath(f.scope, f.name, latestOf(versions)), "latest-version"))
	}
	if f.version != "" {
		vs := slices.Clone(versions)
		slices.SortFunc(vs, compareVersions)
		if i := slices.Index(vs, f.version); i >= 0 {
			if i+1 < len(vs) {
				links = append(links, link(base+"/"+versionPath(f.scope, f.name, vs[i+1]), "successor-version"))
			}
			if i > 0 {
				links = append(links, link(base+"/"+versionPath(f.scope, f.name, vs[i-1]), "predecessor-version"))
			}
		}
	}
	rel := "canonical"
	for _, u := range repositories {
		if linkable(u) {
			links = append(links, link(u, rel))
			rel = "alternate"
		}
	}
	if len(links) > 0 {
		hdr.Set("Link", strings.Join(links, ", "))
	}
}

// normalURL is the URL of a source repository in the form two spellings of
// it are compared in: without scheme, user, a trailing ".git" or '/', and
// in lowercase. "git@host:path" is "host/path".
func normalURL(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	if _, rest, ok := strings.Cut(u, "://"); ok {
		u = rest
	} else if host, path, ok := strings.Cut(u, ":"); ok && !strings.Contains(host, "/") {
		u = host + "/" + path
	}
	if i := strings.IndexByte(u, '@'); i >= 0 && !strings.Contains(u[:i], "/") {
		u = u[i+1:]
	}
	u, _, _ = strings.Cut(u, "?")
	u, _, _ = strings.Cut(u, "#")
	u = strings.TrimRight(u, "/")
	return strings.TrimRight(strings.TrimSuffix(u, ".git"), "/")
}

// Problems wraps next, a Swift registry behind its guard, so that an error
// the guard answers in its own words (a 401, a 403, a 429) is problem
// details too, with Content-Version, as the specification wants every
// answer and as SwiftPM prints them.
func Problems(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pw := &problemWriter{ResponseWriter: w}
		defer pw.finish()
		next.ServeHTTP(pw, r)
	})
}

// maxGuardError bounds the error of a guard that is read to be written
// again.
const maxGuardError = 4096

type problemWriter struct {
	http.ResponseWriter
	// status is that of an error being held back, 0 for none.
	status int
	wrote  bool
	body   []byte
}

func (p *problemWriter) WriteHeader(code int) {
	if p.wrote {
		return
	}
	p.wrote = true
	if code >= http.StatusBadRequest && !strings.HasPrefix(p.Header().Get("Content-Type"), problemContentType) {
		p.status = code
		return
	}
	p.ResponseWriter.WriteHeader(code)
}

func (p *problemWriter) Write(b []byte) (int, error) {
	if !p.wrote {
		p.WriteHeader(http.StatusOK)
	}
	if p.status == 0 {
		return p.ResponseWriter.Write(b)
	}
	if room := maxGuardError - len(p.body); room > 0 {
		p.body = append(p.body, b[:min(room, len(b))]...)
	}
	return len(b), nil
}

// finish writes the error that was held back.
func (p *problemWriter) finish() {
	if p.status == 0 {
		return
	}
	msg := strings.TrimSpace(string(p.body))
	if msg == "" {
		msg = http.StatusText(p.status)
	}
	status := p.status
	p.status = 0
	writeError(p.ResponseWriter, status, msg)
}

// Unwrap lets http.ResponseController reach the client's writer.
func (p *problemWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }
