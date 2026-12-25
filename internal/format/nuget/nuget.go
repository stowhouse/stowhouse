// Package nuget serves .NET packages over the NuGet v3 API (ADR 0073).
//
// Under /repository/<name>/ every kind of repository answers
//
//   - GET index.json: the service index, which names everything below. It
//     is the URL a client is configured with.
//   - GET v3/registration/<id>/index.json: a package's metadata, every
//     version policy allows, in pages of 64 that are always inlined.
//   - GET v3/registration/<id>/<version>.json: one version's.
//   - GET v3/flatcontainer/<id>/index.json: the versions alone, which is
//     what a restore resolves against.
//   - GET v3/flatcontainer/<id>/<version>/<id>.<version>.nupkg: a package.
//   - GET v3/flatcontainer/<id>/<version>/<id>.nuspec: its manifest.
//   - GET v3/search?q=: package search.
//
// A proxy whose upstream has vulnerability data for `dotnet restore`'s
// audit passes it on below v3/vulnerabilities/. A hosted repository takes
// `dotnet nuget push` and `delete` at api/v2/package.
//
// A package id has no case and a version several spellings ("1.0" is
// "1.0.0.0"). Paths are read in any of them; storage, policy coordinates
// (nuget:<id>@<version>), claims and token paths have the id in lowercase
// and the version in one canonical form (version.NuGet.String).
package nuget

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// IntegrityRule is the rule name on the audit event of a package refused
// because it is not the bytes, or not the package, its feed says it is.
const IntegrityRule = config.RuleNuGetIntegrity

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatNuGet

const (
	serviceIndexPath   = "index.json"
	registrationDir    = "v3/registration/"
	flatDir            = "v3/flatcontainer/"
	searchPath         = "v3/search"
	vulnerabilitiesDir = "v3/vulnerabilities/"
	publishPath        = "api/v2/package"
	// symbolPublishPath takes symbol packages (ADR 0154).
	symbolPublishPath = "api/v2/symbolpackage"

	jsonContentType = "application/json; charset=utf-8"
	// ContentType is what a package is stored and served as.
	ContentType       = "application/octet-stream"
	nuspecContentType = "application/xml; charset=utf-8"

	// maxIDLen is NuGet's limit on a package id.
	maxIDLen = 100
	// maxVersionLen bounds a version as written; nuget.org allows 64.
	maxVersionLen = 256
)

// immutableCaching is the Cache-Control of a package whose bytes its
// packageHash fixes. It is not "public": responses to authenticated
// requests stay out of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// errMalformed is wrapped by errors for an upstream document that is not
// what the protocol says it is.
var errMalformed = errors.New("nuget: malformed upstream document")

// Format is the nuget format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatNuGet }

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

func wrongFormat(repo config.Repository) error {
	return errors.New("nuget: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatNuGet)
}

func coords(id, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: id, Version: vers}
}

// NormalizeID returns the form a package id is stored and compared in.
func NormalizeID(id string) string { return strings.ToLower(id) }

// NormalizeVersion returns the canonical form of a version, which is its
// key wherever stowhouse stores one, or s as given when it is not a NuGet
// version.
func NormalizeVersion(s string) string {
	if v, ok := parseVersion(s); ok {
		return v.String()
	}
	return s
}

// validID reports whether s can be a package id: letters, digits and '_'
// in runs joined by single '.' or '-', as NuGet's own check has it. NuGet
// takes letters and digits of any script; only ASCII ones are accepted
// here, because lowercasing others depends on who does it, and one name
// must not mean two packages.
func validID(s string) bool {
	if s == "" || len(s) > maxIDLen {
		return false
	}
	sep := true // no word character since the start or the last separator
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
			sep = false
		case (c == '.' || c == '-') && !sep:
			sep = true
		default:
			return false
		}
	}
	return !sep
}

// parseVersion parses a version as metadata or a path writes it.
func parseVersion(s string) (version.NuGet, bool) {
	if s == "" || len(s) > maxVersionLen || strings.TrimSpace(s) != s {
		return version.NuGet{}, false
	}
	v, err := version.ParseNuGet(s)
	return v, err == nil
}

func packageFile(id, vers string) string { return id + "." + vers + ".nupkg" }

// HostedPackagePath is where version vers of package id is stored and
// served, both as stored.
func HostedPackagePath(id, vers string) string {
	return flatDir + id + "/" + vers + "/" + packageFile(id, vers)
}

func symbolFile(id, vers string) string { return id + "." + vers + ".snupkg" }

// HostedSymbolsPath is where the symbol package of version vers of package
// id is stored and served, both as stored (ADR 0154).
func HostedSymbolsPath(id, vers string) string {
	return flatDir + id + "/" + vers + "/" + symbolFile(id, vers)
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps version vers of package id, or its symbol
// package. Bundle import and replication check a record's files with it.
func HostedFilePath(id, vers, path string) bool {
	return validID(id) && NormalizeID(id) == id && NormalizeVersion(vers) == vers &&
		(path == HostedPackagePath(id, vers) || path == HostedSymbolsPath(id, vers))
}

type routeKind int

const (
	routeNone routeKind = iota
	routeService
	routeRegistration // a package's registration index
	routeLeaf         // one version's registration
	routeVersions     // the flat container's version list
	routePackage      // a .nupkg
	routeNuspec
	routeSearch
	routeVulnerabilities // the index, or with file set one page of it
	routePublish         // api/v2/package, with an id and version to unlist
	routeSymbolPublish   // api/v2/symbolpackage
	routeSymbols         // a .snupkg
)

// route is what a request path names: id in lowercase and version in its
// canonical form.
type route struct {
	kind        routeKind
	id, version string
	// file is the vulnerability page.
	file string
}

func (rt route) coords() coord.Coordinates { return coords(rt.id, rt.version) }

// parseRoute parses p, a decoded path below the repository.
func parseRoute(p string) route {
	switch p {
	case serviceIndexPath, "v3/" + serviceIndexPath:
		return route{kind: routeService}
	case searchPath:
		return route{kind: routeSearch}
	case publishPath, publishPath + "/":
		return route{kind: routePublish}
	case symbolPublishPath, symbolPublishPath + "/":
		return route{kind: routeSymbolPublish}
	case vulnerabilitiesDir + "index.json":
		return route{kind: routeVulnerabilities}
	}
	if rest, ok := strings.CutPrefix(p, vulnerabilitiesDir); ok {
		return route{kind: routeVulnerabilities, file: rest}
	}
	if rest, ok := strings.CutPrefix(p, publishPath+"/"); ok {
		return versionRoute(routePublish, strings.Split(rest, "/"))
	}
	if rest, ok := strings.CutPrefix(p, registrationDir); ok {
		segs := strings.Split(rest, "/")
		if len(segs) != 2 {
			return route{}
		}
		if segs[1] == "index.json" {
			return idRoute(routeRegistration, segs[0])
		}
		vers, ok := strings.CutSuffix(segs[1], ".json")
		if !ok {
			return route{}
		}
		return versionRoute(routeLeaf, []string{segs[0], vers})
	}
	if rest, ok := strings.CutPrefix(p, flatDir); ok {
		segs := strings.Split(rest, "/")
		switch {
		case len(segs) == 2 && segs[1] == "index.json":
			return idRoute(routeVersions, segs[0])
		case len(segs) != 3:
			return route{}
		case strings.EqualFold(segs[2], segs[0]+".nuspec"):
			return versionRoute(routeNuspec, segs[:2])
		case strings.EqualFold(segs[2], packageFile(segs[0], segs[1])):
			return versionRoute(routePackage, segs[:2])
		case strings.EqualFold(segs[2], symbolFile(segs[0], segs[1])):
			return versionRoute(routeSymbols, segs[:2])
		}
	}
	return route{}
}

func idRoute(kind routeKind, id string) route {
	if !validID(id) {
		return route{}
	}
	return route{kind: kind, id: NormalizeID(id)}
}

func versionRoute(kind routeKind, segs []string) route {
	if len(segs) != 2 {
		return route{}
	}
	rt := idRoute(kind, segs[0])
	v, ok := parseVersion(segs[1])
	if rt.kind == routeNone || !ok {
		return route{}
	}
	rt.version = v.String()
	return rt
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// warningHeader is what NuGet clients print as a warning, on success and
// failure alike. They do not show the body of an error.
const warningHeader = "X-NuGet-Warning"

// maxWarning bounds the header.
const maxWarning = 1024

// writeError answers an error as text and in the header a NuGet client
// shows, so that the reason of a refusal reaches the person restoring.
func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set(warningHeader, headerText(msg))
	format.WriteTextError(w, status, msg)
}

// headerText is s as a header value: printable ASCII on one line, cut at
// maxWarning.
func headerText(s string) string {
	if len(s) > maxWarning {
		s = s[:maxWarning-3] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, strings.ReplaceAll(s, "\n", " "))
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

func refusedMessage(c coord.Coordinates, res policy.Result) string {
	return c.Name + " " + c.Version + " is refused by stowhouse policy rule " + refusalText(res)
}

// maxRefusalExamples is how many refused versions the answer for a package
// without any other names.
const maxRefusalExamples = 3

// allRefusedMessage is the 403 body for a package whose every version is
// refused.
func allRefusedMessage(id string, versions []*release, refused map[string]policy.Result) string {
	var b strings.Builder
	b.WriteString("every version of " + id + " is refused by stowhouse policy")
	n := 0
	// The newest first: they are what a client was after.
	for i := len(versions) - 1; i >= 0 && n < maxRefusalExamples; i-- {
		if res, ok := refused[versions[i].key]; ok {
			b.WriteString("; " + versions[i].key + ": " + refusalText(res))
			n++
		}
	}
	return b.String()
}

// APIKeyHeader carries the key of `dotnet nuget push --api-key`.
const APIKeyHeader = "X-NuGet-ApiKey" //nolint:gosec // A header name, not a credential.

// APIKey returns next with the key of a push or an unlist taken for the
// request's stowhouse token: it becomes the bearer credential when the
// request has no other, or when it is a stowhouse token or a workload's
// JWT. Many scripts pass some key beside the credentials of nuget.config
// ("az" is Azure Artifacts' advice), which is then ignored. Reads never
// carry the header, the read of the service index before a push included.
func APIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get(APIKeyHeader))
		if key == "" || r.Method == http.MethodGet || r.Method == http.MethodHead ||
			r.Header.Get("Authorization") != "" && !strings.HasPrefix(key, auth.TokenPrefix) && !strings.HasPrefix(key, auth.RunTokenPrefix) && !oidc.LooksLikeJWT(key) {
			next.ServeHTTP(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.Header.Set("Authorization", "Bearer "+key)
		r2.Header.Del(APIKeyHeader)
		next.ServeHTTP(w, r2)
	})
}

// joinURL appends escaped path segments to base, which ends in '/'.
func joinURL(base string, segs ...string) string {
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return base + strings.Join(segs, "/")
}
