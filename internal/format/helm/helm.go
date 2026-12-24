// Package helm serves classic Helm chart repositories (ADR 0067): an
// index.yaml that lists every chart, and one .tgz archive per version.
// Charts kept in an OCI registry are the oci format's.
//
// Under /repository/<name>/ every kind of repository answers
//
//   - GET or HEAD index.yaml: the charts and versions policy allows. It is
//     generated, never passed through, and written as JSON, which is YAML
//     that every client reads and Helm reads much faster.
//   - GET or HEAD charts/<chart>/<chart>-<version>.tgz: a chart archive.
//   - GET or HEAD charts/<chart>/<chart>-<version>.tgz.prov: its
//     provenance file, which `helm pull --verify` checks.
//
// The index names archives by that path, relative to the repository's own
// URL, which Helm, Argo CD and Flux resolve against it. It therefore
// depends on no Host header, is the same in every member of a group, and
// never sends a client to the upstream's file host.
//
// Policy coordinates are helm:<chart>@<version>, the version as the index
// spells it: strict SemVer 2 with an optional leading 'v'.
package helm

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// IntegrityRule is the rule name on the audit event of a chart refused
// because its SHA-256 is not the digest its index entry states.
const IntegrityRule = config.RuleHelmDigest

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatHelm

const (
	indexFile = "index.yaml"
	chartsDir = "charts/"
	// ProvSuffix ends the path of a provenance file.
	ProvSuffix = ".prov"

	indexContentType = "application/yaml"
	// ContentType is what a chart archive is stored and served as.
	ContentType = "application/gzip"
	// ProvContentType is what a provenance file is stored and served as.
	ProvContentType = "text/plain; charset=utf-8"

	// maxProvBytes bounds a provenance file: a Chart.yaml, one digest and
	// a PGP signature.
	maxProvBytes = 1 << 20

	maxNameLen    = 250
	maxVersionLen = 256
)

// immutableCaching is the Cache-Control of a chart whose bytes its index
// entry's digest fixes. It is not "public": responses to authenticated
// requests stay out of shared caches.
const immutableCaching = "max-age=31536000, immutable"

// errMalformed is wrapped by errors for an index.yaml that cannot be read.
var errMalformed = errors.New("helm: malformed index.yaml")

// Format is the helm format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatHelm }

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

func coords(name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// validName reports whether s can name a chart: letters, digits, '.', '_'
// and '-', as Helm requires, starting with neither '.' nor '-', so that it
// is a safe path segment and never read as a command's option.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen || s[0] == '.' || s[0] == '-' {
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

// parseVersion parses a chart version: SemVer 2.0.0, with an optional
// leading 'v'. version.ParseSemVer also takes surrounding space and a
// leading '=', which no chart version has.
func parseVersion(s string) (version.SemVer, bool) {
	if s == "" || len(s) > maxVersionLen || s[0] == '=' || strings.ContainsAny(s, " \t\r\n\v\f\u0085\u00a0") {
		return version.SemVer{}, false
	}
	v, err := version.ParseSemVer(s)
	return v, err == nil
}

// precedenceKey is the same for two versions Helm takes for one: it orders
// versions by SemVer precedence, which ignores build metadata, and ignores
// the leading 'v'.
func precedenceKey(v version.SemVer) string {
	v.Build = nil
	return v.String()
}

// chartPath is where version vers of chart name is stored and served.
func chartPath(name, vers string) string {
	return chartsDir + name + "/" + chartFile(name, vers)
}

func chartFile(name, vers string) string { return name + "-" + vers + ".tgz" }

// chartRef is what a chart path names.
type chartRef struct {
	name, version string
	// prov marks the provenance file of the chart.
	prov bool
}

func (c chartRef) path() string {
	if c.prov {
		return chartPath(c.name, c.version) + ProvSuffix
	}
	return chartPath(c.name, c.version)
}

func (c chartRef) contentType() string {
	if c.prov {
		return ProvContentType
	}
	return ContentType
}

// parseChartPath parses p, a path below the repository, as chartPath
// writes it. The directory gives the chart's name, so a name or a version
// that itself holds "-1.0.0" is never split in the wrong place.
func parseChartPath(p string) (chartRef, bool) {
	rest, ok := strings.CutPrefix(p, chartsDir)
	if !ok {
		return chartRef{}, false
	}
	name, file, ok := strings.Cut(rest, "/")
	if !ok || !validName(name) {
		return chartRef{}, false
	}
	file, prov := strings.CutSuffix(file, ProvSuffix)
	file, ok = strings.CutPrefix(file, name+"-")
	if !ok {
		return chartRef{}, false
	}
	vers, ok := strings.CutSuffix(file, ".tgz")
	if _, valid := parseVersion(vers); !ok || !valid {
		return chartRef{}, false
	}
	return chartRef{name: name, version: vers, prov: prov}, true
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps a file of version vers of chart name. Bundle
// import and replication check a record's files with it.
func HostedFilePath(name, vers, path string) bool {
	c, ok := parseChartPath(path)
	return ok && c.name == name && c.version == vers
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// contextPath is the path clients reach repository repo at, which a
// writable repository's index states: helm cm-push needs it to find the
// ChartMuseum API below a path.
func contextPath(baseURL, repo string) string {
	p := ""
	if u, err := url.Parse(baseURL); err == nil {
		p = strings.TrimSuffix(u.EscapedPath(), "/")
	}
	return p + strings.TrimSuffix(format.MountPath(repo), "/")
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

func refusedMessage(c chartRef, res policy.Result) string {
	return "chart " + c.name + " " + c.version + " is refused by stowhouse policy rule " + refusalText(res)
}

// slot keeps the value of the last key it was asked for. A load holds the
// slot, so requests for one key share it; a failed load is not kept.
type slot[T any] struct {
	mu  sync.Mutex
	key string
	v   T
}

func (s *slot[T]) get(key string, load func() (T, error)) (T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key == key {
		return s.v, nil
	}
	v, err := load()
	if err != nil {
		var zero T
		return zero, err
	}
	s.key, s.v = key, v
	return v, nil
}
