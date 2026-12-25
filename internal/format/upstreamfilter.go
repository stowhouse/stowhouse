package format

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// UpstreamFilter is a proxy repository's upstream.include and
// upstream.exclude (ADR 0064): which packages it serves at all. Handlers
// ask it with the decoded package name of a request, the name token paths
// and group.exclusive match, before they look at the cache or the
// upstream. It is not policy: it needs no facts about a version, and
// dry-run does not soften it. The zero value refuses nothing.
type UpstreamFilter struct {
	format           string
	include, exclude []string
}

// NewUpstreamFilter returns the filter of repo.
func NewUpstreamFilter(repo config.Repository) UpstreamFilter {
	return UpstreamFilter{format: repo.Format, include: repo.Upstream.Include, exclude: repo.Upstream.Exclude}
}

// MatchPackage reports whether pattern (config.MatchPathPattern syntax)
// matches name, a package name of a repository of format, in the form the
// format compares names in: PyPI and crate names normalized, npm,
// terraform and composer names
// and NuGet package ids in lowercase, other names as they are.
func MatchPackage(format, pattern, name string) bool {
	if format == config.FormatNPM || format == config.FormatTerraform || format == config.FormatComposer {
		pattern = strings.ToLower(pattern)
	}
	return config.MatchPathPattern(pattern, NormalizePackage(format, name))
}

// NormalizePackage returns name, a package name of a repository of format,
// in the form MatchPackage compares names in.
func NormalizePackage(format, name string) string {
	switch format {
	case config.FormatPyPI:
		return osv.NormalizeName(osv.EcosystemPyPI, name)
	case config.FormatCargo:
		return osv.NormalizeName(osv.EcosystemCratesIO, name)
	case config.FormatNPM, config.FormatTerraform, config.FormatComposer, config.FormatNuGet, config.FormatSwift:
		return strings.ToLower(name)
	}
	return name
}

// Refusal reports whether the filter keeps a package out, and why. names
// are the names of the one package: usually one, two where an upstream
// knows it by two (Docker Hub's "alpine" and "library/alpine"). An
// exclude pattern that matches any of them refuses it, also when it does
// so only with letter case ignored: a host that ignores case (GitHub, for
// Go modules) would otherwise serve the excluded package under another
// spelling. An include pattern must match one of them exactly.
func (f UpstreamFilter) Refusal(names ...string) (reason string, refused bool) {
	matches := func(pattern string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return MatchPackage(f.format, pattern, n) })
	}
	for _, p := range f.exclude {
		if matches(p) || slices.ContainsFunc(names, func(n string) bool {
			return MatchPackage(f.format, strings.ToLower(p), strings.ToLower(n))
		}) {
			return fmt.Sprintf("%s matches upstream.exclude %q", names[0], p), true
		}
	}
	if len(f.include) > 0 && !slices.ContainsFunc(f.include, matches) {
		return names[0] + " matches no upstream.include pattern", true
	}
	return "", false
}

// RefuseUpstream applies f to a request for the package at coordinates c
// of proxy repository repo, known by names (default c.Name). A refusal is
// audited as a denial by config.RuleUpstreamPatterns, as other refusals
// are, and returned as the message of the 403 the caller answers.
func (d Deps) RefuseUpstream(r *http.Request, repo string, f UpstreamFilter, c coord.Coordinates, names ...string) (msg string, refused bool) {
	if len(names) == 0 {
		names = []string{c.Name}
	}
	reason, refused := f.Refusal(names...)
	if !refused {
		return "", false
	}
	res := policy.Result{Coordinates: c, Verdict: policy.Deny, Rule: config.RuleUpstreamPatterns, Reason: reason}
	inquiry.From(r.Context()).Conclude(repo, false, res)
	if err := d.Audit.Decision(r.Context(), AuditRequest(r, repo, d.TrustedProxies), res); err != nil && d.Logger != nil {
		d.Logger.ErrorContext(r.Context(), "audit decision", "repo", repo, "coords", c.String(), "err", err)
	}
	return c.Name + " is refused by this repository's upstream patterns: " + reason, true
}
