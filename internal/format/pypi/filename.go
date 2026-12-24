package pypi

import (
	"strings"

	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/version"
)

// sdistExtensions are the source-distribution archive suffixes PyPI has
// accepted over time, matched case-insensitively. Current uploads are
// ".tar.gz" only (PEP 625); the rest still appear on old releases.
var sdistExtensions = []string{
	".tar.lzma", ".tar.bz2", ".tar.gz", ".tar.xz", ".tar.lz", ".tar.z",
	".tbz", ".tgz", ".txz", ".tlz", ".zip", ".tar",
}

// normalize is PEP 503 project name normalisation.
func normalize(name string) string { return osv.NormalizeName(osv.EcosystemPyPI, name) }

// fileVersion returns the version a distribution file of project (a
// normalised name) belongs to, as its file name spells it, and whether the
// name could be read at all. It understands:
//
//   - wheels (PEP 427): {name}-{version}(-{build})?-{python}-{abi}-{platform}.whl,
//     the name escaped with '_' for runs of '-' and '.';
//   - eggs: {name}-{version}(-{python}(-{platform})?)?.egg;
//   - source distributions: {name}-{version}{ext} for every ext in
//     sdistExtensions, where the name part is matched against project after
//     normalisation, so a legacy "Foo.Bar-1.0.tar.gz" or a "foo-bar-1.0-1.zip"
//     with an unescaped name still parses. The shortest name prefix that
//     normalises to project wins; the rest is the version.
//
// The name part must normalise to project, and the version must be non-
// empty and free of path separators, whitespace and control characters, so
// it is safe in a URL path segment and in coordinates. Anything else (Windows
// installers, RPMs, a file of another project) is not a distribution this
// proxy can attribute to a version, and its caller leaves it out.
func fileVersion(project, filename string) (string, bool) {
	if !safeFilename(filename) {
		return "", false
	}
	lower := strings.ToLower(filename)
	var name, ver string
	switch {
	case strings.HasSuffix(lower, ".whl"):
		parts := strings.Split(filename[:len(filename)-len(".whl")], "-")
		if len(parts) != 5 && len(parts) != 6 {
			return "", false
		}
		name, ver = parts[0], parts[1]
	case strings.HasSuffix(lower, ".egg"):
		parts := strings.Split(filename[:len(filename)-len(".egg")], "-")
		if len(parts) < 2 {
			return "", false
		}
		name, ver = parts[0], parts[1]
	default:
		stem, ok := trimSdistExtension(filename, lower)
		if !ok {
			return "", false
		}
		for i := 0; i < len(stem); i++ {
			if stem[i] == '-' && normalize(stem[:i]) == project {
				name, ver = stem[:i], stem[i+1:]
				break
			}
		}
	}
	if ver == "" || normalize(name) != project || !safeVersion(ver) {
		return "", false
	}
	return ver, true
}

func trimSdistExtension(filename, lower string) (string, bool) {
	for _, ext := range sdistExtensions {
		if strings.HasSuffix(lower, ext) {
			return filename[:len(filename)-len(ext)], true
		}
	}
	return "", false
}

// safeFilename reports whether a file name from upstream metadata can be
// used as one URL path segment and as an artifact file name: non-empty, not
// "." or "..", and free of '/', '\', whitespace, control characters and
// non-ASCII bytes.
func safeFilename(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

func safeVersion(s string) bool { return safeFilename(s) }

// versionKey is the version string policy evaluates and coordinates carry:
// the PEP 440 normalised form when v parses ("1.0-1" and "1.0.post1" both
// become "1.0.post1"), otherwise v unchanged. Normalising means the files
// of one release share one decision even when their names spell its
// version differently, the decision cache holds one entry per release, and
// OSV ranges (compared by PEP 440 order anyway) see the canonical spelling.
func versionKey(v string) string {
	if p, err := version.ParsePEP440(v); err == nil {
		return p.String()
	}
	return v
}

// canonicalVersion is packaging's canonicalize_version: the PEP 440
// normalised form with trailing ".0" release segments removed ("1.0.0" and
// "1.0" are "1", "2.0rc1" is "2rc1"), the key of a release in a hosted
// repository, so that versions pip considers equal are one release. It
// reports false for a version that is not PEP 440.
func canonicalVersion(v string) (string, bool) { return version.PEP440Release(v) }

// uploadFileVersion checks an uploaded file name against the release it is
// uploaded to, project (normalised) at canonical (canonicalVersion), and
// returns the version as the file name spells it. A wheel's name part must
// normalise to project and its version must canonicalise to canonical. An
// sdist (".tar.gz" or ".zip") is read as "<name>-<version>" split at the
// '-' whose two sides do the same; no split matching is a file of another
// project or release (project "foo" and "foo-bar-1.0.tar.gz" never reads
// as version "bar-1.0" of foo, which is not PEP 440 anyway), however a
// lenient parse (fileVersion) would attribute it.
func uploadFileVersion(project, filename, canonical string) (string, bool) {
	lower := strings.ToLower(filename)
	matches := func(name, ver string) bool {
		c, ok := canonicalVersion(ver)
		return ok && c == canonical && normalize(name) == project && safeVersion(ver)
	}
	if strings.HasSuffix(lower, ".whl") {
		parts := strings.Split(filename[:len(filename)-len(".whl")], "-")
		if (len(parts) == 5 || len(parts) == 6) && matches(parts[0], parts[1]) {
			return parts[1], true
		}
		return "", false
	}
	stem, ok := trimSdistExtension(filename, lower)
	if !ok {
		return "", false
	}
	for i := 1; i < len(stem)-1; i++ {
		if stem[i] == '-' && matches(stem[:i], stem[i+1:]) {
			return stem[i+1:], true
		}
	}
	return "", false
}

// sameDistribution reports whether a and b, two file names of one release,
// are the same distribution: both source distributions (a release has one,
// whatever its archive format), two wheels with the same build tag and
// compatibility tags, compared without regard to case, or the same name
// but for case.
func sameDistribution(a, b string) bool {
	return distributionKey(a) == distributionKey(b)
}

// DistributionKey is equal for two file names of one release exactly when
// they are the same distribution (SameFile).
func DistributionKey(filename string) string { return distributionKey(filename) }

func distributionKey(filename string) string {
	lower := strings.ToLower(filename)
	if strings.HasSuffix(lower, ".whl") {
		parts := strings.Split(lower[:len(lower)-len(".whl")], "-")
		if len(parts) == 5 || len(parts) == 6 {
			return "wheel " + strings.Join(parts[2:], "-")
		}
	}
	if _, ok := trimSdistExtension(filename, lower); ok {
		return "sdist"
	}
	return "file " + lower
}

// HostedFilePath reports whether path, below the repository root, is
// where a hosted repository keeps a distribution file of release of
// project: "<project>/<version as the file name spells it>/<file>", the
// path the handler serves, authorizes and judges as a file of that
// project (parsePath), whose spelled version is the release (PEP 440
// versions are compared canonically: "1.0.0" is release "1"). Bundle
// import and replication check a record's files with it.
func HostedFilePath(project, release, path string) bool {
	segs := strings.Split(path, "/")
	if len(segs) != 3 || segs[0] != project || !validProject(project) || normalize(project) != project {
		return false
	}
	v, ok := fileVersion(project, segs[2])
	if !ok || v != segs[1] {
		return false
	}
	spelled, okSpelled := canonicalVersion(v)
	stored, okStored := canonicalVersion(release)
	if okSpelled && okStored {
		return spelled == stored
	}
	return v == release
}
