package retention

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Maven reads a lone a, b or m before a digit as alpha, beta or milestone
// wherever it stands, so the commit hash of 1.4.2-3b9 makes it a beta.
// mavenShortcut finds such a letter; mavenShortMilestone is the form in which
// it is taken at its word: right after the version's numbers, with a short
// number, at the end (1.0b2, 2.0.0-M1).
var (
	mavenShortcut       = regexp.MustCompile(`(^|[^a-z])[abm][0-9]`)
	mavenShortMilestone = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*[-.]?[abm][0-9]{1,3}$`)
)

// releaseType returns whether version v of a hosted repository of format is
// a pre-release (config.RetentionPrerelease) or a release
// (config.RetentionRelease), by the format's own version scheme. It returns
// "" and the reason for a version that is not known to be either: retention
// keeps what it cannot tell.
//
//   - npm, Cargo, Helm and Go: Semantic Versioning's pre-release part, so a
//     Go pseudo-version is a pre-release.
//   - PyPI: a PEP 440 pre-release (a, b, rc) or development release. A
//     post-release and a local version are releases.
//   - Maven: a SNAPSHOT or a timestamped build of one, or an alpha, beta,
//     milestone or rc qualifier. A version with a qualifier Maven does not
//     define ("jre", "dev") is neither, whatever else it has, and so is one
//     whose a, b or m may be part of a commit hash or build number.
func releaseType(format, v string) (typ, unknown string) {
	var pre bool
	switch format {
	case config.FormatNPM, config.FormatCargo, config.FormatHelm, config.FormatGo, config.FormatPub, config.FormatSwift:
		p, err := version.ParseSemVer(v)
		if err != nil {
			return "", "does not parse as Semantic Versioning"
		}
		pre = len(p.Pre) > 0
	case config.FormatPyPI:
		p, err := version.ParsePEP440(v)
		if err != nil {
			return "", "does not parse as PEP 440"
		}
		pre = p.PreL != "" || p.DevN != ""
	case config.FormatMaven:
		lower := strings.ToLower(v)
		if _, ok := version.MavenSnapshotVersion(v); ok || strings.HasSuffix(lower, "-snapshot") {
			return config.RetentionPrerelease, ""
		}
		p, err := version.ParseMaven(v)
		if err != nil {
			return "", "does not parse as a Maven version"
		}
		if !p.Defined() {
			return "", "has a qualifier Maven does not define"
		}
		if mavenShortcut.MatchString(lower) && !mavenShortMilestone.MatchString(lower) {
			return "", "has an a, b or m that may not stand for alpha, beta or milestone"
		}
		pre = p.PreRelease()
	default:
		return "", "is of a format without release types"
	}
	if pre {
		return config.RetentionPrerelease, ""
	}
	return config.RetentionRelease, ""
}

// releaseTypeKeeps returns why a block with release_type want keeps version
// v whatever its criteria say, or "" when v is of that type.
func releaseTypeKeeps(format, want, v string) string {
	typ, unknown := releaseType(format, v)
	switch {
	case typ == "":
		return fmt.Sprintf("release_type %s: the version %s, so it is neither a prerelease nor a release", want, unknown)
	case typ != want:
		return fmt.Sprintf("release_type %s: the version is a %s", want, typ)
	}
	return ""
}
