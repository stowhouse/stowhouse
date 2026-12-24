package scan

import (
	"slices"

	"github.com/stowhouse/stowhouse/internal/cvss"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// cvssOf returns the CVSS score a report states: score, a base score, with
// the version vector names, or version when there is no vector. A report
// that has only the vector (score nil or 0, which is how an absent score is
// written) gets the vector's score. It returns nil when the report states
// neither, or something that is no CVSS score: the finding then has none,
// which the rule's min_cvss knows how to treat, and the scan is not lost.
func cvssOf(version, vector string, score *float64) *meta.CVSS {
	if vector != "" {
		if v := cvss.Version(vector); v != "" {
			version = v
		}
	}
	out := meta.CVSS{Version: version}
	switch {
	case score != nil && *score != 0:
		out.Score = *score
	case vector != "":
		s, err := cvss.Score(vector)
		if err != nil {
			return nil
		}
		out.Score = s
	default:
		return nil
	}
	if !slices.Contains(meta.CVSSVersions, out.Version) || out.Score < 0 || out.Score > 10 {
		return nil
	}
	return &out
}

// better returns the score to keep of a and b (see meta.CVSS.Over).
func better(a, b *meta.CVSS) *meta.CVSS {
	if b.Over(a) {
		return b
	}
	return a
}
