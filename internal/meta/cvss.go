package meta

import (
	"slices"

	"github.com/jackc/pgx/v5/pgtype"
)

// CVSSVersions are the versions of CVSS a score may be of, oldest first.
var CVSSVersions = []string{"2.0", "3.0", "3.1", "4.0"}

// CVSS is the CVSS score of a vulnerability (ADR 0099).
//
// Invariants: Score is 0 to 10 and Version one of CVSSVersions.
type CVSS struct {
	Score   float64 `json:"score"`
	Version string  `json:"version"`
}

// Over reports whether c is the score to keep of c and o, either of which
// may be nil: the one of the newer version, and of one version the higher.
// 3.0 and 3.1 differ in rounding and wording only and count as one version.
func (c *CVSS) Over(o *CVSS) bool {
	if c == nil || o == nil {
		return c != nil
	}
	if a, b := c.generation(), o.generation(); a != b {
		return a > b
	}
	return c.Score > o.Score
}

func (c *CVSS) generation() int {
	if c.Version == "3.1" {
		return slices.Index(CVSSVersions, "3.0")
	}
	return slices.Index(CVSSVersions, c.Version)
}

func (c *CVSS) validate() error {
	switch {
	case c == nil:
		return nil
	case !(c.Score >= 0 && c.Score <= 10): // A NaN fails too.
		return errString("CVSS score is not 0 to 10")
	case !slices.Contains(CVSSVersions, c.Version):
		return errString("CVSS version " + quote(c.Version) + " is not one of 2.0, 3.0, 3.1, 4.0")
	}
	return nil
}

// score and version are c as its two columns hold it.
func (c *CVSS) score() pgtype.Float8 {
	if c == nil {
		return pgtype.Float8{}
	}
	return pgtype.Float8{Float64: c.Score, Valid: true}
}

func (c *CVSS) version() string {
	if c == nil {
		return ""
	}
	return c.Version
}

func cvssFromDB(score pgtype.Float8, version string) *CVSS {
	if !score.Valid {
		return nil
	}
	return &CVSS{Score: score.Float64, Version: version}
}
