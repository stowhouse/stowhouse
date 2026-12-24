package cvss

import (
	"errors"
	"strings"
	"testing"
)

// TestScore: the scores are those the specifications' example documents,
// the NVD or GitHub publish for the vectors.
func TestScore(t *testing.T) {
	tests := []struct {
		vector string
		score  float64
		rating string
	}{
		// v2.0, with and without the parentheses the NVD writes. Its scale
		// ends at high.
		{"AV:N/AC:L/Au:N/C:N/I:N/A:C", 7.8, RatingHigh},      // CVE-2002-0392
		{"(AV:N/AC:L/Au:N/C:C/I:C/A:C)", 10, RatingHigh},     // CVE-2003-0818
		{"AV:L/AC:H/Au:N/C:C/I:C/A:C", 6.2, RatingMedium},    // CVE-2003-0062
		{"AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3, RatingMedium},    // CVE-2013-1937
		{"AV:N/AC:L/Au:N/C:N/I:N/A:N", 0, RatingNone},        // No impact.
		{"AV:L/AC:L/Au:N/C:P/I:N/A:N/E:U/RL:OF", 2.1, "low"}, // Temporal metrics do not count.
		// v3.0 and v3.1.
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, RatingMedium},    // CVE-2013-1937
		{"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, RatingMedium},    // CVE-2013-0375
		{"CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, RatingLow},       // CVE-2014-3566
		{"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, RatingCritical},  // CVE-2012-1516
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, RatingCritical},  // CVE-2014-6271
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H", 9.1, RatingCritical},  // CVE-2019-10744
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, RatingCritical},   // CVE-2021-44228
		{"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2, RatingHigh},      // CVE-2021-23337
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, RatingHigh},      // CVE-2014-0160
		{"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, RatingNone},        // No impact.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:U/CR:L", 7.5, "high"}, // Only the base score.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", 9.8, RatingCritical}, // Published with a trailing slash.
		// v4.0: every metric counts.
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10, RatingCritical},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, RatingCritical},
		{"CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3, RatingHigh},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0, RatingNone},
	}
	for _, tt := range tests {
		got, err := Score(tt.vector)
		if err != nil || got != tt.score {
			t.Errorf("Score(%s) = %v, %v; want %v", tt.vector, got, err, tt.score)
		}
		if r, err := Rate(tt.vector); err != nil || r != tt.rating {
			t.Errorf("Rate(%s) = %s, %v; want %s", tt.vector, r, err, tt.rating)
		}
	}
	base := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	with, err := Score(base + "/E:U")
	if err != nil || with >= 9.3 {
		t.Errorf("an unreported exploit scores %v, %v; want less than 9.3", with, err)
	}
}

func TestScoreRejects(t *testing.T) {
	for _, v := range []string{
		"", "/", "7.5", "HIGH", "()",
		"CVSS:3.1", "CVSS:3.1/", "CVSS:5.0/AV:N", "CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",                        // A is missing.
		"CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",               // Given twice.
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                    // No such value.
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H//",                  // An empty metric.
		"AV:N/AC:L/Au:N/C:X/I:N/A:C",                                      // No such value.
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",      // SA is missing.
		"CVSS:4.0/AV:N/AC:L/AT:Z/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // No such value.
		"CVSS:3.1/" + strings.Repeat("A", maxVector),
	} {
		if s, err := Score(v); !errors.Is(err, ErrInvalid) {
			t.Errorf("Score(%q) = %v, %v; want ErrInvalid", v, s, err)
		}
		if r, err := Rate(v); err == nil || r != "" {
			t.Errorf("Rate(%q) = %q, %v", v, r, err)
		}
	}
}

func FuzzScore(f *testing.F) {
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MSI:S/E:A")
	f.Add("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	f.Add("(AV:N/AC:L/Au:N/C:N/I:N/A:C)")
	f.Fuzz(func(t *testing.T, v string) {
		if s, err := Score(v); err == nil && !(s >= 0 && s <= 10) || err != nil && s != 0 {
			t.Errorf("Score(%q) = %v, %v", v, s, err)
		}
	})
}
