// Package cvss scores CVSS vectors, for advisories that state their
// severity only as one (ADR 0072): the base score of CVSS v2.0, v3.0 and
// v3.1, and the score of CVSS v4.0.
//
// It follows FIRST's specifications: https://www.first.org/cvss/v2/guide,
// https://www.first.org/cvss/v3.1/specification-document (v3.0 differs only
// in how it rounds) and
// https://www.first.org/cvss/v4.0/specification-document.
package cvss

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// ErrInvalid is wrapped by the error for a string that is not a complete
// vector of a supported version.
var ErrInvalid = errors.New("cvss: invalid vector")

// maxVector bounds a vector; one with every metric is under 200 bytes.
const maxVector = 512

// Score returns the score of vector, 0.0 to 10.0. The version is the
// vector's prefix ("CVSS:3.1/..."); one without a prefix, with or without
// parentheses, is v2.0.
//
// The v2 and v3 score is the base score: temporal and environmental metrics
// are ignored, as they are in the ratings advisory databases publish. A
// v4.0 vector is scored with every metric it states, as that version has no
// separate base score formula.
func Score(vector string) (float64, error) {
	if len(vector) > maxVector {
		return 0, fmt.Errorf("%w: longer than %d bytes", ErrInvalid, maxVector)
	}
	// A few published vectors end in a slash.
	prefix, rest, _ := strings.Cut(strings.TrimSuffix(vector, "/"), "/")
	switch prefix {
	case "CVSS:4.0":
		return score4(rest)
	case "CVSS:3.0", "CVSS:3.1":
		return score3(rest, prefix == "CVSS:3.1")
	}
	if strings.HasPrefix(vector, "CVSS:") {
		return 0, fmt.Errorf("%w: unsupported version %q", ErrInvalid, prefix)
	}
	return score2(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(vector, "/"), "("), ")"))
}

// Severity ratings of the CVSS qualitative scale.
const (
	RatingNone     = "none"
	RatingLow      = "low"
	RatingMedium   = "medium"
	RatingHigh     = "high"
	RatingCritical = "critical"
)

// Rate returns the rating of vector on the qualitative scale of CVSS v3 and
// v4: none 0.0, low to 3.9, medium to 6.9, high to 8.9, critical above. A
// v2.0 vector gets the scale the NVD published for that version, which ends
// at high.
func Rate(vector string) (string, error) {
	s, err := Score(vector)
	switch {
	case err != nil:
		return "", err
	case s >= 9 && strings.HasPrefix(vector, "CVSS:"):
		return RatingCritical, nil
	case s >= 7:
		return RatingHigh, nil
	case s >= 4:
		return RatingMedium, nil
	case s > 0:
		return RatingLow, nil
	}
	return RatingNone, nil
}

// parse splits "AV:N/AC:L/..." into metrics. A repeated metric is an error,
// and so is one of required that is missing.
func parse(s string, required ...string) (map[string]string, error) {
	m := map[string]string{}
	for part := range strings.SplitSeq(s, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("%w: metric %q", ErrInvalid, part)
		}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("%w: metric %s is given twice", ErrInvalid, k)
		}
		m[k] = v
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, fmt.Errorf("%w: metric %s is missing", ErrInvalid, k)
		}
	}
	return m, nil
}

// weights looks metrics up in tables of weights and keeps the first error.
type weights struct {
	m   map[string]string
	err error
}

func (w *weights) get(metric string, table map[string]float64) float64 {
	v, ok := table[w.m[metric]]
	if !ok && w.err == nil {
		w.err = fmt.Errorf("%w: %s:%s", ErrInvalid, metric, w.m[metric])
	}
	return v
}

func score2(s string) (float64, error) {
	m, err := parse(s, "AV", "AC", "Au", "C", "I", "A")
	if err != nil {
		return 0, err
	}
	w := &weights{m: m}
	cia := map[string]float64{"N": 0, "P": 0.275, "C": 0.660}
	impact := 10.41 * (1 - (1-w.get("C", cia))*(1-w.get("I", cia))*(1-w.get("A", cia)))
	exploitability := 20 *
		w.get("AV", map[string]float64{"L": 0.395, "A": 0.646, "N": 1}) *
		w.get("AC", map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71}) *
		w.get("Au", map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704})
	if w.err != nil {
		return 0, w.err
	}
	if impact == 0 {
		return 0, nil
	}
	return math.Round((0.6*impact+0.4*exploitability-1.5)*1.176*10) / 10, nil
}

func score3(s string, v31 bool) (float64, error) {
	m, err := parse(s, "AV", "AC", "PR", "UI", "S", "C", "I", "A")
	if err != nil {
		return 0, err
	}
	w := &weights{m: m}
	changed := w.get("S", map[string]float64{"U": 0, "C": 1}) == 1
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	cia := map[string]float64{"N": 0, "L": 0.22, "H": 0.56}
	iss := 1 - (1-w.get("C", cia))*(1-w.get("I", cia))*(1-w.get("A", cia))
	exploitability := 8.22 *
		w.get("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}) *
		w.get("AC", map[string]float64{"L": 0.77, "H": 0.44}) *
		w.get("PR", pr) *
		w.get("UI", map[string]float64{"N": 0.85, "R": 0.62})
	if w.err != nil {
		return 0, w.err
	}
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, nil
	}
	sum := impact + exploitability
	if changed {
		sum *= 1.08
	}
	sum = min(sum, 10)
	if !v31 {
		return math.Ceil(sum*10) / 10, nil
	}
	// The v3.1 Roundup, which is defined on integers so that a sum like
	// 4.02 held as 4.0200000001 does not round differently.
	n := math.Round(sum * 100000)
	if math.Mod(n, 10000) == 0 {
		return n / 100000, nil
	}
	return (math.Floor(n/10000) + 1) / 10, nil
}
