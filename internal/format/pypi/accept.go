package pypi

import (
	"strconv"
	"strings"
)

// Media types of the simple repository API (PEP 691).
const (
	mediaJSON      = "application/vnd.pypi.simple.v1+json"
	mediaHTMLv1    = "application/vnd.pypi.simple.v1+html"
	mediaHTML      = "text/html"
	mediaLatestJS  = "application/vnd.pypi.simple.latest+json"
	mediaLatestHTM = "application/vnd.pypi.simple.latest+html"
)

// offers are the representations of a project page, in the server's order
// of preference when the client ranks several equally and names them
// explicitly: JSON first, because it is what the cache holds and the cheaper
// one to render.
var offers = [...]string{mediaJSON, mediaHTMLv1, mediaHTML}

// Specificity of the Accept range an offer matched.
const (
	matchNone = iota
	matchAny  // */*
	matchType // application/* or text/*
	matchExact
)

// negotiate picks the representation for the Accept header values, as PEP
// 691 describes:
//
//   - No Accept header at all means text/html, what pre-PEP 691 clients
//     expect.
//   - Each offer gets the quality of the most specific range matching it
//     ("application/vnd.pypi.simple.latest+json" counts as an exact match
//     for v1 JSON, "...latest+html" for v1 HTML). A q outside 0..1 or not a
//     number drops that range.
//   - The highest quality wins; then the more specific match; then, among
//     explicitly named types, JSON over v1 HTML over text/html, and among
//     wildcard matches the reverse, so a bare "*/*" (curl, old tools) gets
//     the HTML every client understands.
//
// ok is false when the header names no offer with a non-zero quality; the
// caller answers 406.
func negotiate(accept []string) (media string, ok bool) {
	if len(accept) == 0 {
		return mediaHTML, true
	}
	var q [len(offers)]float64
	var spec [len(offers)]int
	for _, a := range accept {
		for item := range strings.SplitSeq(a, ",") {
			mt, params, _ := strings.Cut(item, ";")
			mt = strings.ToLower(strings.TrimSpace(mt))
			if mt == "" {
				continue
			}
			quality, valid := parseQuality(params)
			if !valid {
				continue
			}
			for i, o := range offers {
				if s := matchRange(mt, o); s > spec[i] {
					spec[i], q[i] = s, quality
				}
			}
		}
	}
	best, found := 0, false
	for i := range offers {
		if spec[i] == matchNone || q[i] == 0 {
			continue
		}
		if !found || better(q[i], spec[i], i, q[best], spec[best], best) {
			best, found = i, true
		}
	}
	if !found {
		return "", false
	}
	return offers[best], true
}

// better reports whether offer i (quality qi, specificity si) beats offer j.
func better(qi float64, si, i int, qj float64, sj, j int) bool {
	switch {
	case qi != qj:
		return qi > qj
	case si != sj:
		return si > sj
	case si == matchExact:
		return i < j
	default:
		return i > j
	}
}

// matchRange returns how specifically the lowercase media range mt matches
// offer.
func matchRange(mt, offer string) int {
	switch {
	case mt == offer,
		mt == mediaLatestJS && offer == mediaJSON,
		mt == mediaLatestHTM && offer == mediaHTMLv1:
		return matchExact
	case mt == "*/*":
		return matchAny
	}
	if typ, ok := strings.CutSuffix(mt, "/*"); ok && strings.HasPrefix(offer, typ+"/") {
		return matchType
	}
	return matchNone
}

// parseQuality returns the q parameter of a media range's parameters (1
// when absent) and whether it is valid: a number from 0 to 1 with at most
// three decimals (RFC 9110 section 12.4.2).
func parseQuality(params string) (float64, bool) {
	for p := range strings.SplitSeq(params, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		v = strings.TrimSpace(v)
		if !validQValue(v) {
			return 0, false
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return 0, false
		}
		return f, true
	}
	return 1, true
}

// validQValue checks the qvalue grammar: "0" ["." 0*3DIGIT] or "1" ["." 0*3"0"].
func validQValue(v string) bool {
	if v == "" || len(v) > 5 || (v[0] != '0' && v[0] != '1') {
		return false
	}
	if len(v) == 1 {
		return true
	}
	if v[1] != '.' {
		return false
	}
	for i := 2; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' || (v[0] == '1' && v[i] != '0') {
			return false
		}
	}
	return true
}
