package format

import "strings"

// ETagMatches implements If-None-Match's weak comparison against tag.
func ETagMatches(header, tag string) bool {
	if header == "" {
		return false
	}
	tag = strings.TrimPrefix(tag, "W/")
	for t := range strings.SplitSeq(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || (tag != "" && strings.TrimPrefix(t, "W/") == tag) {
			return true
		}
	}
	return false
}
