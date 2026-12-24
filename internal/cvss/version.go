package cvss

import "strings"

// Version returns the CVSS version vector's prefix names ("3.1"), "2.0" for
// a vector without a prefix, which Score reads as one, and "" for a prefix
// Score does not support.
func Version(vector string) string {
	if !strings.HasPrefix(vector, "CVSS:") {
		return "2.0"
	}
	prefix, _, _ := strings.Cut(vector, "/")
	switch prefix {
	case "CVSS:3.0", "CVSS:3.1", "CVSS:4.0":
		return strings.TrimPrefix(prefix, "CVSS:")
	}
	return ""
}
