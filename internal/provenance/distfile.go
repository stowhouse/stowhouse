package provenance

import (
	"encoding/hex"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/version"
)

// namesFile reports whether a PyPI publish attestation's statement binds
// the artifact with digest d to the distribution file name: one subject
// must carry both d and a name that is the same file as name once both
// are normalised (distFilename). A subject with d under another name is a
// different file with the same bytes, so a statement for acme_lib-1.0.0
// cannot vouch for those bytes offered as acme-lib 2.0.0's file.
func namesFile(st *sigstore.Statement, d sigstore.Digest, name string) bool {
	want, ok := distFilename(name)
	if !ok {
		return false
	}
	hexd := hex.EncodeToString(d.Value)
	return slices.ContainsFunc(st.Subjects, func(s sigstore.Subject) bool {
		got, ok := distFilename(s.Name)
		return ok && got == want && s.Digest[d.Algorithm] == hexd
	})
}

// distFilename is a distribution file name normalised as PyPI compares an
// attestation subject with the file it is uploaded with (pypi-attestations'
// _ultranormalize_dist_filename): for a wheel (PEP 427)
// "{name}-{version}(-{build})?-{python}-{abi}-{platform}.whl" and for a
// source distribution (PEP 625) "{name}-{version}.tar.gz" or ".zip", the
// name PEP 503 normalised with '_' for '-', the version PEP 440
// normalised, and a wheel's tags lowercased with each compressed tag set
// sorted. Anything else (not a distribution file name, or a version that
// is not PEP 440) reports false.
func distFilename(name string) (string, bool) {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".whl"):
		parts := strings.Split(lower[:len(lower)-len(".whl")], "-")
		if len(parts) != 5 && len(parts) != 6 {
			return "", false
		}
		dist, ok := distPrefix(parts[0], parts[1])
		if !ok {
			return "", false
		}
		tags := parts[len(parts)-3:]
		for i, t := range tags {
			set := strings.Split(t, ".")
			if slices.Contains(set, "") {
				return "", false
			}
			slices.Sort(set)
			tags[i] = strings.Join(set, ".")
		}
		if len(parts) == 6 {
			if parts[2] == "" || parts[2][0] < '0' || parts[2][0] > '9' {
				return "", false
			}
			dist += "-" + parts[2]
		}
		return dist + "-" + strings.Join(tags, "-") + ".whl", true
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".zip"):
		ext := ".zip"
		if strings.HasSuffix(lower, ".tar.gz") {
			ext = ".tar.gz"
		}
		stem := lower[:len(lower)-len(ext)]
		i := strings.LastIndexByte(stem, '-')
		if i < 0 {
			return "", false
		}
		dist, ok := distPrefix(stem[:i], stem[i+1:])
		if !ok {
			return "", false
		}
		return dist + ext, true
	}
	return "", false
}

// distPrefix is "{name}-{version}" of a distribution file name, normalised
// as distFilename says.
func distPrefix(name, ver string) (string, bool) {
	var b strings.Builder
	sep := false
	for _, c := range name {
		switch {
		case c == '-' || c == '_' || c == '.':
			sep = b.Len() > 0
			continue
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		default:
			return "", false
		}
		if sep {
			b.WriteByte('_')
			sep = false
		}
		b.WriteRune(c)
	}
	if b.Len() == 0 || sep {
		return "", false
	}
	v, err := version.ParsePEP440(ver)
	if err != nil {
		return "", false
	}
	return b.String() + "-" + v.String(), true
}
