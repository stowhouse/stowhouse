package terraform

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/pgp"
)

// What an upstream registry answers, read with nothing in it believed that
// is not checked.

var (
	// errMalformed is wrapped by errors for an answer of the upstream that
	// cannot be used.
	errMalformed = errors.New("terraform: unusable answer of the upstream registry")
	// errDigest and errSignature are wrapped by errors for a provider the
	// upstream does not vouch for as its protocol requires.
	errDigest    = errors.New("terraform: checksums do not agree")
	errSignature = errors.New("terraform: checksums are not signed by a key of the registry")
)

// Bounds on what is read of an upstream. The versions of the most released
// providers are some hundred, each with a dozen platforms.
const (
	maxDiscoveryBytes = 1 << 20
	maxVersionsBytes  = 32 << 20
	maxDownloadBytes  = 2 << 20
	maxSumsBytes      = 1 << 20
	maxSigBytes       = 64 << 10
	maxVersions       = 20_000
	maxPlatforms      = 200
	maxKeys           = 64
)

func readJSON(r io.Reader, limit int64, what string, v any) error {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return fmt.Errorf("terraform: reading %s: %w", what, err)
	}
	if int64(len(b)) > limit {
		return fmt.Errorf("%w: %s is larger than %d bytes", errMalformed, what, limit)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%w: %s: %w", errMalformed, what, err)
	}
	return nil
}

// parseServices reads a discovery document found at docURL and returns the
// absolute URL of the provider registry protocol, with a slash at its end.
func parseServices(r io.Reader, docURL string) (string, error) {
	// A service's value may be an object, which providers.v1 never is.
	var doc map[string]json.RawMessage
	if err := readJSON(r, maxDiscoveryBytes, DiscoveryPath, &doc); err != nil {
		return "", err
	}
	raw, ok := doc["providers.v1"]
	if !ok {
		return "", fmt.Errorf("%w: its %s names no providers.v1, so it is no provider registry", errMalformed, DiscoveryPath)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil || s == "" {
		return "", fmt.Errorf("%w: providers.v1 in its %s is not a URL", errMalformed, DiscoveryPath)
	}
	u, err := resolve(docURL, s)
	if err != nil {
		return "", fmt.Errorf("%w: providers.v1 in its %s: %w", errMalformed, DiscoveryPath, err)
	}
	u.RawQuery = ""
	return strings.TrimSuffix(u.String(), "/") + "/", nil
}

// resolve returns ref, a URL in the answer from base, as an absolute http or
// https URL without a user or a fragment.
func resolve(base, ref string) (*url.URL, error) {
	b, err := url.Parse(base)
	if err != nil {
		return nil, errors.New("not a URL")
	}
	u, err := b.Parse(ref)
	if err != nil {
		return nil, errors.New("not a URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.Opaque != "" {
		return nil, fmt.Errorf("a %q URL, not an https one", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("a URL with a user name")
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// parseVersions reads the versions of a provider. Versions and platforms
// that no client could ask this repository for are left out; dropped is
// their number.
func parseVersions(r io.Reader) (vs []providerVersion, dropped int, err error) {
	var doc providerVersions
	if err := readJSON(r, maxVersionsBytes, "the list of versions", &doc); err != nil {
		return nil, 0, err
	}
	if len(doc.Versions) > maxVersions {
		return nil, 0, fmt.Errorf("%w: more than %d versions", errMalformed, maxVersions)
	}
	seen := make(map[string]bool, len(doc.Versions))
	for _, v := range doc.Versions {
		out := providerVersion{Version: v.Version, Protocols: v.Protocols, Platforms: []platform{}}
		have := map[platform]bool{}
		for _, p := range v.Platforms {
			if !p.valid() || have[p] || len(have) == maxPlatforms {
				dropped++
				continue
			}
			have[p] = true
			out.Platforms = append(out.Platforms, p)
		}
		if !validVersion(v.Version) || seen[v.Version] || len(out.Platforms) == 0 {
			dropped++
			continue
		}
		seen[v.Version] = true
		vs = append(vs, out)
	}
	return vs, dropped, nil
}

// parseDownload reads what the registry says, at docURL, of a provider built
// for a platform, and makes its URLs absolute.
func parseDownload(r io.Reader, docURL, provider, vers string, p platform) (providerDownload, error) {
	var d providerDownload
	if err := readJSON(r, maxDownloadBytes, "the description of a download", &d); err != nil {
		return d, err
	}
	want := fileName(provider, vers, p, partZip)
	switch {
	case d.OS != p.OS || d.Arch != p.Arch:
		return d, fmt.Errorf("%w: it describes %.40q for %s", errMalformed, d.OS+"_"+d.Arch, p)
	case d.Filename != want:
		return d, fmt.Errorf("%w: the file is named %.200q, not %s", errMalformed, d.Filename, want)
	case len(d.SigningKeys.GPG) > maxKeys:
		return d, fmt.Errorf("%w: more than %d signing keys", errMalformed, maxKeys)
	case len(d.SigningKeys.GPG) > 0 && d.SignatureURL == "":
		return d, fmt.Errorf("%w: %s has signing keys and no signature", errMalformed, want)
	}
	d.SHASum = strings.ToLower(d.SHASum)
	if !validSHA256(d.SHASum) {
		return d, fmt.Errorf("%w: %s has no SHA-256", errMalformed, want)
	}
	for _, f := range []struct {
		name     string
		u        *string
		required bool
	}{{"download_url", &d.URL, true}, {"shasums_url", &d.SumsURL, true}, {"shasums_signature_url", &d.SignatureURL, false}} {
		if *f.u == "" && !f.required {
			continue
		}
		u, err := resolve(docURL, *f.u)
		if *f.u == "" {
			err = errors.New("missing")
		}
		if err != nil {
			return d, fmt.Errorf("%w: %s of %s: %w", errMalformed, f.name, want, err)
		}
		*f.u = u.String()
	}
	return d, nil
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// parseSums reads a list of checksums as sha256sum writes it, by file name.
func parseSums(b []byte) (map[string]string, error) {
	out := map[string]string{}
	for line := range strings.Lines(string(b)) {
		if line = strings.TrimRight(line, "\r\n"); strings.TrimSpace(line) == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, " ")
		sum = strings.ToLower(sum)
		// The second character says how the file was read: ' ' or '*'.
		if len(name) > 1 && (name[0] == ' ' || name[0] == '*') {
			name = name[1:]
		}
		if !ok || !validSHA256(sum) || name == "" {
			return nil, fmt.Errorf("%w: a line of the list of checksums is not \"<sha256>  <file>\": %.100q", errMalformed, line)
		}
		if other, dup := out[name]; dup && other != sum {
			return nil, fmt.Errorf("%w: two checksums of %.200q", errDigest, name)
		}
		out[name] = sum
	}
	return out, nil
}

// verifySums checks the signature of a list of checksums by one of ks, the
// keys the registry names. Terraform and OpenTofu do the same, and take a
// signature by a key that has expired or been renewed since. A key that cannot be read does
// not spoil the others.
func verifySums(sums, sig []byte, ks []gpgKey, now time.Time) error {
	var rings []*pgp.Keyring
	var bad error
	for _, k := range ks {
		ring, err := pgp.ParseKeyring([]byte(k.ASCIIArmor))
		if err != nil {
			bad = err
			continue
		}
		rings = append(rings, ring)
	}
	if len(rings) == 0 {
		return fmt.Errorf("%w: no key can be read: %w", errSignature, bad)
	}
	if _, err := pgp.Merge(rings...).VerifyDetachedRenewed(sums, sig, now); err != nil {
		return fmt.Errorf("%w: %w", errSignature, err)
	}
	return nil
}
