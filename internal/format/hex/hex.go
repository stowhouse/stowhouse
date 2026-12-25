// Package hex serves Hex package repositories, as mix and rebar3 read them
// (ADR 0152): the registry resources /names, /versions and
// /packages/<name>, each a gzip-compressed, signed protobuf message, the
// package tarballs /tarballs/<name>-<version>.tar, and /public_key.
//
// A proxy verifies the upstream's signature of every resource (the RSA
// "signature" field, with the public key of hex.pm unless others are
// configured), leaves out the releases policy refuses and signs what it
// serves with the repository's own key, which is what clients are given.
// A tarball is served only with the checksums the verified registry
// states. A hosted repository takes tarballs through the subset of the Hex
// HTTP API that `mix hex.publish` uses and writes the registry from them;
// a group serves each package from one member.
//
// The root keys, key lists and freshness header that hex.pm also signs
// with are neither verified nor served.
package hex

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/version"
)

const ecosystem = config.FormatHex

// Format implements format.Format, format.HostedFormat and
// format.GroupFormat.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatHex }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

func wrongFormat(repo config.Repository) error {
	return fmt.Errorf("hex: repository %s has format %q", repo.Name, repo.Format)
}

const (
	namesPath     = "names"
	versionsPath  = "versions"
	packagesDir   = "packages/"
	tarballsDir   = "tarballs/"
	publicKeyPath = "public_key"
	apiDir        = "api/"

	// RegistryContentType is what a registry resource is served as: gzip
	// bytes that the client unpacks, not a content encoding.
	RegistryContentType = "application/octet-stream"
	// TarContentType is what a package tarball is served as.
	TarContentType = "application/octet-stream"
	// KeyContentType is what /public_key is served as.
	KeyContentType = "application/x-pem-file"

	immutableCaching = "private, max-age=31536000, immutable"

	maxNameLen    = 128
	maxVersionLen = 128
)

// nameRule is hex.pm's rule for a package name, in lowercase: a path, a
// tarball's name and coordinates would not tell two spellings apart.
var nameRule = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func validName(s string) bool { return len(s) <= maxNameLen && nameRule.MatchString(s) }

// validVersion reports whether v is a version a release may have: Semantic
// Versioning with all three numbers, as Elixir's Version requires.
func validVersion(v string) bool {
	if v == "" || len(v) > maxVersionLen || strings.ContainsAny(v, "/ ") {
		return false
	}
	sv, err := version.ParseSemVer(v)
	return err == nil && sv.String() == v
}

func coords(name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// tarballName is the file name of a release's tarball.
func tarballName(name, vers string) string { return name + "-" + vers + ".tar" }

// TarballPath is where the tarball of a release is served and stored.
func TarballPath(name, vers string) (string, bool) {
	if !validName(name) || !validVersion(vers) {
		return "", false
	}
	return tarballsDir + tarballName(name, vers), true
}

// ParseTarballName reads "<name>-<version>.tar". A name has no '-', so the
// first one ends it.
func ParseTarballName(file string) (name, vers string, ok bool) {
	base, ok := strings.CutSuffix(file, ".tar")
	if !ok {
		return "", "", false
	}
	name, vers, ok = strings.Cut(base, "-")
	return name, vers, ok && validName(name) && validVersion(vers)
}

type kind int

const (
	kindNone kind = iota
	kindNames
	kindVersions
	kindPackage
	kindTarball
	kindPublicKey
	kindAPI
)

// ref is what a request path names.
type ref struct {
	kind          kind
	name, version string
	// api is the path below api/, for kindAPI.
	api string
}

// parsePath reads a path below the repository root.
func parsePath(p string) ref {
	switch {
	case p == namesPath:
		return ref{kind: kindNames}
	case p == versionsPath:
		return ref{kind: kindVersions}
	case p == publicKeyPath:
		return ref{kind: kindPublicKey}
	case strings.HasPrefix(p, apiDir):
		return ref{kind: kindAPI, api: p[len(apiDir):]}
	}
	if name, ok := strings.CutPrefix(p, packagesDir); ok && validName(name) {
		return ref{kind: kindPackage, name: name}
	}
	if file, ok := strings.CutPrefix(p, tarballsDir); ok {
		if name, vers, ok := ParseTarballName(file); ok {
			return ref{kind: kindTarball, name: name, version: vers}
		}
	}
	return ref{}
}

// relPath returns the request's path below mount.
func relPath(r *http.Request, mount string) (string, bool) {
	p, ok := strings.CutPrefix(r.URL.Path, mount)
	if !ok || strings.Contains(p, "//") {
		return "", false
	}
	return p, true
}

func notServed(w http.ResponseWriter, p string) {
	format.WriteTextError(w, http.StatusNotFound, "not found: "+fmt.Sprintf("%.200q", p)+" is not a path of a Hex repository: names, versions, packages/<name>, tarballs/<name>-<version>.tar and public_key are")
}

// KeyAuth returns next with the credential of a Hex client taken for the
// request's stowhouse token: mix and rebar3 send the key of their
// configuration as the whole Authorization header, without a scheme, which
// no other client does; it becomes the bearer credential. A header with a
// scheme is read as it is.
func KeyAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values("Authorization")
		if len(vals) == 1 {
			if tok := strings.TrimSpace(vals[0]); tok != "" && !strings.Contains(tok, " ") && auth.ValidToken(tok) {
				r2 := r.Clone(r.Context())
				r2.Header.Set("Authorization", "Bearer "+tok)
				next.ServeHTTP(w, r2)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// errMalformed is wrapped by the errors of a registry resource that cannot
// be read.
var errMalformed = errors.New("hex: malformed")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errMalformed, fmt.Sprintf(format, args...))
}

// Bounds on a registry resource. They are variables for the tests.
var (
	// maxIndexBytes bounds /names and /versions as sent and as unpacked:
	// those of hex.pm are a few megabytes.
	maxIndexBytes int64 = 256 << 20
	// maxPackageBytes bounds one /packages/<name>, the same way.
	maxPackageBytes int64 = 64 << 20
)

// gunzip unpacks a registry resource, bounded. A body that is not gzip is
// taken as unpacked already: a server that sends the file with a content
// encoding has it unpacked on the way.
func gunzip(b []byte, limit int64) ([]byte, error) {
	if len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		return b, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, malformed("not gzip: %v", err)
	}
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	switch {
	case err != nil:
		return nil, malformed("gzip: %v", err)
	case int64(len(out)) > limit:
		return nil, malformed("it unpacks to more than %d bytes", limit)
	}
	return out, nil
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err == nil {
		_, err = zw.Write(b)
	}
	if err == nil {
		err = zw.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("hex: compressing: %w", err)
	}
	return buf.Bytes(), nil
}
