// Package migrate moves repositories from Sonatype Nexus Repository 3 and
// JFrog Artifactory (ADR 0074). It reads the source server's REST API,
// maps its repository definitions to runtime repositories, and replays the
// content of its hosted repositories through the bundle import apply path
// (bundle.ApplyPage), so policy, quota, name claims, audit and garbage
// collection treat it as they treat an import.
//
// A run without Options.Apply is a plan: it reads both servers and writes
// to neither. A run that applies can be stopped and started again: what the
// target holds already is found by its checksum and not downloaded.
//
// Everything the source says is untrusted. Its files are checked against
// the checksums it states before they are stored, and its paths, names and
// metadata by the same code that checks a client's upload.
package migrate

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// Repository kinds of a source.
const (
	kindHosted = "hosted" // Nexus hosted, Artifactory local and federated
	kindProxy  = "proxy"  // Nexus proxy, Artifactory remote
	kindGroup  = "group"  // Nexus group, Artifactory virtual
)

// SourceRepo is a repository definition as the source states it.
type SourceRepo struct {
	Name string
	// Format is the source's name of the format ("maven2", "docker").
	Format string
	// Kind is kindHosted, kindProxy or kindGroup, or what the source calls
	// a kind there is no counterpart of.
	Kind string

	// RemoteURL is a proxy's upstream; Authenticated that it logs in
	// there, as RemoteUser where that is stated.
	RemoteURL     string
	Authenticated bool
	RemoteUser    string

	// Members are a group's members in order, and Writable the one it
	// passes publishes to. MembersUnknown: the source did not say.
	Members        []string
	Writable       string
	MembersUnknown bool

	// Deployment is a hosted repository's hosted.deployment, "" for
	// stowhouse's default.
	Deployment string
	// Distribution is the apt distribution, where stated.
	Distribution string
	// Notes are settings that have no counterpart or need a decision.
	Notes []string
}

// SourceFile is one stored file as the source lists it. Everything in it is
// the source's word: untrusted until checked.
type SourceFile struct {
	// Path is the file's path below the repository's root, unescaped and
	// without a leading slash.
	Path string
	// Size is the stated size, or -1.
	Size int64
	Sums Checksums
	// ContentType is the stated media type, or "".
	ContentType string
	// Modified is when the content was last written, zero when not stated.
	Modified time.Time
	// By is the account that wrote it, or "".
	By string
	// Name and Version are the component's, where the source has them.
	Name, Version string
}

// Checksums are the checksums a source states for a file; nil is one it
// does not state.
type Checksums struct{ SHA256, SHA512, SHA1, MD5 []byte }

// strong reports whether one of the checksums can tell a file from another.
// MD5 alone cannot: files with a chosen MD5 are made in seconds.
func (c Checksums) strong() bool { return c.SHA256 != nil || c.SHA512 != nil || c.SHA1 != nil }

// Source is a server repositories are migrated from. A new product is a new
// implementation.
type Source interface {
	// Product is "nexus" or "artifactory".
	Product() string
	// Ping checks that the server answers as the product and returns the
	// version it states, or "".
	Ping(ctx context.Context) (string, error)
	// Format returns how the source's format name maps.
	Format(name string) FormatMapping
	// Repositories returns every repository the credentials may see.
	Repositories(ctx context.Context) ([]SourceRepo, error)
	// Files calls fn with every file of a hosted repository, a page of
	// the listing in memory at a time, and stops at its error.
	Files(ctx context.Context, repo string, fn func(SourceFile) error) error
	// File is the request for a file's content.
	File(repo, path string) (request, error)
	// Packument is the request for the npm packument of a package, by its
	// escaped name, CargoIndex for a crate's sparse index file, and
	// Registry for a path below the /v2/ of an image registry.
	Packument(repo, escaped string) request
	CargoIndex(repo, path string) request
	Registry(repo, path string) request
	// People calls fn with every grant of an account or group on
	// repositories. It creates nothing.
	People(ctx context.Context, fn func(Grant) error) error
}

// FormatMapping is what becomes of a source's format.
type FormatMapping struct {
	// Format is the stowhouse format, "" when there is none.
	Format string
	// Reason says why there is none.
	Reason string
}

func supported(format string) FormatMapping { return FormatMapping{Format: format} }

// noFormat is the reason for a format stowhouse does not have.
const noFormat = "stowhouse has no repositories of this format"

func unsupported(reason string) FormatMapping { return FormatMapping{Reason: reason} }

// lookupFormat maps name by table. A format in no table is reported as one
// stowhouse does not have: nothing is dropped for being unknown.
func lookupFormat(table map[string]FormatMapping, name string) FormatMapping {
	if m, ok := table[strings.ToLower(name)]; ok {
		return m
	}
	return unsupported(noFormat)
}

// nexusFormats maps the format names of Nexus Repository 3, and
// artifactoryFormats the package types of Artifactory. A format stowhouse
// gains is moved here from unsupported to supported, and given its entry in
// layouts (layouts.go) for its content.
var nexusFormats = map[string]FormatMapping{
	"npm":    supported(config.FormatNPM),
	"pypi":   supported(config.FormatPyPI),
	"go":     supported(config.FormatGo),
	"cargo":  supported(config.FormatCargo),
	"maven2": supported(config.FormatMaven),
	"apt":    supported(config.FormatApt),
	"yum":    supported(config.FormatRPM),
	"helm":   supported(config.FormatHelm),
	"conda":  supported(config.FormatConda),
	"docker": supported(config.FormatOCI),
	"raw":    supported(config.FormatGeneric),
	"r":      supported(config.FormatCRAN),
	"nuget":  unsupported(nugetReason),
	// Nexus has proxies of the Hub only: there is no content to move.
	"huggingface": unsupported(huggingFaceReason),
	"gitlfs":      unsupported(gitLFSReason),
}

var artifactoryFormats = map[string]FormatMapping{
	"npm":           supported(config.FormatNPM),
	"pypi":          supported(config.FormatPyPI),
	"go":            supported(config.FormatGo),
	"cargo":         supported(config.FormatCargo),
	"maven":         supported(config.FormatMaven),
	"gradle":        supported(config.FormatMaven),
	"debian":        supported(config.FormatApt),
	"rpm":           supported(config.FormatRPM),
	"yum":           supported(config.FormatRPM),
	"helm":          supported(config.FormatHelm),
	"conda":         supported(config.FormatConda),
	"docker":        supported(config.FormatOCI),
	"oci":           supported(config.FormatOCI),
	"helmoci":       supported(config.FormatOCI),
	"generic":       supported(config.FormatGeneric),
	"ansible":       supported(config.FormatAnsible),
	"cran":          supported(config.FormatCRAN),
	"hex":           supported(config.FormatHex),
	"nuget":         unsupported(nugetReason),
	"huggingfaceml": unsupported(huggingFaceReason),
	"gitlfs":        unsupported(gitLFSReason),
	"ivy":           unsupported("an Ivy layout is not a Maven repository's"),
	"sbt":           unsupported("an sbt repository has an Ivy layout, which is not a Maven repository's"),
	"pub":           unsupported(pubReason),
	"swift":         unsupported(swiftReason),
}

const (
	nugetReason = "this tool does not migrate NuGet repositories yet"
	// stowhouse has both formats (ADR 0147, ADR 0148); their definitions
	// and content are not read from a source yet.
	huggingFaceReason = "this tool does not migrate Hugging Face repositories yet: define a huggingface proxy by hand, which fills its cache as clients ask"
	gitLFSReason      = "this tool does not migrate Git LFS repositories yet: define a gitlfs repository by hand and run git lfs push --all against it from a clone that has every object"
)

// stowhouse has the two formats; this tool has no layout for how
// Artifactory stores them. Nexus Repository has neither.
const (
	pubReason   = "this tool does not migrate pub repositories yet"
	swiftReason = "this tool does not migrate Swift repositories yet"
)

// baseSource is what both products share.
type baseSource struct{ c *Client }

func get(path string) request { return request{method: http.MethodGet, path: path} }

func getQuery(path string, kv ...string) request {
	q := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	return request{method: http.MethodGet, path: path, query: q}
}

// parseTime reads the timestamps both products write: RFC 3339, with or
// without a colon in the offset. Anything else is no time.
func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(layout, s); err == nil && t.Year() > 1970 {
			return t.UTC()
		}
	}
	return time.Time{}
}

func firstTime(ts ...string) time.Time {
	for _, s := range ts {
		if t := parseTime(s); !t.IsZero() {
			return t
		}
	}
	return time.Time{}
}
