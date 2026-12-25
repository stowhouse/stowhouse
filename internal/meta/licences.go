package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// LicenceEcosystems are the ecosystems whose packages declare a licence
// where stowhouse reads it: a hosted version's stored metadata, and what a
// proxy records of the files it caches (Artifact.Licences). Versions of
// the others are not in the licence report (ADR 0089) as declaring
// anything; their SBOMs are.
var LicenceEcosystems = []string{"npm", "pypi", "cargo", "rpm", "helm", "nuget", "conda", "rubygems", "composer", "conan", "apk", "ansible", "cran", "hex"}

// Bounds on what is recorded of one artifact's declared licences, which an
// upstream chooses.
const (
	// MaxDeclaredLicences bounds how many, and MaxDeclaredLicenceBytes
	// each: one more byte than an SPDX expression may have, so that a cut
	// one is not taken for an expression.
	MaxDeclaredLicences     = 64
	MaxDeclaredLicenceBytes = 4097
	// maxLicenceMetadataBytes bounds LicenceGroup.Metadata.
	maxLicenceMetadataBytes = 16 << 10
)

// DeclaredLicences returns l as Artifact.Licences records it: never nil,
// because it is known, bounded, and without what a text column cannot
// hold. A list that is too long ends in an entry that is no SPDX
// expression, so that it does not read as all there is.
func DeclaredLicences(l []string) []string {
	out := make([]string, 0, min(len(l), MaxDeclaredLicences))
	for i, s := range l {
		if i == MaxDeclaredLicences-1 && len(l) > MaxDeclaredLicences {
			return append(out, fmt.Sprintf("(and %d more)", len(l)-i))
		}
		s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
		if n := MaxDeclaredLicenceBytes; len(s) > n {
			for !utf8.RuneStart(s[n]) {
				n--
			}
			// A cut character leaves it shorter, and maybe valid.
			s = s[:n] + strings.Repeat("?", MaxDeclaredLicenceBytes-n)
		}
		out = append(out, s)
	}
	return out
}

// ErrLicenceReportTimeout is wrapped by the errors of LicenceReport's
// reads that took too long, and ErrTooManyLicences by ListLicenceGroups'
// when the repositories hold more than MaxLicenceGroups, or more text than
// MaxLicenceGroupBytes.
var (
	ErrLicenceReportTimeout = errors.New("meta: the licence report took too long")
	ErrTooManyLicences      = errors.New("meta: too many different licence declarations")
)

const (
	// MaxLicenceGroups bounds ListLicenceGroups, and so the memory of a
	// report: declarations are free text.
	MaxLicenceGroups = 20000
	// MaxLicenceGroupBytes bounds the text of those declarations: one may
	// have a quarter of a megabyte, and whoever publishes a package or an
	// SBOM writes it.
	MaxLicenceGroupBytes = 32 << 20
	// DefaultLicenceRowLimit is the page size of the listings when none is
	// given.
	DefaultLicenceRowLimit = 100
)

// LicenceKey names one declaration as one repository has it: the text as
// stored, which several licence names and spellings share a meaning with.
// Key is opaque.
type LicenceKey struct{ Repo, Key string }

// Declaration is what a package or a component declares as its licence, as
// stored and not interpreted.
type Declaration struct {
	// Licences are the declared licences. Nil means not recorded, for a
	// cached version; empty, that none is declared.
	Licences []string
	// Metadata is set instead for a hosted version: the members of its
	// HostedVersion.Metadata that its format reads licences from, as one
	// JSON object.
	Metadata []byte
	// Oversized is set instead of Metadata when that is too long to keep.
	Oversized bool
}

// LicenceGroup counts the versions, or the SBOM components, of one
// repository with the same declaration.
type LicenceGroup struct {
	LicenceKey
	Ecosystem string
	// SBOM is whether it counts components of SBOMs (as
	// ListLicensedComponents lists them) rather than versions (as
	// ListLicensedVersions does).
	SBOM bool
	Declaration
	Count int64
}

// LicensedVersion is one stored or cached version.
type LicensedVersion struct {
	Repo, Ecosystem, Name, Version string
	Declaration
}

// LicensedVersionCursor is a place in the order of ListLicensedVersions.
type LicensedVersionCursor struct{ Repo, Name, Version string }

// LicensedVersionFilter selects versions of repositories.
type LicensedVersionFilter struct {
	Repos []SBOMRepo
	// Keys, unless nil, are the declarations to list, of ListLicenceGroups'
	// groups that are not SBOM.
	Keys []LicenceKey
	// Name and Version, when set, return only versions of that package and
	// of that number, byte for byte.
	Name, Version string
	// After, when set, returns only versions after it.
	After *LicensedVersionCursor
	// Limit caps the number returned; DefaultLicenceRowLimit when it is not
	// positive.
	Limit int
}

// LicensedComponentCursor is a place in the order of
// ListLicensedComponents.
type LicensedComponentCursor struct {
	SBOMID  int64
	Ordinal int
	Repo    string
}

// LicensedComponentFilter selects components of SBOMs.
type LicensedComponentFilter struct {
	Repos []SBOMRepo
	// Keys is as LicensedVersionFilter.Keys, of SBOM groups. A key selects
	// the declaration in every one of Repos.
	Keys []LicenceKey
	// Name and Version, when set, return only components of SBOMs of that
	// package and of that version of one, byte for byte.
	Name, Version string
	After         *LicensedComponentCursor
	Limit         int
}

// LicenceReport reads what licences are declared across repositories (ADR
// 0089): by the versions that hosted repositories store and proxies have
// cached, of LicenceEcosystems, and by the components of the SBOMs that
// describe what the repositories hold (SBOMIndex). Each read is bounded
// in time and fails with ErrLicenceReportTimeout past it.
type LicenceReport interface {
	// ListLicenceGroups counts, by repository and declaration, in no
	// particular order.
	ListLicenceGroups(ctx context.Context, repos []SBOMRepo) ([]LicenceGroup, error)
	// ListLicensedVersions returns the versions f selects, by repository,
	// name and version in byte order.
	ListLicensedVersions(ctx context.Context, f LicensedVersionFilter) ([]LicensedVersion, error)
	// ListLicensedComponents returns the components f selects, newest SBOM
	// first (by ID descending), then by position in the document and
	// repository name. A component the SBOM repeats with the same name,
	// version, purl and licences comes once, as its first.
	ListLicensedComponents(ctx context.Context, f LicensedComponentFilter) ([]RepositoryComponent, error)
}

// declaringRepos returns those of repos whose versions declare licences,
// by name.
func declaringRepos(repos []SBOMRepo) []SBOMRepo {
	kept, _, _, _ := sbomRepoColumns(repos)
	kept = slices.DeleteFunc(kept, func(r SBOMRepo) bool {
		return r.Content != SBOMContentHosted && r.Content != SBOMContentCached || !slices.Contains(LicenceEcosystems, r.Ecosystem)
	})
	slices.SortFunc(kept, func(a, b SBOMRepo) int { return strings.Compare(a.Name, b.Name) })
	return kept
}

// keysOf returns the distinct keys of keys, those of repo alone unless it
// is "".
func keysOf(keys []LicenceKey, repo string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if repo == "" || k.Repo == repo {
			out = append(out, k.Key)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
