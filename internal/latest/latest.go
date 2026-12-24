// Package latest answers which version of a package in a hosted repository
// is the newest, and which of its files to download (ADR 0094):
// GET /api/v1/hosted/{repo}/packages/{name}/latest and .../latest/download,
// for a script that has curl and no package manager. The newest version is
// the newest in the order of the repository's format; the download is a
// redirect to the file's own path in the repository, which authorizes,
// judges, counts and audits it as it does a client's.
package latest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// maxFiles bounds the files read at once: of one version (a SNAPSHOT
	// keeps those of every build), or of the package.
	maxFiles = 20000
	// maxTried bounds the versions whose files are read one version at a
	// time, of a package with more than maxFiles.
	maxTried = 50
	// maxNamed bounds the files an error names.
	maxNamed = 20
)

// The errors of Find and Pick; each is wrapped with a message for the
// client.
var (
	// ErrInvalid is a query that has no answer in this repository,
	// whatever it holds.
	ErrInvalid = errors.New("invalid")
	// ErrNotFound is a package, or a version or file the query asks for,
	// that is not stored.
	ErrNotFound = errors.New("not found")
)

type clientError struct {
	kind error
	msg  string
}

func (e *clientError) Error() string { return e.msg }
func (e *clientError) Unwrap() error { return e.kind }

func invalid(format string, args ...any) error {
	return &clientError{ErrInvalid, fmt.Sprintf(format, args...)}
}

func notFound(format string, args ...any) error {
	return &clientError{ErrNotFound, fmt.Sprintf(format, args...)}
}

// Store is what this package reads of the metadata store.
type Store interface {
	ListHostedVersionSummaries(ctx context.Context, repo, name string) ([]meta.HostedVersionSummary, error)
	ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error)
	GetHostedDistTags(ctx context.Context, repo, name string) (map[string]string, error)
}

// Query says which version, and which of its files, is asked for.
type Query struct {
	// Prerelease lets a prerelease be the newest.
	Prerelease bool
	// Prefix, when not "", is what the version starts with, ending where
	// one of its parts does: "1" is 1.9 and not 10.0.
	Prefix string
	// File, when not "", is a pattern (path.Match) of the file's name, or,
	// with a '/', of its whole path.
	File string
	// Classifier and Extension are a Maven file's, "" for any that is not
	// auxiliary.
	Classifier, Extension string
	// Arch is the architecture of a .deb or .rpm, or "source", or the
	// platform of a conda package, a gem or a Terraform provider.
	Arch string
	// Distribution is one of an apt repository's.
	Distribution string
}

// Version is the version Find found.
type Version struct {
	// Name is the package as it is stored: a crate may be asked for by
	// another spelling.
	Name, Version string
	// Prerelease is whether the format's order calls it one.
	Prerelease bool
	// Deprecated is npm's deprecation message, or "".
	Deprecated string
	CreatedAt  time.Time
	// Files are those the query asks for, at least one, by path.
	Files []File
}

// File is a stored file.
type File struct {
	meta.HostedFile
	// Rel is its path below the repository, where a client downloads it.
	Rel string
	// Arch is a .deb's or .rpm's architecture, "source" for a source
	// package's file, or the platform of a conda package, a gem or a
	// Terraform provider ("linux_amd64").
	Arch string
	// Distribution and Component are an apt repository's.
	Distribution, Component string
	// Classifier and Extension are a Maven file's.
	Classifier, Extension string
}

// FileName is the last segment of the file's stored path.
func (f File) FileName() string { return f.Path[strings.LastIndexByte(f.Path, '/')+1:] }

// either names formats: "a", "a and b" or "a, b and c".
func either(formats []string) string {
	last := len(formats) - 1
	if last == 0 {
		return formats[0]
	}
	return strings.Join(formats[:last], ", ") + " and " + formats[last]
}

// check returns what of q the repository cannot answer.
func (q Query) check(repo config.Repository) error {
	switch repo.Format {
	case config.FormatGeneric:
		return invalid("repository %s is generic: its files have paths and no versions, so none is the latest; download a file by its path", repo.Name)
	case config.FormatOCI:
		return invalid("repository %s holds images: tags have no order, so none is the latest; pull the tag you mean", repo.Name)
	}
	only := func(param, value string, formats ...string) error {
		if value == "" || slices.Contains(formats, repo.Format) {
			return nil
		}
		return invalid("%s is for %s repositories; %s is %s", param, either(formats), repo.Name, repo.Format)
	}
	if err := errors.Join(
		only("classifier", q.Classifier, config.FormatMaven),
		only("extension", q.Extension, config.FormatMaven),
		only("arch", q.Arch, config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatConda, config.FormatRubyGems, config.FormatTerraform),
		only("distribution", q.Distribution, config.FormatApt),
	); err != nil {
		return err
	}
	if repo.Format == config.FormatApt && repo.Apt != nil {
		dists := repo.Apt.Distributions
		switch {
		case q.Distribution != "" && !slices.Contains(dists, q.Distribution):
			return invalid("%s is not one of the distributions of repository %s: %s", q.Distribution, repo.Name, strings.Join(dists, ", "))
		case q.Distribution == "" && len(dists) > 1:
			return invalid("repository %s has several distributions, each with a latest version of its own: name one with distribution= (%s)",
				repo.Name, strings.Join(dists, ", "))
		}
	}
	return nil
}

// Find returns the newest version of the package name in the hosted
// repository repo that q asks for and that has a file q asks for. name is
// as the repository stores it. Errors wrap ErrInvalid or ErrNotFound, or
// are the store's.
func Find(ctx context.Context, store Store, repo config.Repository, name string, q Query) (Version, error) {
	if err := q.check(repo); err != nil {
		return Version{}, err
	}
	sums, err := store.ListHostedVersionSummaries(ctx, repo.Name, name)
	if err != nil {
		return Version{}, err
	}
	if len(sums) == 0 {
		return Version{}, notFound("no package %s in repository %s", name, repo.Name)
	}
	var tags map[string]string
	if repo.Format == config.FormatNPM {
		if tags, err = store.GetHostedDistTags(ctx, repo.Name, name); err != nil {
			return Version{}, err
		}
	}
	releases, err := order(repo, name, sums, tags["latest"], q)
	if err != nil {
		return Version{}, err
	}
	found := func(rel release, files []File) Version {
		return Version{Name: name, Version: rel.version, Prerelease: rel.pre, Deprecated: rel.deprecated, CreatedAt: rel.created, Files: files}
	}
	// Mostly the newest has the file.
	files, err := versionFiles(ctx, store, repo, name, releases[0].stored)
	if err != nil {
		return Version{}, err
	}
	if files = q.choose(repo, files); len(files) > 0 {
		return found(releases[0], files), nil
	}
	if releases = releases[1:]; len(releases) == 0 {
		return Version{}, notFound("no version of %s has a file %s", name, q.fileWords())
	}
	byVersion, err := packageFiles(ctx, store, repo, name)
	if err != nil {
		return Version{}, err
	}
	for i, rel := range releases {
		var files []File
		switch {
		case byVersion != nil:
			for _, v := range rel.stored {
				files = append(files, byVersion[v]...)
			}
			sortByPath(files)
		case i == maxTried:
			return Version{}, invalid("none of the %d newest versions of %s has a file %s, and it has too many files to look through the older ones: name a line of versions with prefix=",
				maxTried+1, name, q.fileWords())
		default:
			if files, err = versionFiles(ctx, store, repo, name, rel.stored); err != nil {
				return Version{}, err
			}
		}
		if files = q.choose(repo, files); len(files) > 0 {
			return found(rel, files), nil
		}
	}
	return Version{}, notFound("no version of %s has a file %s", name, q.fileWords())
}

// packageFiles reads the files of every version of the package in one
// query, by stored version. It is nil when there are more than maxFiles.
func packageFiles(ctx context.Context, store Store, repo config.Repository, name string) (map[string][]File, error) {
	all, err := store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo.Name, Name: name, Limit: maxFiles + 1})
	if err != nil || len(all) > maxFiles {
		return nil, err
	}
	out := map[string][]File{}
	for _, f := range all {
		if d, ok := describe(repo, f); ok {
			out[f.Version] = append(out[f.Version], d)
		}
	}
	return out, nil
}

func sortByPath(files []File) {
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
}

// Pick returns the one file of v to download; with several it is an
// ErrInvalid naming them.
func (v Version) Pick(repo config.Repository) (File, error) {
	if len(v.Files) == 1 {
		return v.Files[0], nil
	}
	var names []string
	for _, f := range v.Files[:min(len(v.Files), maxNamed)] {
		n := f.FileName()
		if f.Component != "" {
			n = f.Path // One file name can be in two components.
		}
		names = append(names, n)
	}
	more := ""
	if n := len(v.Files) - len(names); n > 0 {
		more = fmt.Sprintf(" and %d more", n)
	}
	how := "file="
	switch repo.Format {
	case config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatConda, config.FormatRubyGems, config.FormatTerraform:
		how = "arch= or file="
	case config.FormatMaven:
		how = "extension=, classifier= or file="
	}
	return File{}, invalid("version %s of %s has %d files to choose from: %s%s; choose one with %s", v.Version, v.Name, len(v.Files), strings.Join(names, ", "), more, how)
}

// versionFiles reads the files of the stored versions of one release.
func versionFiles(ctx context.Context, store Store, repo config.Repository, name string, versions []string) ([]File, error) {
	var out []File
	read := 0
	for _, v := range versions {
		filter := meta.HostedFileFilter{Repo: repo.Name, Name: name, Version: v, Limit: meta.DefaultArtifactLimit}
		for {
			page, err := store.ListHostedFiles(ctx, filter)
			if err != nil {
				return nil, err
			}
			for _, f := range page {
				if d, ok := describe(repo, f); ok {
					out = append(out, d)
				}
			}
			if len(page) < filter.Limit {
				break
			}
			if read += len(page); read >= maxFiles {
				return nil, invalid("version %s of %s has more than %d files, too many to choose from", v, name, maxFiles)
			}
			filter.After = page[len(page)-1].Path
		}
	}
	sortByPath(out)
	return out, nil
}

// fileWords says which files q asks for, for a message.
func (q Query) fileWords() string {
	var ws []string
	for _, p := range [][2]string{{"distribution", q.Distribution}, {"arch", q.Arch}, {"classifier", q.Classifier}, {"extension", q.Extension}, {"file", q.File}} {
		if p[1] != "" {
			ws = append(ws, p[0]+"="+p[1])
		}
	}
	if len(ws) == 0 {
		return "to install (file= also finds sources, signatures and the like)"
	}
	return "for " + strings.Join(ws, ", ")
}

// source reports whether a file or a query is of a source package.
func source(arch string) bool {
	return arch == apt.SourceArchitecture || arch == "src" || arch == "nosrc"
}
