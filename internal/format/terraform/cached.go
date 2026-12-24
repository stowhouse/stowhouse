package terraform

import (
	"context"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/version"
)

// What other packages need to know of a repository's files: promotion, bundle
// import, the evaluation API and search.

// ErrArchive is wrapped by the errors of CheckStored that are about the
// archive, not about the blob store.
var ErrArchive = errArchive

// parseHosted parses p, the path of a file a hosted repository keeps.
func parseHosted(p string) (ref, bool) {
	f := parsePath(p)
	ok := f.kind == kindModuleFile || f.kind == kindProviderFile && f.host == "" && f.part == partZip
	return f, ok && f.path() == p
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps a file of version vers of name.
func HostedFilePath(name, vers, path string) bool {
	f, ok := parseHosted(path)
	return ok && f.name == name && f.version == vers
}

// CheckStored returns an error if the stored file d cannot be one that a
// hosted repository keeps at path.
func CheckStored(ctx context.Context, blobs blob.Store, d blob.Digest, path string) error {
	f, ok := parseHosted(path)
	if !ok {
		return badArchive("%.200q is not where a provider or a module is kept", path)
	}
	return checkStored(ctx, blobs, d, f)
}

// CachedZip returns the path at which a proxy serves the zip of a provider
// that it cached as filename, and at which a hosted repository keeps it. ok
// is false for a file that only comes with a zip.
func CachedZip(name, vers, filename string) (path string, ok bool) {
	p := providersDir + name + "/" + vers + "/" + filename
	_, ok = parseHosted(p)
	return p, ok
}

// ProviderZip returns the path of a provider's zip for a platform written
// "<os>_<arch>", in any repository.
func ProviderZip(name, vers, osArch string) string {
	return providersDir + name + "/" + vers + "/terraform-provider-" + typeName(name) + "_" + vers + "_" + osArch + zipSuffix
}

// Platform returns the platform, "<os>_<arch>", of the provider's zip that a
// hosted repository keeps at path; "" for another file.
func Platform(path string) string {
	f, ok := parseHosted(path)
	if !ok || f.kind != kindProviderFile {
		return ""
	}
	return f.platform.String()
}

// ModuleArchives returns the paths a module's archive may be at.
func ModuleArchives(name, vers string) []string {
	return []string{modulePath(name, vers, moduleTar), modulePath(name, vers, moduleZip)}
}

// IsModule reports whether name is a module's, and not a provider's.
func IsModule(name string) bool { return strings.Count(name, "/") == 2 }

var (
	_ format.CachedPackager = Format{}
	_ format.Describer      = Format{}
)

// CachedPackage implements format.CachedPackager.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	seg := strings.Split(key, "/")
	if len(seg) < 4 || seg[0] != "providers" {
		return nil, false
	}
	return []string{seg[1] + "/" + seg[2]}, false
}

// Describe implements format.Describer: a provider is described by the list
// of its versions, which says no more of it than the newest one.
func (f Format) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	names, _ := f.CachedPackage(config.Repository{}, key)
	if names == nil || key != versionsKey(names[0]) {
		return format.Description{}, false, nil
	}
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	vs, _, err := parseVersions(rc)
	if err != nil {
		return format.Description{}, false, err
	}
	return format.Description{Name: names[0], Version: newest(vs)}, true, nil
}

// newest returns the highest version, a release before any prerelease.
func newest(vs []providerVersion) string {
	best, name := version.SemVer{}, ""
	for _, v := range vs {
		p, err := version.ParseSemVer(v.Version)
		if err != nil {
			continue
		}
		if name == "" || (p.Pre == nil) != (best.Pre == nil) && p.Pre == nil || (p.Pre == nil) == (best.Pre == nil) && p.Compare(best) > 0 {
			best, name = p, v.Version
		}
	}
	return name
}

// PartName and PartVersion are what CheckNames finds a problem with.
const (
	PartName    = "name"
	PartVersion = "version"
)

// CheckNames returns what is wrong with a name, a provider's or a module's,
// and a version that a person typed, by part.
func CheckNames(name, vers string) map[string]string {
	out := map[string]string{}
	parts := strings.Split(name, "/")
	if _, ok := joinNames(parts); name == "" {
		out[PartName] = "Required."
	} else if !ok || len(parts) != 2 && len(parts) != 3 {
		out[PartName] = "Not a name: two parts for a provider or three for a module, separated by '/', of letters, digits, '-' and '_'."
	}
	if vers == "" {
		out[PartVersion] = "Required."
	} else if !validVersion(vers) {
		out[PartVersion] = "Not a version: use one such as 1.4.0 or 2.0.0-rc.1."
	}
	return out
}

// UploadPath returns where file, by its name, is uploaded to as a file of
// version vers of name. A module's archive may have any name.
func UploadPath(name, vers, file string) (path string, ok bool) {
	name = strings.ToLower(name)
	if !IsModule(name) {
		return CachedZip(name, vers, file)
	}
	archive := moduleZip
	if strings.HasSuffix(strings.ToLower(file), ".tar.gz") {
		archive = moduleTar
	}
	path = modulePath(name, vers, archive)
	return path, HostedFilePath(name, vers, path)
}
