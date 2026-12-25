package evaluate

import (
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/mod/module"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	"github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Item is one version to evaluate, or one file of it.
type Item struct {
	Coordinates coord.Coordinates
	// File narrows the question to one file of the version: a Maven
	// version's by its name, a PyPI release's by its name. An apt or rpm
	// repository finds a version by nothing else than the path of its
	// package file, which is then required. A Terraform provider's is the
	// zip for one platform, and of a Composer branch it is the commit, without
	// which the one it is at now is asked about.
	File string
}

// ParseItem parses "<ecosystem>:<name>@<version>", or that followed by
// "#<file>".
func ParseItem(s string) (Item, error) {
	cs, file, hasFile := strings.Cut(s, "#")
	c, err := coord.Parse(cs)
	switch {
	case err != nil:
		return Item{}, err
	case c.Version == "":
		return Item{}, fmt.Errorf("%w: %q has no version", coord.ErrInvalid, s)
	case hasFile && file == "":
		return Item{}, fmt.Errorf("%w: %q has an empty file after '#'", coord.ErrInvalid, s)
	}
	return Item{Coordinates: c, File: file}, nil
}

// String is the form ParseItem reads.
func (i Item) String() string {
	if i.File == "" {
		return i.Coordinates.String()
	}
	return i.Coordinates.String() + "#" + i.File
}

// mount is the path repo is served under.
func mount(repo config.Repository) string {
	if repo.Format == config.FormatOCI {
		return oci.MountPath(repo.Name)
	}
	return format.MountPath(repo.Name)
}

// check returns why it cannot be asked of a repository of repo's format,
// or nil.
func (i Item) check(repo config.Repository) error {
	eco := repo.Ecosystem()
	switch {
	case repo.Format == config.FormatGeneric:
		return fmt.Errorf("repository %s is generic: its files have no versions to evaluate", repo.Name)
	case i.Coordinates.Ecosystem != eco:
		return fmt.Errorf("%s: repository %s serves %s packages", i, repo.Name, eco)
	}
	switch repo.Format {
	case config.FormatApt, config.FormatRPM:
		if i.File == "" {
			return fmt.Errorf("%s: name the package file by its path below the repository, after '#'", i)
		}
	case config.FormatMaven, config.FormatPyPI, config.FormatTerraform:
	case config.FormatComposer:
		if i.File != "" && !version.ComposerBranch(i.Coordinates.Version) {
			return fmt.Errorf("%s: only a branch has a commit after '#'; leave it out", i)
		}
	case config.FormatConan: // The recipe revision.
	case config.FormatAPK: // The path below a proxy of several branches.
	default:
		if i.File != "" {
			return fmt.Errorf("%s: a version of an %s repository has one file; leave '#%s' out", i, eco, i.File)
		}
	}
	return nil
}

// path is the path, below the mount of a repository of i's format, of the
// file an install of i downloads, escaped. ok is false for a name or a
// version no path of the format spells, which no repository can have. For
// a PyPI release without a File it is not called: see pypiFiles.
func (i Item) path() (p string, ok bool) {
	p, ok = i.rel()
	for seg := range strings.SplitSeq(p, "/") {
		// No name or version makes a path that leaves the mount.
		if u, err := url.PathUnescape(seg); err != nil || u == "." || u == ".." {
			return "", false
		}
	}
	return p, ok
}

func (i Item) rel() (p string, ok bool) {
	c := i.Coordinates
	switch c.Ecosystem {
	case config.FormatNPM:
		_, tarball, _, _ := npm.CachedPaths(c.Name, c.Version)
		return tarball, true
	case config.FormatGo:
		// Every file of a module version is judged alike; the zip is what
		// a build needs.
		m, err := module.EscapePath(c.Name)
		if err != nil {
			return "", false
		}
		v, err := module.EscapeVersion(c.Version)
		return m + "/@v/" + v + ".zip", err == nil
	case config.FormatCargo:
		return "api/v1/crates/" + url.PathEscape(c.Name) + "/" + url.PathEscape(c.Version) + "/download", true
	case config.FormatMaven:
		file := i.File
		if file == "" {
			file = mavenFile(i.Coordinates, ".jar")
		}
		p, _, ok := maven.CachedFilePath(c.Name, c.Version, file)
		return p, ok
	case config.FormatHelm:
		return escapeSegments(helm.HostedChartPath(c.Name, c.Version)), true
	case config.FormatNuGet:
		return escapeSegments(nuget.HostedPackagePath(nuget.NormalizeID(c.Name), nuget.NormalizeVersion(c.Version))), true
	case config.FormatOCI:
		return escapeSegments(c.Name) + "/manifests/" + url.PathEscape(c.Version), true
	case config.FormatApt, config.FormatRPM:
		return escapeSegments(i.File), true
	case config.FormatAPK:
		if i.File != "" {
			return escapeSegments(i.File), true
		}
		p, ok := apk.VersionPath(c.Name, c.Version)
		return escapeSegments(p), ok
	case config.FormatConda:
		file := i.File
		if file == "" {
			file = condaFile(c, conda.ExtConda)
		}
		p, _, ok := conda.FileOf(c.Name, c.Version, file)
		return escapeSegments(p), ok
	case config.FormatRubyGems:
		p, _, ok := rubygems.FileOf(c.Name, c.Version)
		return escapeSegments(p), ok
	case config.FormatTerraform:
		c.Name = format.NormalizePackage(c.Ecosystem, c.Name)
		p := terraformFiles(c)[0]
		if i.File != "" {
			p = p[:strings.LastIndexByte(p, '/')+1] + i.File
		}
		return escapeSegments(p), terraform.HostedFilePath(c.Name, c.Version, p)
	case config.FormatComposer:
		if i.File != "" {
			c.Version += "#" + i.File
		}
		return composer.VersionPath(format.NormalizePackage(c.Ecosystem, c.Name), c.Version)
	case config.FormatConan:
		if i.File != "" {
			c.Version += "#" + i.File
		}
		return conan.VersionPath(c.Name, c.Version)
	case config.FormatAnsible:
		return ansible.UploadPath(c.Name, c.Version)
	case config.FormatCRAN:
		// The source package; a binary is another file of the version.
		return cran.SourcePath(c.Name, c.Version)
	case config.FormatHex:
		return hex.TarballPath(c.Name, c.Version)
	case config.FormatPub:
		return pub.UploadPath(c.Name, c.Version)
	case config.FormatSwift:
		return swift.UploadPath(format.NormalizePackage(c.Ecosystem, c.Name), c.Version)
	case config.FormatPyPI:
		release, ok := version.PEP440Release(c.Version)
		if !ok {
			return "", false
		}
		f, ok := pypi.CachedFileOf(pypiProject(c), release, i.File)
		return f.Proxy, ok
	}
	return "", false
}

// mavenFile is the name of c's file with the extension ext.
func mavenFile(c coord.Coordinates, ext string) string {
	_, artifact, _ := strings.Cut(c.Name, ":")
	return artifact + "-" + c.Version + ext
}

// condaFile is the name of c's file with the extension ext, "" for a
// version that names no build.
func condaFile(c coord.Coordinates, ext string) string {
	vers, build, _, ok := conda.SplitVersion(c.Version)
	if !ok {
		return ""
	}
	return c.Name + "-" + vers + "-" + build + ext
}

// terraformFiles are the paths of c's files to ask about when none is named,
// in order: a module's archive, or a provider's zip for the platforms most
// have, as which there are is not known without asking.
func terraformFiles(c coord.Coordinates) []string {
	if terraform.IsModule(c.Name) {
		return terraform.ModuleArchives(c.Name, c.Version)
	}
	var out []string
	for _, p := range []string{"linux_amd64", "linux_arm64", "darwin_arm64", "windows_amd64"} {
		out = append(out, terraform.ProviderZip(c.Name, c.Version, p))
	}
	return out
}

// pypiProject is the normalized name of c's project.
func pypiProject(c coord.Coordinates) string {
	return format.NormalizePackage(config.FormatPyPI, c.Name)
}

// escapeSegments escapes the segments of p.
func escapeSegments(p string) string {
	segs := strings.Split(p, "/")
	for n, s := range segs {
		segs[n] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
