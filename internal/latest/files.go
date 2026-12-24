package latest

import (
	"path"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ClientPath returns the path below a hosted repository of the format at
// which clients download f.
func ClientPath(format string, f meta.HostedFile) string {
	switch format {
	case config.FormatPyPI:
		return "files/" + f.Path
	case config.FormatCargo:
		return "api/v1/crates/" + f.Name + "/" + f.Version + "/download"
	}
	return f.Path
}

// describe reads what the path of a stored file says of it. ok is false
// for one the repository serves nowhere.
func describe(repo config.Repository, f meta.HostedFile) (d File, ok bool) {
	d = File{HostedFile: f, Rel: ClientPath(repo.Format, f)}
	switch repo.Format {
	case config.FormatMaven:
		// A name that says neither stays: file= finds it.
		d.Classifier, d.Extension, _, _ = maven.HostedVersionFile(f.Path, f.Name, f.Version)
	case config.FormatApt:
		if repo.Apt == nil {
			return File{}, false
		}
		a, ok := apt.ParseHostedPath(*repo.Apt, f.Path)
		if !ok {
			return File{}, false
		}
		d.Distribution, d.Component, d.Arch = a.Distribution, a.Component, a.Architecture
	case config.FormatConda, config.FormatAPK:
		d.Arch, _, _ = strings.Cut(f.Path, "/")
	case config.FormatRubyGems:
		_, d.Arch, _ = rubygems.SplitVersion(f.Version)
	case config.FormatTerraform:
		d.Arch = terraform.Platform(f.Path) // "" for a module's archive.
	case config.FormatRPM:
		base := strings.TrimSuffix(f.Path, ".rpm")
		if d.Arch = base[strings.LastIndexByte(base, '.')+1:]; source(d.Arch) {
			d.Arch = apt.SourceArchitecture
		}
	}
	return d, true
}

// choose returns the files of one version q asks for. Without File those
// that go with another (a POM beside a jar, a signature, a module's
// go.mod, a Conan recipe's binaries) and sources are left out unless q
// names them.
func (q Query) choose(repo config.Repository, files []File) []File {
	if repo.Format == config.FormatMaven {
		files = newestBuilds(files)
	}
	keep := func(ok func(File) bool) {
		files = slices.DeleteFunc(files, func(f File) bool { return !ok(f) })
	}
	if q.Distribution != "" {
		keep(func(f File) bool { return f.Distribution == q.Distribution })
	}
	if q.File != "" {
		whole := strings.Contains(q.File, "/")
		keep(func(f File) bool {
			name := f.FileName()
			if whole {
				name = f.Path
			}
			m, _ := path.Match(q.File, name) // The handler checked the pattern.
			return m
		})
	}
	switch repo.Format {
	case config.FormatGo:
		if q.File == "" {
			keep(func(f File) bool { return strings.HasSuffix(f.Path, ".zip") })
		}
	case config.FormatHelm:
		if q.File == "" {
			keep(func(f File) bool { return !strings.HasSuffix(f.Path, ".prov") })
		}
	case config.FormatConan:
		if q.File == "" {
			keep(func(f File) bool { return format.CountsAsDownload(config.FormatConan, f.Path) })
		}
	case config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatRubyGems, config.FormatTerraform:
		files = q.chooseArch(files)
	case config.FormatConda:
		files = q.chooseArch(files)
		if q.File == "" {
			files = newerKind(files)
		}
	case config.FormatMaven:
		files = q.chooseMaven(files)
	}
	return files
}

// chooseArch returns the packages for q.Arch, or those for every
// architecture ("all", "noarch", a gem's "ruby") when none is built for it.
func (q Query) chooseArch(files []File) []File {
	of := func(archs ...string) []File {
		var out []File
		for _, f := range files {
			if slices.Contains(archs, f.Arch) {
				out = append(out, f)
			}
		}
		return out
	}
	switch {
	case source(q.Arch):
		return of(apt.SourceArchitecture)
	case q.Arch != "":
		if exact := of(q.Arch); len(exact) > 0 {
			return exact
		}
		return of("all", "noarch", rubygems.AnyPlatform)
	case q.File != "":
		return files
	}
	return slices.DeleteFunc(files, func(f File) bool { return source(f.Arch) })
}

// newerKind leaves out the .tar.bz2 of a conda build that has a .conda too:
// they hold the same, and clients take the .conda.
func newerKind(files []File) []File {
	has := map[string]bool{}
	for _, f := range files {
		has[f.Path] = true
	}
	return slices.DeleteFunc(files, func(f File) bool {
		stem, old := strings.CutSuffix(f.Path, conda.ExtTarBz2)
		return old && has[stem+conda.ExtConda]
	})
}

// chooseMaven returns the files with q's classifier and extension.
func (q Query) chooseMaven(files []File) []File {
	if q.File != "" && q.Classifier == "" && q.Extension == "" {
		return files
	}
	var main, described []File
	for _, f := range files {
		switch {
		case f.Classifier != q.Classifier || q.Extension != "" && f.Extension != q.Extension:
		case q.Extension != "":
			main = append(main, f)
		case signature(f.Extension) || f.Extension == "":
		case f.Classifier == "" && (f.Extension == "pom" || f.Extension == "module"):
			if f.Extension == "pom" {
				described = append(described, f)
			}
		default:
			main = append(main, f)
		}
	}
	if len(main) > 0 || q.Classifier != "" {
		return main
	}
	return described // A parent or a BOM is its POM.
}

// signature reports whether a file with the extension ext signs another.
func signature(ext string) bool {
	return strings.HasSuffix(ext, ".asc") || strings.HasSuffix(ext, ".sigstore.json") || strings.HasSuffix(ext, ".sigstore")
}

// newestBuilds leaves, of the files of a SNAPSHOT's builds, the newest of
// each classifier and extension, which is what the version's
// maven-metadata.xml sends a client to.
func newestBuilds(files []File) []File {
	type kind struct{ classifier, extension string }
	type build struct {
		at    int
		build maven.SnapshotBuild
	}
	newest := map[kind]build{}
	for i, f := range files {
		_, _, b, ok := maven.HostedVersionFile(f.Path, f.Name, f.Version)
		if !ok {
			continue
		}
		k := kind{f.Classifier, f.Extension}
		if n, ok := newest[k]; !ok || b.Newer(n.build) {
			newest[k] = build{i, b}
		}
	}
	out := files[:0:0]
	for i, f := range files {
		if n, ok := newest[kind{f.Classifier, f.Extension}]; !ok || n.at == i {
			out = append(out, f)
		}
	}
	return out
}
