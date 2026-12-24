// Package lockfile reads which package versions a lockfile installs, for
// `stowhouse policy explain` (ADR 0091): npm's package-lock.json, pnpm's
// pnpm-lock.yaml, uv.lock, poetry.lock, a pinned requirements.txt, go.sum,
// Cargo.lock, Gemfile.lock, composer.lock and conan.lock.
//
// A lockfile may come from anyone who can open a pull request. The readers
// bound its size, its nesting and the number of its packages, take nothing
// they do not follow for something else, and never pass on a URL of it,
// which may hold a password. What they leave out of the packages, they
// say: a dependency from another registry, from git, a file or the project
// itself is Skipped, not dropped.
package lockfile

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// Format is a kind of lockfile.
type Format string

// Formats.
const (
	NPM          Format = "package-lock"
	PNPM         Format = "pnpm-lock"
	UV           Format = "uv"
	Poetry       Format = "poetry"
	Requirements Format = "requirements"
	GoSum        Format = "go.sum"
	Cargo        Format = "cargo"
	Gemfile      Format = "gemfile"
	Composer     Format = "composer"
	Conan        Format = "conan"
)

// Limits of one lockfile. The largest ones in public projects are a few
// MiB with some ten thousand packages.
const (
	MaxBytes    = 16 << 20
	MaxPackages = 50_000
)

// reader reads b into r.
type reader func(b []byte, r *result) error

var formats = map[Format]struct {
	ecosystem string
	// hosts are the registries the format's packages come from by default.
	hosts []string
	read  reader
}{
	NPM:          {config.FormatNPM, []string{"registry.npmjs.org", "registry.yarnpkg.com"}, readNPM},
	PNPM:         {config.FormatNPM, []string{"registry.npmjs.org", "registry.yarnpkg.com"}, readPNPM},
	UV:           {config.FormatPyPI, []string{"pypi.org"}, readUV},
	Poetry:       {config.FormatPyPI, []string{"pypi.org"}, readPoetry},
	Requirements: {config.FormatPyPI, nil, readRequirements},
	GoSum:        {config.FormatGo, nil, readGoSum},
	Cargo:        {config.FormatCargo, []string{"index.crates.io"}, readCargo},
	Gemfile:      {config.FormatRubyGems, []string{"rubygems.org", "index.rubygems.org"}, readGemfile},
	Composer:     {config.FormatComposer, []string{"packagist.org"}, readComposer},
	Conan:        {config.FormatConan, nil, readConan},
}

// Formats returns the formats there are, sorted.
func Formats() []Format {
	out := make([]Format, 0, len(formats))
	for f := range formats {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// Detect returns the format a file of this name has.
func Detect(name string) (Format, bool) {
	base := path.Base(strings.ReplaceAll(name, `\`, "/"))
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json":
		return NPM, true
	case "pnpm-lock.yaml":
		return PNPM, true
	case "uv.lock":
		return UV, true
	case "poetry.lock":
		return Poetry, true
	case "go.sum":
		return GoSum, true
	case "Cargo.lock":
		return Cargo, true
	case "Gemfile.lock", "gems.locked":
		return Gemfile, true
	case "composer.lock":
		return Composer, true
	case "conan.lock":
		return Conan, true
	}
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return Requirements, true
	}
	return "", false
}

// Skipped is a dependency that is no version of a registry's package, or
// not of a registry the caller asked about.
type Skipped struct {
	// Name is the dependency, as the lockfile spells it.
	Name string `json:"name"`
	// Reason says what it is instead.
	Reason string `json:"reason"`
}

// Lockfile is what a lockfile installs.
type Lockfile struct {
	// Packages are the versions, each once.
	Packages []coord.Coordinates
	Skipped  []Skipped
}

// ErrInvalid is wrapped by the error for a lockfile that cannot be read:
// malformed, over a limit or of a version not supported.
var ErrInvalid = errors.New("lockfile not understood")

// Read reads a lockfile. A package whose registry the lockfile names is
// Skipped unless that is the ecosystem's public one or on one of hosts
// ("registry.example.com" or "registry.example.com:8443").
func Read(f Format, in io.Reader, hosts ...string) (Lockfile, error) {
	d, ok := formats[f]
	if !ok {
		return Lockfile{}, fmt.Errorf("lockfile: no format %q", f)
	}
	b, err := io.ReadAll(io.LimitReader(in, MaxBytes+1))
	if err != nil {
		return Lockfile{}, fmt.Errorf("lockfile: %w", err)
	}
	if len(b) > MaxBytes {
		return Lockfile{}, fmt.Errorf("%w: larger than %d MiB", ErrInvalid, MaxBytes>>20)
	}
	r := &result{ecosystem: d.ecosystem, hosts: d.hosts, seen: map[coord.Coordinates]bool{}}
	for _, h := range hosts {
		r.hosts = append(r.hosts[:len(r.hosts):len(r.hosts)], strings.ToLower(h))
	}
	if err := d.read(b, r); err != nil {
		return Lockfile{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return r.out, nil
}

// result collects what a reader finds.
type result struct {
	ecosystem string
	hosts     []string
	seen      map[coord.Coordinates]bool
	out       Lockfile
}

func (r *result) full() error {
	if len(r.out.Packages)+len(r.out.Skipped) >= MaxPackages {
		return fmt.Errorf("more than %d packages", MaxPackages)
	}
	return nil
}

// add adds a version of the ecosystem's packages.
func (r *result) add(name, version string) error {
	c := coord.Coordinates{Ecosystem: r.ecosystem, Name: name, Version: version}
	if err := c.Validate(); err != nil {
		return err
	}
	// '#' separates a file from the coordinates in a request, and no
	// registry has it in a name or a version. A Composer branch's commit
	// and a Conan recipe revision are such files.
	plain := version
	if r.ecosystem == config.FormatComposer || r.ecosystem == config.FormatConan {
		plain, _, _ = strings.Cut(version, "#")
	}
	if plain == "" || strings.Contains(name+plain, "#") {
		return fmt.Errorf("package %q has no valid version: %q", name, version)
	}
	if r.seen[c] {
		return nil
	}
	if err := r.full(); err != nil {
		return err
	}
	r.seen[c] = true
	r.out.Packages = append(r.out.Packages, c)
	return nil
}

// skip adds a dependency that is not asked about.
func (r *result) skip(name, reason string) error {
	if err := r.full(); err != nil {
		return err
	}
	r.out.Skipped = append(r.out.Skipped, Skipped{Name: name, Reason: reason})
	return nil
}

// from adds the version when the registry at the URL source is one of r's,
// and skips it otherwise. An empty source is the ecosystem's default.
func (r *result) from(source, name, version string) error {
	if source == "" {
		return r.add(name, version)
	}
	what := cmp.Or(name, "a package")
	u, err := url.Parse(source)
	switch {
	case err != nil || u.Host == "" && u.Scheme != "file":
		return r.skip(what, "from a source that is not a URL")
	case strings.HasPrefix(u.Scheme, "git") || u.Scheme == "ssh":
		return r.skip(what, "from git at "+u.Host)
	case u.Scheme == "file":
		return r.skip(what, "from a local file")
	case u.Scheme != "https" && u.Scheme != "http":
		return r.skip(what, "from a source that is no registry")
	case !slices.Contains(r.hosts, strings.ToLower(u.Host)):
		return r.skip(what, "from another registry or a URL at "+u.Host)
	}
	return r.add(name, version)
}

// fromNPM is from for a package of npm's, whose source is an archive and
// not a registry: one of another package or version is not what the
// lockfile says it is.
func (r *result) fromNPM(source, name, version string) error {
	u, err := url.Parse(source)
	if source != "" && err == nil && slices.Contains(r.hosts, strings.ToLower(u.Host)) && !isArchiveOf(u.Path, name, version) {
		return r.skip(name, "from a URL at "+u.Host+" that is not the archive of "+name+"@"+version)
	}
	return r.from(source, name, version)
}

// isArchiveOf reports whether p is where a registry has the archive of
// version of the package name: "<name>/-/<file>-<version>.tgz", the file
// being the name with or without its scope, or, as GitHub Packages has it,
// below "download/<name>/<version>/".
func isArchiveOf(p, name, version string) bool {
	_, base, scoped := strings.Cut(name, "/")
	if !scoped {
		base = name
	}
	return strings.HasSuffix(p, "/"+name+"/-/"+base+"-"+version+".tgz") || strings.HasSuffix(p, "/"+name+"/-/"+name+"-"+version+".tgz") ||
		strings.HasPrefix(p, "/download/"+name+"/"+version+"/")
}

const local = "the project itself or a local dependency"
