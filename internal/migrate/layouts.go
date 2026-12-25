package migrate

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/format/cargo"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/generic"
	"github.com/stowhouse/stowhouse/internal/format/goproxy"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	"github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// A layout replays the content of one format: where the source keeps a file
// decides what it is of, and the bytes, once checked, what is stored of it.
// A format is added with an entry in layouts and in the source's format
// table (source.go).
type layout interface {
	// place says what f is, from its listing alone.
	place(f SourceFile) placement
	// build returns the records of a unit whose files are stored, and
	// what the package search shows of it (no name: nothing). An error
	// that is not fatal is about the unit's content.
	build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error)
}

// finisher is a layout with units that are known only once the listing has
// been read. finish passes them to emit.
type finisher interface {
	finish(ctx context.Context, r *repoRun, emit func(*unit) error) error
}

// placement is what a layout makes of a listed file.
type placement struct {
	// generated: an index, checksum or signature the target makes itself.
	generated bool
	// unsupported says why the file has no place in the target.
	unsupported string
	// deferred: the layout keeps the file for finish.
	deferred bool
	// key names the unit the file is written with; consecutive files of
	// one key are. name and version are what the unit is of, "" when only
	// the content says.
	key, name, version string
	// target is the file's path in the target, or guesses the paths it
	// may have when only the content says. Finding the content under a
	// guess is proof enough; not finding it is none.
	target  string
	guesses []string
	// ref: the file is not copied, its checksums are what the target's
	// own must be (a go.mod beside a module zip).
	ref bool
	// image is set for a manifest of an image, which oci.go replays.
	image *imageRef
}

// unit is what is written, or refused, together: a version with files, one
// file, an image tag, the dist-tags of a package.
type unit struct {
	name, version string
	files         []*placed
	image         *imageRef
	// tags of an npm package: a unit without files.
	tags map[string]string
	// bytes are those an image brought.
	bytes int64
}

type placed struct {
	SourceFile
	placement
	st *stored
}

// errUnsupported wraps the refusal of content the target has no place for.
var errUnsupported = errors.New("not supported")

// layouts are the formats whose content is replayed.
var layouts = map[string]func(product string, target config.Repository) layout{
	config.FormatNPM:     func(string, config.Repository) layout { return &npmLayout{names: map[string]bool{}} },
	config.FormatPyPI:    func(string, config.Repository) layout { return pypiLayout{} },
	config.FormatMaven:   func(string, config.Repository) layout { return mavenLayout{} },
	config.FormatGo:      func(string, config.Repository) layout { return goLayout{} },
	config.FormatCargo:   func(string, config.Repository) layout { return &cargoLayout{seen: map[string]string{}} },
	config.FormatHelm:    func(string, config.Repository) layout { return &helmLayout{} },
	config.FormatConda:   func(string, config.Repository) layout { return condaLayout{} },
	config.FormatAnsible: func(string, config.Repository) layout { return ansibleLayout{} },
	config.FormatCRAN:    func(string, config.Repository) layout { return cranLayout{} },
	config.FormatHex:     func(string, config.Repository) layout { return hexLayout{} },
	config.FormatApt:     func(_ string, t config.Repository) layout { return &aptLayout{target: t} },
	config.FormatRPM:     func(string, config.Repository) layout { return rpmLayout{} },
	config.FormatGeneric: func(string, config.Repository) layout { return genericLayout{} },
	config.FormatOCI:     func(product string, _ config.Repository) layout { return ociLayout{product: product} },
}

// version returns the record of version u.version of u.name with metadata
// and the unit's stored files.
func (r *repoRun) version(u *unit, metadata []byte, files ...meta.HostedFile) *record.HostedVersion {
	at, by := r.o.Now(), r.actor("")
	for i, f := range files {
		if i == 0 || f.CreatedAt.Before(at) {
			at, by = f.CreatedAt, f.CreatedBy
		}
	}
	return record.FromHostedVersion(meta.HostedVersion{Repo: r.target.Name, Name: u.name, Version: u.version, Metadata: metadata, CreatedAt: at, CreatedBy: by}, files)
}

// file is f as the target stores it at path.
func (r *repoRun) file(f *placed, path, contentType string) meta.HostedFile {
	return meta.HostedFile{Repo: r.target.Name, Path: path, Digest: f.st.digest, Size: f.st.size, ContentType: contentType,
		SHA1: f.st.sha1, SHA512: f.st.sha512, CreatedAt: r.when(f.Modified), CreatedBy: r.actor(f.By)}
}

func baseName(path string) string { return path[strings.LastIndexByte(path, '/')+1:] }

// npm: <package>/-/<file>.tgz, and what the package's packument says of the
// version.
type npmLayout struct {
	mu    sync.Mutex
	names map[string]bool
}

func (l *npmLayout) place(f SourceFile) placement {
	name, ver, ok := npm.ParseTarballPath(f.Path)
	if !ok && name != "" && f.Version != "" && strings.HasSuffix(f.Path, ".tgz") {
		// A tarball published under a name of its own.
		ver, ok = f.Version, true
	}
	switch {
	case ok:
	case strings.HasPrefix(f.Path, ".npm/"), !strings.Contains(f.Path, "/-/") && !strings.HasSuffix(f.Path, ".tgz"):
		return placement{generated: true} // A packument.
	default:
		return placement{unsupported: "it is not where a registry keeps a tarball"}
	}
	_, _, _, target := npm.CachedPaths(name, ver)
	return placement{key: name + "\x00" + ver, name: name, version: ver, target: target}
}

func (l *npmLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	if u.tags != nil {
		var out []record.Record
		for tag, ver := range u.tags {
			out = append(out, &record.HostedDistTag{Repo: r.target.Name, Name: u.name, Tag: tag, Version: ver})
		}
		return out, format.Description{}, nil
	}
	doc, err := r.packument(ctx, u.name)
	if err != nil {
		return nil, format.Description{}, fmt.Errorf("reading its packument: %w", err)
	}
	cv, err := npm.ReadCachedVersion(bytes.NewReader(doc), u.name, u.version)
	switch {
	case err != nil:
		return nil, format.Description{}, err
	case !cv.Found:
		return nil, format.Description{}, errors.New("the source's packument does not list the version")
	}
	f := u.files[0]
	md, err := cv.Manifest(u.name, u.version, f.st.sha1, f.st.sha512)
	if err != nil {
		return nil, format.Description{}, err
	}
	if !cv.Published.IsZero() {
		f.Modified = cv.Published
	}
	v := r.version(u, md, r.file(f, f.target, "application/octet-stream"))
	v.Deprecated = cv.Deprecated
	return []record.Record{v}, npm.Describe(u.name, u.version, md), nil
}

// arrived has the dist-tags of a package the target holds a version of
// compared, when every version was there already too: they move between
// runs.
func (l *npmLayout) arrived(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.names[name] = true
}

func (l *npmLayout) finish(ctx context.Context, r *repoRun, emit func(*unit) error) error {
	for _, name := range sortedKeys(l.names) {
		doc, err := r.packument(ctx, name)
		if err == nil {
			var tags map[string]string
			var unusable []string
			if tags, unusable, err = npm.ReadDistTags(bytes.NewReader(doc)); err == nil {
				for _, t := range unusable {
					r.item(StatusUnsupported, name+"@"+t, "a dist-tag may not be named like that here", 0)
				}
				if len(tags) == 0 {
					continue
				}
				if err := emit(&unit{name: name, tags: tags}); err != nil {
					return err
				}
				continue
			}
		}
		if fatal(err) {
			return err
		}
		r.item(StatusFailed, name, "reading its dist-tags: "+oneLine(err), 0)
	}
	return nil
}

// PyPI: the file name says which release a file is of, the source's
// component where it is known.
type pypiLayout struct{}

func (pypiLayout) place(f SourceFile) placement {
	file := baseName(f.Path)
	lower := strings.ToLower(file)
	switch {
	case strings.HasPrefix(f.Path, ".pypi/"), strings.HasPrefix(f.Path, "simple/"), strings.HasSuffix(lower, ".html"), strings.HasSuffix(lower, ".metadata"):
		return placement{generated: true}
	case strings.HasSuffix(lower, ".asc"):
		return placement{unsupported: "a hosted repository keeps no detached signatures"}
	}
	project, ver, ok := pypi.ProjectOfFile(file)
	if p, valid := pypi.NormalizeProject(f.Name); valid && f.Version != "" {
		if v, vok := pypi.ReleaseVersion(f.Version); vok {
			project, ver, ok = p, v, true
		}
	}
	if !ok {
		return placement{unsupported: "its name does not say which release it is of"}
	}
	cf, ok := pypi.CachedFileOf(project, ver, file)
	if !ok {
		return placement{unsupported: "a hosted repository takes wheels and .tar.gz or .zip source distributions named after their release"}
	}
	return placement{key: project + "\x00" + ver, name: project, version: ver, target: cf.Stored}
}

func (pypiLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	f := u.files[0]
	md, desc, err := pypi.ReadReplayedMetadata(ctx, r.o.Blobs, f.st.digest, f.st.size, u.name, u.version, baseName(f.Path))
	if err != nil {
		return nil, desc, inStore("metadata of "+f.Path, err)
	}
	return []record.Record{r.version(u, md, r.unitFiles(u, func(*placed) string { return pypi.ReleaseContentType })...)}, desc, nil
}

// unitFiles are the unit's files at their targets.
func (r *repoRun) unitFiles(u *unit, contentType func(*placed) string) []meta.HostedFile {
	out := make([]meta.HostedFile, 0, len(u.files))
	for _, f := range u.files {
		if f.st != nil {
			out = append(out, r.file(f, f.target, contentType(f)))
		}
	}
	return out
}

// Maven: the source's layout is the target's.
type mavenLayout struct{}

func (mavenLayout) place(f SourceFile) placement {
	mf, ok := maven.ParseRepositoryFile(f.Path)
	switch {
	case !ok && (strings.HasPrefix(f.Path, ".index/") || strings.HasPrefix(f.Path, ".meta/")):
		return placement{generated: true}
	case !ok:
		return placement{unsupported: "it is not a file of a Maven artifact's version"}
	case mf.Generated:
		return placement{generated: true}
	}
	return placement{key: mf.Name + "\x00" + mf.Version, name: mf.Name, version: mf.Version, target: f.Path}
}

func (mavenLayout) build(_ context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	files := r.unitFiles(u, func(f *placed) string {
		mf, _ := maven.ParseRepositoryFile(f.Path)
		return mf.ContentType
	})
	return []record.Record{r.version(u, []byte("{}"), files...)}, format.Description{Name: u.name, Version: u.version}, nil
}

// Go: the zip is the version. Its go.mod is taken from it, and must be the
// one the source serves beside it.
type goLayout struct{}

func (goLayout) place(f SourceFile) placement {
	v, ok := goproxy.ParseVersionFile(f.Path)
	if !ok {
		if strings.HasSuffix(f.Path, "/@v/list") || strings.HasSuffix(f.Path, "/@latest") {
			return placement{generated: true}
		}
		return placement{unsupported: "it is not a file of a module version a hosted repository takes"}
	}
	p := placement{key: v.Module + "\x00" + v.Version, name: v.Module, version: v.Version, target: f.Path}
	switch v.Ext {
	case ".info":
		return placement{generated: true}
	case ".mod":
		p.ref = true
	}
	return p
}

func (goLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	var desc format.Description
	var archive, mod *placed
	for _, f := range u.files {
		if f.ref {
			mod = f
		} else {
			archive = f
		}
	}
	gomod, md, err := goproxy.ReadReplayedZip(ctx, r.o.Blobs, archive.st.digest, u.name, u.version)
	if err != nil {
		return nil, desc, err
	}
	want := Checksums{}
	size := int64(-1)
	if mod != nil {
		want, size = mod.Sums, mod.Size
	}
	cr := newCheckedReader(bytes.NewReader(gomod), want, size, goproxy.MaxZipBytes)
	var d blob.Digest
	copy(d[:], want.SHA256)
	info, err := r.o.Blobs.Put(ctx, cr, d)
	switch {
	case cr.err != nil || errors.Is(err, blob.ErrDigestMismatch):
		return nil, desc, errors.New("the go.mod in the zip is not the one the source serves for the version")
	case err != nil:
		return nil, desc, inStore("storing go.mod", err)
	}
	modFile := &placed{SourceFile: archive.SourceFile, st: &stored{digest: info.Digest, size: info.Size, sha1: cr.sha1.Sum(nil), sha512: cr.sha512.Sum(nil), pin: info.Pin}}
	r.pin(info.Digest, info.Pin)
	return []record.Record{r.version(u, md,
		r.file(modFile, strings.TrimSuffix(archive.target, ".zip")+".mod", goproxy.ModContentType),
		r.file(archive, archive.target, goproxy.ZipContentType))}, format.Description{Name: u.name, Version: u.version}, nil
}

// Cargo: the crate file, and the version's line of the source's index.
type cargoLayout struct {
	mu sync.Mutex
	// seen are the spelling of each crate and the versions of it in this
	// run, for the conflicts the target's own check has not seen yet.
	seen map[string]string
}

func (l *cargoLayout) place(f SourceFile) placement {
	file := baseName(f.Path)
	name, ver := f.Name, f.Version
	path, ok := cargo.HostedCratePath(name, ver)
	if !strings.HasSuffix(file, ".crate") && (!ok || file != "download") {
		return placement{generated: true} // The index, and what is made from it.
	}
	if !ok {
		stem := strings.TrimSuffix(file, ".crate")
		for i := range len(stem) {
			if stem[i] != '-' {
				continue
			}
			if path, ok = cargo.HostedCratePath(stem[:i], stem[i+1:]); ok {
				name, ver = stem[:i], stem[i+1:]
				break
			}
		}
	}
	if !ok {
		return placement{unsupported: "its name does not say which version of a crate it is"}
	}
	return placement{key: name + "\x00" + ver, name: name, version: ver, target: path}
}

func (l *cargoLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	var desc format.Description
	index, err := r.doc(ctx, r.src.CargoIndex(r.source, cargo.IndexPath(u.name)))
	if err != nil {
		return nil, desc, fmt.Errorf("reading its index: %w", err)
	}
	f := u.files[0]
	c, err := cargo.ReadReplayedCrate(ctx, r.o.Blobs, f.st.digest, bytes.NewReader(index), u.name, u.version)
	switch {
	case errors.Is(err, cargo.ErrReplay):
		return nil, desc, err
	case err != nil:
		return nil, desc, inStore("reading the crate", err)
	}
	u.name = c.Name
	conflict, err := cargo.StoredConflict(ctx, r.o.Store, r.target.Name, u.name, u.version)
	if err != nil {
		return nil, desc, inStore("reading the crate's versions", err)
	}
	if conflict == "" {
		conflict = l.conflict(f.target, u.name, u.version)
	}
	if conflict != "" {
		return nil, desc, &conflictError{conflict}
	}
	if !c.Published.IsZero() {
		f.Modified = c.Published
	}
	v := r.version(u, c.Metadata, r.file(f, f.target, cargo.CrateContentType))
	v.Deprecated = c.Deprecated
	return []record.Record{v}, format.Description{Name: u.name, Version: u.version}, nil
}

// conflict is cargo.StoredConflict among the crates of this run, some of
// which are not written yet.
func (l *cargoLayout) conflict(target, name, ver string) string {
	dir, _, _ := strings.Cut(target, "/")
	release, _, _ := strings.Cut(ver, "+")
	l.mu.Lock()
	defer l.mu.Unlock()
	if have := l.seen[dir]; have != "" && have != name {
		return fmt.Sprintf("the source holds crate %s as %s too: names differing in case or in '-' and '_' are one crate", name, have)
	}
	k := dir + "/" + release
	if have := l.seen[k]; have != "" && have != ver {
		return fmt.Sprintf("the source holds %s %s as %s too: versions differing in build metadata only are one version", name, ver, have)
	}
	l.seen[dir], l.seen[k] = name, ver
	return ""
}

// conflictError says the target cannot hold a unit beside what it has.
type conflictError struct{ reason string }

func (e *conflictError) Error() string { return e.reason }

// Helm: the archive says which chart it is; a provenance file is written
// once its chart is there.
type helmLayout struct{ provs []*placed }

func (l *helmLayout) place(f SourceFile) placement {
	file := baseName(f.Path)
	p := placement{key: f.Path, guesses: helm.PathGuesses(file)}
	switch {
	case file == "index.yaml":
		return placement{generated: true}
	case len(p.guesses) == 0:
		return placement{unsupported: "it is not named like a chart archive or its provenance file"}
	case strings.HasSuffix(file, helm.ProvSuffix):
		p.deferred = true
		l.provs = append(l.provs, &placed{SourceFile: f, placement: p})
	}
	return p
}

func (l *helmLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	f := u.files[0]
	if strings.HasSuffix(f.Path, helm.ProvSuffix) {
		v, err := r.o.Store.GetHostedVersion(ctx, r.target.Name, u.name, u.version)
		if err != nil {
			return nil, format.Description{}, inStore("reading the chart", err)
		}
		return []record.Record{r.version(u, v.Metadata, r.file(f, f.target, helm.ProvContentType))}, format.Description{}, nil
	}
	c, err := helm.ReadReplayedChart(ctx, r.o.Blobs, f.st.digest)
	switch {
	case errors.Is(err, helm.ErrReplay):
		return nil, format.Description{}, err
	case err != nil:
		return nil, format.Description{}, inStore("reading the chart", err)
	}
	u.name, u.version, f.target = c.Name, c.Version, c.Path
	return []record.Record{r.version(u, c.Metadata, r.file(f, c.Path, helm.ContentType))},
		format.Description{Name: c.Name, Version: c.Version, Description: c.Description, Keywords: c.Keywords}, nil
}

// finish places the provenance files: the target holds the chart of each
// under one of its guesses, unless the chart was not taken.
func (l *helmLayout) finish(ctx context.Context, r *repoRun, emit func(*unit) error) error {
	for _, f := range l.provs {
		u := &unit{files: []*placed{f}}
		for _, g := range f.guesses {
			chart, err := r.o.Store.GetHostedFile(ctx, r.target.Name, strings.TrimSuffix(g, helm.ProvSuffix))
			if errors.Is(err, meta.ErrNotFound) {
				continue
			}
			if err != nil {
				return inStore("looking for a chart", err)
			}
			u.name, u.version, f.target = chart.Name, chart.Version, g
			break
		}
		if f.target == "" && !r.planOnly {
			r.item(StatusFailed, f.Path, "the target does not hold its chart", f.Size)
			continue
		}
		if err := emit(u); err != nil {
			return err
		}
	}
	return nil
}

// conda: a package is below its subdir, in the source's root or a channel's
// directory. Its name says which build it is, and its index.json must agree.
type condaLayout struct{}

func (condaLayout) place(f SourceFile) placement {
	path, name, ver, ok := conda.PathOf(f.Path)
	switch file := baseName(f.Path); {
	case ok:
	case strings.HasPrefix(f.Path, "."), strings.Contains(file, "repodata"), strings.HasPrefix(file, "channeldata.json"), strings.HasPrefix(file, "run_exports.json"),
		strings.HasSuffix(file, ".html"), strings.HasSuffix(file, ".xml"), strings.HasSuffix(file, ".msgpack.zst"):
		return placement{generated: true}
	default:
		return placement{unsupported: "it is not <subdir>/<name>-<version>-<build>.conda or .tar.bz2, in lowercase"}
	}
	return placement{key: name + "\x00" + ver, name: name, version: ver, target: path}
}

func (condaLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	desc := format.Description{Name: u.name, Version: u.version}
	var md []byte
	var files []meta.HostedFile
	for _, f := range u.files {
		if f.st == nil {
			continue
		}
		p, err := conda.ReadStored(ctx, r.o.Blobs, f.st.digest, f.st.size, f.target)
		switch {
		case errors.Is(err, conda.ErrPackage):
			return nil, desc, err
		case err != nil:
			return nil, desc, inStore("reading the package", err)
		case slices.ContainsFunc(files, func(have meta.HostedFile) bool { return have.Path == p.Path }):
			return nil, desc, &conflictError{"the source holds " + p.Path + " in more than one channel, and a repository is one"}
		case md != nil && !bytes.Equal(md, p.Metadata):
			return nil, desc, &conflictError{"the source's .conda and .tar.bz2 of the build do not have the same info/index.json"}
		}
		md, desc.Description, desc.Keywords = p.Metadata, p.Description, p.Keywords
		files = append(files, r.file(f, p.Path, p.ContentType))
	}
	return []record.Record{r.version(u, md, files...)}, desc, nil
}

// Ansible Galaxy collections: a tarball's name says which collection and
// version it is, wherever the source keeps it, and its MANIFEST.json must
// agree.
type ansibleLayout struct{}

func (ansibleLayout) place(f SourceFile) placement {
	file := baseName(f.Path)
	name, ver, ok := ansible.TarballName(file)
	if !ok {
		if strings.HasPrefix(f.Path, ".") || strings.HasSuffix(file, ".json") || strings.HasSuffix(file, ".html") {
			return placement{generated: true}
		}
		return placement{unsupported: "it is not named <namespace>-<name>-<version>.tar.gz"}
	}
	target, _ := ansible.UploadPath(name, ver)
	return placement{key: name + "\x00" + ver, name: name, version: ver, target: target}
}

func (ansibleLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	desc := format.Description{Name: u.name, Version: u.version}
	var stored []*placed
	for _, f := range u.files {
		if f.st != nil {
			stored = append(stored, f)
		}
	}
	if len(stored) != 1 {
		return nil, desc, &conflictError{"the source holds the tarball of " + u.name + " " + u.version + " at more than one path"}
	}
	f := stored[0]
	md, err := ansible.ReadStored(ctx, r.o.Blobs, f.st.digest, u.name, u.version)
	switch {
	case errors.Is(err, ansible.ErrArchive):
		return nil, desc, err
	case err != nil:
		return nil, desc, inStore("reading the collection", err)
	}
	return []record.Record{r.version(u, md, r.file(f, f.target, ansible.TarContentType))}, desc, nil
}

// cranLayout: both products keep an R repository in CRAN's layout, which
// is the one served: src/contrib/<package>_<version>.tar.gz, binaries
// below bin/, and older source packages below src/contrib/Archive, which
// are stored beside the others. PACKAGES is written anew, and the
// DESCRIPTION in a file must agree with its name.
type cranLayout struct{}

func (cranLayout) place(f SourceFile) placement {
	name, ver, target, index, ok := cran.Place(f.Path)
	switch {
	case index || strings.HasPrefix(f.Path, "."):
		return placement{generated: true}
	case !ok:
		return placement{unsupported: "it is not a package file in the layout of CRAN: src/contrib/<package>_<version>.tar.gz or a binary below bin/"}
	}
	return placement{key: name + "\x00" + ver, name: name, version: ver, target: target}
}

func (cranLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	rv, _ := cran.SplitVersion(u.version)
	desc := format.Description{Name: u.name, Version: rv}
	var stored []*placed
	for _, f := range u.files {
		if f.st != nil {
			stored = append(stored, f)
		}
	}
	if len(stored) != 1 {
		return nil, desc, &conflictError{"the source holds " + u.name + " " + u.version + " at more than one path"}
	}
	f := stored[0]
	_, _, md, err := cran.ReadStored(ctx, r.o.Blobs, f.st.digest, f.target)
	switch {
	case errors.Is(err, cran.ErrPackage):
		return nil, desc, err
	case err != nil:
		return nil, desc, inStore("reading the package", err)
	}
	return []record.Record{r.version(u, md, r.file(f, f.target, cran.ContentTypeOf(f.target)))}, desc, nil
}

// hexLayout: a Hex repository holds package tarballs named
// <name>-<version>.tar, which are stored where they are served, below
// tarballs/. The registry (names, versions, packages/) is written and
// signed anew, and the metadata.config in a tarball must agree with its
// name. A retirement is in the source's registry, not in a tarball: it
// is not moved.
type hexLayout struct{}

func (hexLayout) place(f SourceFile) placement {
	p := strings.TrimPrefix(f.Path, "/")
	if p == "names" || p == "versions" || p == "public_key" || strings.HasPrefix(p, "packages/") || strings.HasPrefix(p, ".") {
		return placement{generated: true}
	}
	name, ver, ok := hex.ParseTarballName(baseName(p))
	if !ok {
		return placement{unsupported: "it is not a package tarball named <name>-<version>.tar"}
	}
	target, _ := hex.TarballPath(name, ver)
	return placement{key: name + "\x00" + ver, name: name, version: ver, target: target}
}

func (hexLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	desc := format.Description{Name: u.name, Version: u.version}
	var stored []*placed
	for _, f := range u.files {
		if f.st != nil {
			stored = append(stored, f)
		}
	}
	if len(stored) != 1 {
		return nil, desc, &conflictError{"the source holds " + u.name + " " + u.version + " at more than one path"}
	}
	f := stored[0]
	name, ver, md, err := hex.ReadStored(ctx, r.o.Blobs, f.st.digest)
	switch {
	case errors.Is(err, hex.ErrTarball):
		return nil, desc, err
	case err != nil:
		return nil, desc, inStore("reading the tarball", err)
	case name != u.name || ver != u.version:
		return nil, desc, fmt.Errorf("%w: its metadata.config says it is %s %s", hex.ErrTarball, name, ver)
	}
	return []record.Record{r.version(u, md, r.file(f, f.target, hex.TarContentType))}, desc, nil
}

// apt: the control file says which package a .deb is. The source's pool
// path is not kept: the target has a pool of its own.
type aptLayout struct{ target config.Repository }

func (l *aptLayout) place(f SourceFile) placement {
	file := baseName(f.Path)
	switch {
	case strings.HasSuffix(file, ".deb"):
	case strings.HasPrefix(f.Path, "dists/"), strings.HasSuffix(file, ".gpg"), strings.HasPrefix(file, "Packages"), strings.HasPrefix(file, "Release"), file == "InRelease":
		return placement{generated: true}
	case strings.HasSuffix(file, ".dsc"), strings.Contains(file, ".tar."), strings.HasSuffix(file, ".udeb"), strings.HasSuffix(file, ".ddeb"):
		return placement{unsupported: "only binary .deb packages are migrated: upload source packages again"}
	default:
		return placement{unsupported: "it is not a .deb package"}
	}
	p := placement{key: f.Path}
	if g, ok := apt.PathGuess(file, l.target); ok {
		p.guesses = []string{g}
	}
	return p
}

func (l *aptLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	f := u.files[0]
	d, err := apt.ReadCachedDeb(ctx, r.o.Blobs, f.st.digest, r.target)
	switch {
	case err != nil:
		return nil, format.Description{}, err
	case !d.Served:
		return nil, format.Description{}, fmt.Errorf("%w: the target does not serve architecture %q (apt.architectures)", errUnsupported, d.Architecture)
	}
	u.name, u.version, f.target = d.Package, d.Version, d.Path
	return []record.Record{r.version(u, d.Metadata, r.file(f, d.Path, apt.DebContentType))},
		format.Description{Name: d.Package, Version: d.Version, Description: d.Description}, nil
}

// rpm: the header says which package a .rpm is.
type rpmLayout struct{}

func (rpmLayout) place(f SourceFile) placement {
	file := baseName(f.Path)
	switch {
	case strings.HasSuffix(file, ".rpm"):
	case strings.Contains("/"+f.Path, "/repodata/"):
		return placement{generated: true}
	default:
		return placement{unsupported: "it is not an .rpm package"}
	}
	p := placement{key: f.Path}
	if g, ok := rpm.PathGuess(file); ok {
		p.guesses = []string{g}
	}
	return p
}

func (rpmLayout) build(ctx context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	f := u.files[0]
	p, err := rpm.ReadCachedRPM(ctx, r.o.Blobs, f.st.digest)
	if err != nil {
		return nil, format.Description{}, err
	}
	u.name, u.version, f.target = p.Name, p.Version, p.Path
	return []record.Record{r.version(u, p.Metadata, r.file(f, p.Path, rpm.ContentType))},
		format.Description{Name: p.Name, Version: p.Version, Description: p.Summary}, nil
}

// generic: a file is its path.
type genericLayout struct{}

func (genericLayout) place(f SourceFile) placement {
	if _, err := generic.ReplayPath(f.Path, ""); err != nil {
		return placement{unsupported: oneLine(err)}
	}
	return placement{key: f.Path, name: f.Path, target: f.Path}
}

func (genericLayout) build(_ context.Context, r *repoRun, u *unit) ([]record.Record, format.Description, error) {
	f := u.files[0]
	ct, err := generic.ReplayPath(f.Path, cmp.Or(f.ContentType, f.st.contentType))
	if err != nil {
		return nil, format.Description{}, err
	}
	hf := r.file(f, f.Path, ct)
	hf.Name = f.Path
	return []record.Record{record.FromHostedFile(hf)}, format.Description{Name: f.Path}, nil
}
