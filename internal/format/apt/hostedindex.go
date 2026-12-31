package apt

import (
	"bytes"
	"cmp"
	"context"
	"crypto/md5" //nolint:gosec // See translationFile.
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// indexListPage is the page size of the file listing an index build
// reads. A variable so that tests can shrink it.
var indexListPage = 1000

// indexBuildTimeout bounds an index build, which runs detached from the
// request that started it.
const indexBuildTimeout = 2 * time.Minute

// releaseDateFormat is the Date format of a Release file (RFC 2822 in
// UTC, as Debian writes it).
const releaseDateFormat = "Mon, 02 Jan 2006 15:04:05 UTC"

// byHashWindow is how long an index a later build superseded stays
// served under by-hash/SHA256/<hex>: long enough for an apt-get update
// that read the earlier InRelease to finish.
const byHashWindow = time.Hour

// byHashTouchInterval is how often a replica reports a distribution's
// unchanged indexes as current to the shared store (meta.HostedIndexes).
// A shared index is served for byHashWindow plus this after its last
// report, so for at least byHashWindow after any replica last served the
// InRelease listing it.
const byHashTouchInterval = 5 * time.Minute

// byHashPathExtra is how much longer an index's by-hash path is than
// the shortest index path of its directory ("Sources"): a by-hash path
// may exceed maxPathBytes by this much, so that every index whose own
// path fits is reachable by hash.
const byHashPathExtra = len("by-hash/SHA256/") + 2*sha256.Size - len("Sources")

// byHashKeepBytes caps the superseded indexes a snapshot carries over, so
// that a burst of publishes to a large repository cannot grow a replica's
// memory without bound. A variable so that tests can shrink it.
var byHashKeepBytes = 64 << 20

// hashedIndex is an index served under by-hash/SHA256/<hex>.
type hashedIndex struct {
	b  []byte
	gz bool
	// until is when a superseded index stops being served; zero for an
	// index of this snapshot's own Release.
	until time.Time
}

// snapshot is the generated indexes of one distribution of a hosted
// repository for one set of stored packages.
type snapshot struct {
	// dist is the distribution the snapshot is of.
	dist string
	// key identifies the set: SHA-256 over every package's path and
	// digest, in path order.
	key [sha256.Size]byte
	// controls are the parsed control files by blob, which the next
	// build reuses for the packages it still has; dscs the parsed .dsc
	// files, and listings the files of the packages (Contents, when
	// configured), which are the dear ones to read.
	controls map[blob.Digest]control
	dscs     map[blob.Digest]dsc
	listings map[blob.Digest][]string
	// sums is the SHA256 field of the Release, and date its Date.
	sums string
	date time.Time
	// signed is when the Release was last signed, which its Valid-Until
	// counts from.
	signed time.Time
	// files are the served files by path below dists/<dist>/.
	files map[string][]byte
	// byHash are the indexes by "<dir>/by-hash/SHA256/<hex>" below
	// dists/<dist>/: every index the Release lists, and those of earlier
	// builds still inside byHashWindow.
	byHash map[string]hashedIndex
	// shared is when the snapshot's own indexes were last reported to
	// the shared store; zero until a report succeeded.
	shared time.Time
}

// serveDists serves file, a path below dists/<dist>/.
func (h *HostedHandler) serveDists(w http.ResponseWriter, r *http.Request, dist, file string) {
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		h.hosted.Fail(w, r, coord.Coordinates{}, err)
		return
	}
	// A build serves every request waiting on it: one client going away
	// must not cancel it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), indexBuildTimeout)
	defer cancel()
	s, err := h.indexes(ctx, dist)
	if err != nil {
		h.hosted.Fail(w, r, coord.Coordinates{}, err)
		return
	}
	if strings.HasPrefix(file, "by-hash/") || strings.Contains(file, "/by-hash/") {
		b, gz, ok := h.byHash(ctx, s, dist, file)
		if !ok {
			format.WriteTextError(w, http.StatusNotFound, "not found: dists/"+dist+"/"+file)
			return
		}
		ct := "text/plain; charset=utf-8"
		if gz {
			ct = "application/gzip"
		}
		hosted.WriteGenerated(w, r, ct, b)
		return
	}
	b, ok := s.files[file]
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: dists/"+dist+"/"+file)
		return
	}
	ct := "text/plain; charset=utf-8"
	switch {
	case strings.HasSuffix(file, ".gz"):
		ct = "application/gzip"
	case file == releaseSigFile:
		ct = "application/pgp-signature"
	}
	hosted.WriteGenerated(w, r, ct, b)
}

// gzipMagic starts every gzip stream, and no Packages index.
var gzipMagic = []byte{0x1f, 0x8b}

// byHash returns the index at file, a by-hash path below dists/<dist>/:
// one of s, the replica's own snapshot (its current indexes and the ones
// it superseded itself), or one another replica reported to the shared
// store while it was current there. A client holding an InRelease this
// replica never built therefore still gets the index it lists (ADR 0054).
// A failure to read the shared store is logged and answered as not found:
// apt's next update succeeds.
func (h *HostedHandler) byHash(ctx context.Context, s *snapshot, dist, file string) (b []byte, gz, ok bool) {
	now := h.now()
	if x, ok := s.byHash[file]; ok && (x.until.IsZero() || now.Before(x.until)) {
		return x.b, x.gz, true
	}
	if h.deps.HostedIndexes == nil || !isSHA256Hex(file[strings.LastIndexByte(file, '/')+1:]) {
		return nil, false, false
	}
	x, err := h.deps.HostedIndexes.GetHostedIndex(ctx, h.repo, "dists/"+dist+"/"+file)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return nil, false, false
	case err != nil:
		h.log.ErrorContext(ctx, "apt: reading a shared index", "repo", h.repo, "path", "dists/"+dist+"/"+file, "err", err)
		return nil, false, false
	case !now.Before(x.CurrentAt.Add(byHashWindow + byHashTouchInterval)):
		return nil, false, false
	}
	return x.Body, bytes.HasPrefix(x.Body, gzipMagic), true
}

// isSHA256Hex reports whether s is a SHA-256 in lowercase hex.
func isSHA256Hex(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

// share reports the indexes of s, dist's snapshot, as current to the
// shared store and stores the ones it does not hold yet, when s is new or
// its last report is byHashTouchInterval old. The store prunes the
// distribution's other indexes: those last current more than byHashWindow
// and an interval ago, and the least recently current over byHashKeepBytes.
// An index larger than meta.MaxHostedIndexBytes is not shared. A failure
// is logged and tried again on the next request: the indexes are served
// either way, only other replicas may then answer 404 for them by hash
// once a publish replaced them.
func (h *HostedHandler) share(ctx context.Context, dist string, s *snapshot) {
	now := h.now()
	if h.deps.HostedIndexes == nil || (!s.shared.IsZero() && now.Sub(s.shared) < byHashTouchInterval && !now.Before(s.shared)) {
		return
	}
	prefix := "dists/" + dist + "/"
	var paths []string
	for p, x := range s.byHash {
		if x.until.IsZero() && len(x.b) <= meta.MaxHostedIndexBytes {
			paths = append(paths, prefix+p)
		}
	}
	slices.Sort(paths)
	missing, err := h.deps.HostedIndexes.TouchHostedIndexes(ctx, meta.HostedIndexTouch{Repo: h.repo, Prefix: prefix, Paths: paths, At: now,
		Expired: now.Add(-byHashWindow - byHashTouchInterval), KeepBytes: int64(byHashKeepBytes)})
	for _, p := range missing {
		if err != nil {
			break
		}
		err = h.deps.HostedIndexes.PutHostedIndex(ctx, meta.HostedIndex{Repo: h.repo, Path: p, Body: s.byHash[strings.TrimPrefix(p, prefix)].b, CurrentAt: now})
	}
	if err != nil {
		h.log.ErrorContext(ctx, "apt: sharing the indexes between replicas", "repo", h.repo, "distribution", dist, "err", err)
		return
	}
	s.shared = now
}

// indexes returns the snapshot of dist's packages stored now, building it
// when they changed since the last one, and shares its indexes with the
// other replicas (share). Builds are serialized: concurrent requests after
// a publish wait for one build.
func (h *HostedHandler) indexes(ctx context.Context, dist string) (*snapshot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// The first distribution's packages are directly below pool/, beside
	// the other distributions' directories.
	prefix := "pool/"
	if dist != h.dists[0] {
		prefix += dist + "/"
	}
	var files []meta.HostedFile
	after := ""
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Prefix: prefix, After: after, Limit: indexListPage})
		if err != nil {
			return nil, fmt.Errorf("apt: listing packages: %w", err)
		}
		for _, f := range page {
			if d, _, ok := h.placePath(f.Path); ok && d == dist {
				files = append(files, f)
			}
		}
		if len(page) < indexListPage {
			break
		}
		after = page[len(page)-1].Path
	}
	// Read after the files: the marker is at least as late as any change
	// they show.
	changed, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	kh := sha256.New()
	for _, f := range files {
		fmt.Fprintf(kh, "%s\x00%s\x00", f.Path, f.Digest)
	}
	fmt.Fprintf(kh, "changed\x00%d", changed.UnixNano())
	var key [sha256.Size]byte
	kh.Sum(key[:0])
	s := h.snaps[dist]
	if s != nil && s.key != key && h.outage.Hold(h.now()) {
		return s, nil
	}
	if s == nil || s.key != key {
		ns, err := h.build(ctx, dist, key, files, changed)
		if err != nil {
			// A key management service that is down leaves the index
			// signed last, never an unsigned one (ADR 0155).
			if h.outage.Failed(ctx, h.deps, h.repo, err, s != nil, h.now()) {
				return s, nil
			}
			return nil, err
		}
		s = ns
		h.snaps[dist] = s
	} else if h.validUntil > 0 && !h.now().Before(s.signed.Add(h.validUntil/2)) {
		// The packages are as they were, only the Release runs out of
		// time: sign it again with a later Valid-Until. A new snapshot,
		// because requests read the files of the one they were given.
		ns := *s
		ns.files = maps.Clone(s.files)
		if err := h.sign(&ns, h.now()); err != nil {
			// The Release signed before stays, with the Valid-Until it
			// has: clients refuse it once that passes.
			if h.outage.Hold(h.now()) || h.outage.Failed(ctx, h.deps, h.repo, err, true, h.now()) {
				return s, nil
			}
			return nil, err
		}
		s = &ns
		h.snaps[dist] = s
	}
	h.outage.Signed(ctx, h.deps, h.repo)
	h.share(ctx, dist, s)
	return s, nil
}

// entry is one package of an index build.
type entry struct {
	file      meta.HostedFile
	ctl       control
	component string
}

// sourceEntry is one source package of an index build.
type sourceEntry struct {
	file      meta.HostedFile
	dsc       dsc
	component string
}

// build generates the indexes of files, the packages and source packages
// of dist: a Packages and Packages.gz per component and architecture (an
// "all" package is listed in every architecture's of its component), a
// Sources and Sources.gz and a Translation-en and Translation-en.gz per
// component, and, with apt.contents, a Contents-<arch> and
// Contents-<arch>.gz per architecture. Each is also under
// by-hash/SHA256/<hex>, and the Release lists their sizes and SHA-256 and
// announces Acquire-By-Hash. Its InRelease and Release.gpg are the
// signatures (sign). The indexes of the snapshot this one replaces stay
// served by hash for byHashWindow (keepSuperseded). Everything but the
// signatures and the Valid-Until is a function of files and changed
// alone, so every replica serves the same indexes and Release.
// Its Date is changed, the repository's revision marker
// (hosted.Repo.Revision): the time of the last upload, deletion,
// promotion or import, which never goes back. The newest file's creation
// is still counted, for a store that kept no marker. A
// stored file that is not a usable .deb or .dsc (errDeb: an upload stored
// before it was checked, or imported) is left out and logged, as is a
// source package some file of which is not stored with the size and
// SHA-256 its .dsc lists; any other failure to read a file (a blob store
// error) fails the build, so that no snapshot missing a package is cached.
func (h *HostedHandler) build(ctx context.Context, dist string, key [sha256.Size]byte, files []meta.HostedFile, changed time.Time) (*snapshot, error) {
	var prevControls map[blob.Digest]control
	var prevDscs map[blob.Digest]dsc
	var prevListings map[blob.Digest][]string
	old := h.snaps[dist]
	if old != nil {
		prevControls, prevDscs, prevListings = old.controls, old.dscs, old.listings
	}
	s := &snapshot{dist: dist, key: key, controls: map[blob.Digest]control{}, dscs: map[blob.Digest]dsc{}, listings: map[blob.Digest][]string{},
		files: map[string][]byte{}, byHash: map[string]hashedIndex{}}
	var entries []entry
	var dscFiles []meta.HostedFile
	stored := make(map[string]meta.HostedFile, len(files))
	date := changed
	for _, f := range files {
		if f.CreatedAt.After(date) {
			date = f.CreatedAt
		}
		stored[f.Path] = f
		switch {
		case strings.HasSuffix(f.Path, ".dsc"):
			dscFiles = append(dscFiles, f)
			continue
		case !strings.HasSuffix(f.Path, ".deb"):
			continue
		}
		ctl, ok := prevControls[f.Digest]
		if !ok {
			var err error
			ctl, err = h.control(ctx, f.Digest)
			switch {
			case errors.Is(err, errDeb):
				h.log.ErrorContext(ctx, "apt: invalid package left out of the indexes", "repo", h.repo, "path", f.Path, "err", err)
				continue
			case err != nil:
				return nil, fmt.Errorf("apt: indexing %s: %w", f.Path, err)
			}
		}
		s.controls[f.Digest] = ctl
		_, component, _ := h.placePath(f.Path)
		entries = append(entries, entry{file: f, ctl: ctl, component: component})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.ctl.Package, b.ctl.Package), cmp.Compare(a.ctl.Version, b.ctl.Version),
			cmp.Compare(a.ctl.Architecture, b.ctl.Architecture), cmp.Compare(a.file.Path, b.file.Path))
	})
	sources, err := h.sourceEntries(ctx, s, prevDscs, dscFiles, stored)
	if err != nil {
		return nil, err
	}
	var sums strings.Builder
	// add records an index and its gzip variant: served at dir+name and
	// dir+name+".gz", and by hash, and listed in the Release.
	add := func(dir, name string, b []byte) {
		for _, f := range []struct {
			name string
			b    []byte
			gz   bool
		}{{name, b, false}, {name + ".gz", hosted.Gzip(b), true}} {
			s.files[dir+f.name] = f.b
			sum := sha256.Sum256(f.b)
			s.byHash[fmt.Sprintf("%sby-hash/SHA256/%x", dir, sum)] = hashedIndex{b: f.b, gz: f.gz}
			fmt.Fprintf(&sums, " %x %d %s\n", sum, len(f.b), dir+f.name)
		}
	}
	for _, component := range h.components {
		for _, arch := range h.archs {
			var pk bytes.Buffer
			for _, e := range entries {
				if e.component != component || (e.ctl.Architecture != arch && e.ctl.Architecture != "all") {
					continue
				}
				if pk.Len() > 0 {
					pk.WriteByte('\n')
				}
				fmt.Fprintf(&pk, "%sFilename: %s\nSize: %d\nSHA256: %s\n", e.ctl.text, e.file.Path, e.file.Size, e.file.Digest.Hex())
			}
			add(component+"/binary-"+arch+"/", "Packages", pk.Bytes())
		}
		var src bytes.Buffer
		for _, e := range sources {
			if e.component != component {
				continue
			}
			if src.Len() > 0 {
				src.WriteByte('\n')
			}
			src.WriteString(e.dsc.stanza(e.file.Path))
		}
		add(component+"/source/", "Sources", src.Bytes())
		add(component+"/i18n/", "Translation-en", translationFile(entries, component))
	}
	if h.contents {
		for _, arch := range h.archs {
			var pkgs []contentsPackage
			for _, e := range entries {
				if e.ctl.Architecture != arch && e.ctl.Architecture != "all" {
					continue
				}
				files, err := h.listing(ctx, s, prevListings, e)
				if err != nil {
					return nil, err
				}
				pkgs = append(pkgs, contentsPackage{name: e.ctl.Package, section: controlField(e.ctl.text, "section"), files: files})
			}
			add("", "Contents-"+arch, contentsFile(pkgs))
		}
	}
	if date.IsZero() {
		date = time.Unix(0, 0)
	}
	s.sums, s.date = sums.String(), date
	now := h.now()
	if old != nil {
		keepSuperseded(s.byHash, old.byHash, now)
	}
	if err := h.sign(s, now); err != nil {
		return nil, err
	}
	return s, nil
}

// sign writes s's Release, InRelease and Release.gpg, as of now: with
// the Valid-Until apt.valid_until asks for, now plus it.
func (h *HostedHandler) sign(s *snapshot, now time.Time) error {
	valid := ""
	if h.validUntil > 0 {
		valid = "Valid-Until: " + now.Add(h.validUntil).UTC().Format(releaseDateFormat) + "\n"
	}
	dist := s.dist
	release := fmt.Sprintf("Origin: stowhouse\nLabel: %s\nSuite: %s\nCodename: %s\nDate: %s\n%sArchitectures: %s\nComponents: %s\nDescription: stowhouse hosted repository %s\nAcquire-By-Hash: yes\nSHA256:\n%s",
		h.repo, dist, dist, s.date.UTC().Format(releaseDateFormat), valid, strings.Join(h.archs, " "), strings.Join(h.components, " "), h.repo, s.sums)
	in, err := h.signers.Clearsign([]byte(release), now)
	if err != nil {
		return fmt.Errorf("apt: signing InRelease: %w", err)
	}
	sig, err := h.signers.DetachSign([]byte(release), now)
	if err != nil {
		return fmt.Errorf("apt: signing Release: %w", err)
	}
	s.files[releaseFile], s.files[inReleaseFile], s.files[releaseSigFile] = []byte(release), in, sig
	s.signed = now
	return nil
}

// sourceEntries returns the source packages to list, in Sources order: a
// .dsc of dscFiles that parses and whose every listed file is stored (in
// stored, by path) next to it with the size and SHA-256 it lists. One
// that does not is left out until its files are uploaded. The parsed
// .dsc files are kept in s.dscs.
func (h *HostedHandler) sourceEntries(ctx context.Context, s *snapshot, prev map[blob.Digest]dsc, dscFiles []meta.HostedFile, stored map[string]meta.HostedFile) ([]sourceEntry, error) {
	var out []sourceEntry
	for _, f := range dscFiles {
		d, ok := prev[f.Digest]
		if !ok {
			var err error
			d, err = h.readDsc(ctx, f.Digest)
			switch {
			case errors.Is(err, errDeb):
				h.log.ErrorContext(ctx, "apt: invalid source package left out of the indexes", "repo", h.repo, "path", f.Path, "err", err)
				continue
			case err != nil:
				return nil, fmt.Errorf("apt: indexing %s: %w", f.Path, err)
			}
		}
		s.dscs[f.Digest] = d
		if path.Base(f.Path) != dscFileName(d.Source, d.Version) || path.Base(path.Dir(f.Path)) != d.Source {
			h.log.ErrorContext(ctx, "apt: source package stored under another name left out of the indexes", "repo", h.repo, "path", f.Path)
			continue
		}
		complete := true
		for _, want := range d.files {
			if got, ok := stored[path.Dir(f.Path)+"/"+want.name]; !ok || got.Size != want.size || got.Digest.Hex() != want.sha256 {
				complete = false
				break
			}
		}
		if !complete {
			continue
		}
		_, component, _ := h.placePath(f.Path)
		out = append(out, sourceEntry{file: f, dsc: d, component: component})
	}
	slices.SortFunc(out, func(a, b sourceEntry) int {
		return cmp.Or(cmp.Compare(a.dsc.Source, b.dsc.Source), cmp.Compare(a.dsc.Version, b.dsc.Version), cmp.Compare(a.file.Path, b.file.Path))
	})
	return out, nil
}

// listing returns the files the package of e installs, from the previous
// snapshot's (prev) or the stored .deb. A package whose files cannot be
// listed (over the bounds, or not a format this reads) has none, and is
// logged; a blob store error fails the build.
func (h *HostedHandler) listing(ctx context.Context, s *snapshot, prev map[blob.Digest][]string, e entry) ([]string, error) {
	if files, ok := s.listings[e.file.Digest]; ok {
		return files, nil
	}
	files, ok := prev[e.file.Digest]
	if !ok {
		var err error
		files, err = listDebFiles(func() (io.ReadCloser, error) {
			rc, _, err := h.deps.Blobs.Get(ctx, e.file.Digest)
			if err != nil {
				return nil, fmt.Errorf("apt: reading %s: %w", e.file.Digest, err)
			}
			return rc, nil
		})
		switch {
		case errors.Is(err, errContents) || errors.Is(err, errDeb):
			h.log.ErrorContext(ctx, "apt: package left out of Contents", "repo", h.repo, "path", e.file.Path, "err", err)
			files = nil
		case err != nil:
			return nil, fmt.Errorf("apt: listing the files of %s: %w", e.file.Path, err)
		}
	}
	s.listings[e.file.Digest] = files
	return files, nil
}

// controlField returns the value of the single-line field name (lowercase)
// of the control text, "" when absent.
func controlField(text, name string) string {
	for l := range strings.SplitSeq(text, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.ToLower(k) == name && l[0] != ' ' && l[0] != '\t' {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// description returns the value of the Description field of the control
// text, its continuation lines as stored ("\n" and the leading space),
// and false when there is none.
func description(text string) (string, bool) {
	var b strings.Builder
	in := false
	for l := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		switch {
		case !in:
			if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "Description") && l[0] != ' ' && l[0] != '\t' {
				b.WriteString(strings.TrimPrefix(v, " "))
				in = true
			}
		case l != "" && (l[0] == ' ' || l[0] == '\t'):
			b.WriteString("\n" + l)
		default:
			return b.String(), true
		}
	}
	return b.String(), in
}

// translationFile returns the Translation-en index of component's
// packages: for each package and description, the English description and
// its MD5, which the Description-md5 field of a Packages stanza names.
// Packages keeps its descriptions inline, so clients that read no
// Translation lose nothing (ADR 0060).
func translationFile(entries []entry, component string) []byte {
	var b bytes.Buffer
	seen := map[string]bool{}
	for _, e := range entries {
		if e.component != component {
			continue
		}
		desc, ok := description(e.ctl.text)
		if !ok {
			continue
		}
		sum := md5.Sum([]byte(desc + "\n")) //nolint:gosec // Description-md5 names a description; nothing trusts it.
		k := fmt.Sprintf("%s\x00%x", e.ctl.Package, sum)
		if seen[k] {
			continue
		}
		seen[k] = true
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "Package: %s\nDescription-md5: %x\nDescription-en: %s\n", e.ctl.Package, sum, desc)
	}
	return b.Bytes()
}

// keepSuperseded copies into cur the indexes of prev that cur does not
// list and that are still inside their window, which for an index prev's
// own Release listed starts now. An index counts for the array it
// retains (its capacity: a generated index is a slice of a larger
// buffer). One that alone is over byHashKeepBytes is dropped; then, while
// the rest are over it, those that expire first are.
func keepSuperseded(cur, prev map[string]hashedIndex, now time.Time) {
	type kept struct {
		path string
		x    hashedIndex
	}
	var old []kept
	total := 0
	for p, x := range prev {
		if _, ok := cur[p]; ok {
			continue
		}
		if x.until.IsZero() {
			x.until = now.Add(byHashWindow)
		}
		if !now.Before(x.until) {
			continue
		}
		if cap(x.b) > byHashKeepBytes {
			continue
		}
		old = append(old, kept{p, x})
		total += cap(x.b)
	}
	slices.SortFunc(old, func(a, b kept) int { return cmp.Or(a.x.until.Compare(b.x.until), cmp.Compare(a.path, b.path)) })
	for _, k := range old {
		if total > byHashKeepBytes {
			total -= cap(k.x.b)
			continue
		}
		cur[k.path] = k.x
	}
}
