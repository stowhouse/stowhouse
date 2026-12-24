package conda

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// viewTTL is how long one evaluation of every package of an index is
	// reused: verdicts of time-based rules (min-age) change while the
	// rule set does not. A download is always judged anew.
	viewTTL = 10 * time.Minute
	// judgeChunk is how many versions are judged at once, so that memory
	// does not grow with the channel.
	judgeChunk = 5000
	// maxAudited is how many refusals one evaluation of an index audits,
	// each once a day (format.AuditMemory). A rule that refuses more, as
	// min-age does with all of a channel seen for the first time, is
	// logged with their number instead: nobody asked for these packages,
	// and a refused download is always audited.
	maxAudited = 10000
	// maxRestricted is how many indexes for readers who may not see all
	// packages are kept.
	maxRestricted = 4
)

// served is a repodata.json as it is served: zstd compressed, in a file
// without a name (see catalog).
type served struct {
	f        *os.File
	size     int64 // compressed
	openSize int64
	sum      [sha256.Size]byte // of the document itself
	subdir   string
	// names are the packages it lists, sorted.
	names []string
	// withheld are the packages policy refused every file of.
	withheld []string
	// would counts the versions a dry-run repository would have refused.
	would int
	// gz is the document gzip compressed, made when it is first asked for.
	gz *live.Value[gzipped]
}

// gzipped is a served repodata as gzip, in a file without a name.
type gzipped struct {
	f    *os.File
	size int64
}

// newServed writes the repodata.json of subdir that fill writes.
func newServed(subdir string, fill func(w *repodataWriter) error) (_ *served, err error) {
	f, err := unnamedFile("repodata")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	w, err := newRepodataWriter(f, subdir)
	if err != nil {
		return nil, err
	}
	if err = fill(w); err != nil {
		_ = w.zw.Close()
		return nil, err
	}
	s := &served{f: f, subdir: subdir, gz: &live.Value[gzipped]{}}
	if s.openSize, s.sum, err = w.finish(); err != nil {
		return nil, fmt.Errorf("conda: writing repodata: %w", err)
	}
	if s.size, err = f.Seek(0, io.SeekEnd); err != nil {
		return nil, fmt.Errorf("conda: writing repodata: %w", err)
	}
	return s, nil
}

func (s *served) compressed() io.Reader { return io.NewSectionReader(s.f, 0, s.size) }

// gzipSlots bounds the documents compressed at once.
var gzipSlots = make(chan struct{}, 2)

// gzipped returns the document as gzip. It takes seconds of a core for a
// large channel, so it is made once, for every request that waits for it.
func (s *served) gzipped(ctx context.Context) (*gzipped, error) {
	return s.gz.Get(ctx, 0, nil, func(ctx context.Context, last *gzipped) (*gzipped, error) {
		if last != nil {
			return last, nil
		}
		f, err := unnamedFile("gzip")
		if err != nil {
			return nil, err
		}
		g := &gzipped{f: f}
		err = building(ctx, gzipSlots, func() error {
			if err := s.writeGzip(f); err != nil {
				return err
			}
			var err error
			g.size, err = f.Seek(0, io.SeekEnd)
			return err
		})
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("conda: compressing repodata: %w", err)
		}
		return g, nil
	})
}

func (s *served) writeGzip(w io.Writer) error {
	r, err := s.open()
	if err != nil {
		return err
	}
	defer r.Close()
	zw, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return err
	}
	if _, err := io.Copy(zw, r); err != nil {
		return err
	}
	return zw.Close()
}

func (s *served) open() (io.ReadCloser, error) { return decompress.NewZstdReader(s.compressed()) }

// restrict returns s, or a repodata of only the packages canRead allows
// when it lists others: a token scoped to paths lists what it may
// download.
func (s *served) restrict(ctx context.Context, kept *live.Recent[live.Value[served]], slots chan struct{}, canRead func(name string) bool) (*served, error) {
	var names []string
	for _, n := range s.names {
		if canRead(n) {
			names = append(names, n)
		}
	}
	if len(names) == len(s.names) {
		return s, nil
	}
	h := sha256.New()
	h.Write(s.sum[:])
	for _, n := range names {
		_, _ = io.WriteString(h, "\x00"+n)
	}
	key := string(h.Sum(nil))
	l := kept.Get(key)
	out, err := l.Get(ctx, 0, nil, func(ctx context.Context, last *served) (*served, error) {
		if last != nil {
			return last, nil
		}
		var out *served
		err := building(ctx, slots, func() (err error) {
			out, err = s.only(names)
			return err
		})
		return out, err
	})
	if err != nil {
		kept.Drop(key)
		return nil, err
	}
	kept.Keep(key, l)
	return out, nil
}

// only returns s with no package but names, which are sorted.
func (s *served) only(names []string) (*served, error) {
	out, err := newServed(s.subdir, func(w *repodataWriter) error {
		return s.copyTo(w, func(name string) bool {
			_, ok := slices.BinarySearch(names, name)
			return ok
		})
	})
	if err != nil {
		return nil, err
	}
	out.names, out.would = names, s.would
	return out, nil
}

// copyTo writes the records of the packages take accepts to w, and which
// of them are listed as removed.
func (s *served) copyTo(w *repodataWriter, take func(name string) bool) error {
	for _, key := range []string{keyPackages, keyConda, keyRemoved} {
		if err := s.copySection(w, key, take); err != nil {
			return err
		}
	}
	return nil
}

func (s *served) copySection(w *repodataWriter, section string, take func(name string) bool) error {
	r, err := s.open()
	if err != nil {
		return err
	}
	defer r.Close()
	last, taken := "", false
	return readLines(r, func(key string, line []byte) error {
		if key != section {
			return nil
		}
		file, raw, ok := itemFile(line)
		if !ok {
			return fmt.Errorf("%w: a line that is no record", errMalformed)
		}
		b, ext, ok := parseFile(file)
		if !ok {
			return fmt.Errorf("%w: file %.100q", errMalformed, file)
		}
		if b.name != last {
			last, taken = b.name, take(b.name)
		}
		switch {
		case !taken:
			return nil
		case key == keyRemoved:
			return w.remove(file)
		}
		return w.record(ext, file, raw)
	})
}

// bits is a set of ordinals.
type bits []uint64

func newBits(n int) bits { return make(bits, (n+63)/64) }

func (b bits) set(i int) { b[i/64] |= 1 << (i % 64) }

func (b bits) has(i int) bool { return i/64 < len(b) && b[i/64]&(1<<(i%64)) != 0 }

// verdicts is what policy says of the packages of a catalog.
type verdicts struct {
	// keep has the ordinals of the records that are served.
	keep            bits
	names, withheld []string
	would           int
}

// judge evaluates the policy of a repository on every package of a
// catalog.
type judge struct {
	repo    string
	deps    format.Deps
	log     *slog.Logger
	now     func() time.Time
	audited format.AuditMemory
}

// rules identifies the rules and approvals that decide now.
func (j *judge) rules() string {
	return j.deps.Policy.RuleSetHash() + "\x00" + j.deps.Policy.ApprovalState(ecosystem, "")
}

// period changes when verdicts may have changed with time alone.
func (j *judge) period() int64 { return j.now().Unix() / int64(viewTTL/time.Second) }

// facts is the Provider of one chunk.
type facts map[coord.Coordinates]policy.VersionInfo

func (f facts) VersionInfo(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
	return f[c], nil
}

// firstSeenFacts are facts of versions min-age counts from first sight.
type firstSeenFacts struct{ facts }

func (firstSeenFacts) CountsFromFirstSeen() {}

// evaluate judges every package of cat. info says what a package is judged
// by, and skip which packages are left out without a word.
func (j *judge) evaluate(ctx context.Context, req audit.Request, cat *catalog, skip func(name string) bool, info func(files []entry) policy.VersionInfo) (*verdicts, error) {
	v := &verdicts{keep: newBits(cat.ordinals)}
	const (
		skipped = 1 + iota
		refused
		listed
	)
	state := map[string]int{}
	judges := j.deps.Policy.JudgesMetadata()
	take := func(files []entry, ok bool) {
		name := files[0].name
		if !ok {
			state[name] = max(state[name], refused)
			return
		}
		state[name] = listed
		for i := range files {
			v.keep.set(files[i].ordinal)
		}
	}
	var (
		chunk    [][]entry
		cs       []coord.Coordinates
		infos    = facts{}
		found    []policy.Result
		refusals int
	)
	flush := func() error {
		var p policy.Provider = infos
		if len(cs) > 0 && infos[cs[0]].CountFromFirstSeen {
			p = firstSeenFacts{infos}
		}
		results, err := j.deps.Policy.EvaluateMany(ctx, cs, p)
		if err != nil {
			return fmt.Errorf("conda: judging the repodata: %w", err)
		}
		for i, res := range results {
			if res.Refused() || format.DryRunWouldRefuse(res) {
				if refusals++; refusals <= maxAudited {
					found = append(found, res)
				}
			}
			if j.deps.Policy.DryRun() && res.WouldRefuse() {
				v.would++
			}
			take(chunk[i], !res.Refused())
		}
		chunk, cs = chunk[:0], cs[:0]
		clear(infos)
		return nil
	}
	err := cat.each(func(files []entry) error {
		name := files[0].name
		st, known := state[name]
		if !known && skip != nil && skip(name) {
			st = skipped
			state[name] = st
		}
		switch {
		case st == skipped:
			return nil
		case !judges:
			take(files, true)
			return nil
		}
		vi := info(files)
		chunk, cs = append(chunk, files), append(cs, vi.Coordinates)
		infos[vi.Coordinates] = vi
		if len(cs) == judgeChunk {
			return flush()
		}
		return ctx.Err()
	})
	if err == nil && len(cs) > 0 {
		err = flush()
	}
	if err != nil {
		return nil, err
	}
	for name, st := range state {
		switch st {
		case listed:
			v.names = append(v.names, name)
		case refused:
			v.withheld = append(v.withheld, name)
		}
	}
	slices.Sort(v.names)
	slices.Sort(v.withheld)
	j.audit(ctx, req, found, refusals)
	return v, nil
}

// audit records the refusals found while judging an index, of which there
// were n.
func (j *judge) audit(ctx context.Context, req audit.Request, found []policy.Result, n int) {
	if n > maxAudited {
		j.log.WarnContext(ctx, "conda: too many packages refused to audit each; refused downloads are audited",
			"repo", j.repo, "refused", n, "example", found[0].Coordinates.String(), "reason", found[0].Reason)
		return
	}
	for _, res := range found {
		if !j.audited.First(res, j.deps.Policy.RuleSetHash(), j.now()) {
			continue
		}
		if err := j.deps.Audit.Decision(ctx, req, res); err != nil {
			j.log.ErrorContext(ctx, "conda: audit decision", "repo", j.repo, "coords", res.Coordinates.String(), "err", err)
		}
	}
}

// serveRepodata answers s, or its zstd form at a path of its own when zst
// is set. extra is whatever else of the response depends on more than the
// document (headers), for the ETag.
func serveRepodata(w http.ResponseWriter, r *http.Request, log *slog.Logger, s *served, zst bool, extra string) {
	encoding := ""
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Cache-Control", "no-cache")
	switch {
	case zst:
		hdr.Set("Content-Type", "application/zstd")
	default:
		hdr.Set("Content-Type", "application/json")
		hdr.Set("Vary", "Accept-Encoding")
		encoding = pickEncoding(r.Header.Values("Accept-Encoding"))
	}
	sum := sha256.Sum256(append(s.sum[:], extra...))
	// Each representation of the document has a strong validator.
	etag := hex.EncodeToString(sum[:16])
	if zst {
		etag += zstSuffix
	} else if encoding != "" {
		etag += "-" + encoding
	}
	etag = `"` + etag + `"`
	hdr.Set("ETag", etag)
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var gz *gzipped
	if encoding == encodingGzip && r.Method != http.MethodHead {
		var err error
		if gz, err = s.gzipped(r.Context()); err != nil {
			if r.Context().Err() == nil {
				log.ErrorContext(r.Context(), "conda: serving repodata as gzip", "subdir", s.subdir, "err", err)
				for _, k := range []string{"ETag", "Cache-Control"} {
					hdr.Del(k)
				}
				format.WriteTextError(w, http.StatusInternalServerError, "internal error")
			}
			return
		}
	}
	if encoding != "" {
		hdr.Set("Content-Encoding", encoding)
	}
	switch {
	case gz != nil:
		hdr.Set("Content-Length", strconv.FormatInt(gz.size, 10))
	case zst || encoding == encodingZstd:
		hdr.Set("Content-Length", strconv.FormatInt(s.size, 10))
	case encoding == "":
		hdr.Set("Content-Length", strconv.FormatInt(s.openSize, 10))
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	var err error
	switch {
	case gz != nil:
		_, err = io.Copy(w, io.NewSectionReader(gz.f, 0, gz.size))
	case zst || encoding == encodingZstd:
		_, err = io.Copy(w, s.compressed())
	default:
		err = s.writePlain(w)
	}
	if err != nil {
		panic(http.ErrAbortHandler)
	}
}

// writePlain writes the document decompressed, which costs less than
// sending it.
func (s *served) writePlain(w io.Writer) error {
	r, err := s.open()
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = io.Copy(w, r)
	return err
}

const (
	encodingZstd = "zstd"
	encodingGzip = "gzip"
)

// pickEncoding returns the encoding to answer an Accept-Encoding with:
// zstd, which the document is kept in, before gzip, or "" for neither.
func pickEncoding(values []string) string {
	accepts := map[string]bool{}
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			enc, params, _ := strings.Cut(part, ";")
			q, isQ := strings.CutPrefix(strings.ReplaceAll(params, " ", ""), "q=")
			f, err := strconv.ParseFloat(q, 64)
			accepts[strings.ToLower(strings.TrimSpace(enc))] = !isQ || err == nil && f > 0
		}
	}
	for _, enc := range []string{encodingZstd, encodingGzip} {
		if accepts[enc] {
			return enc
		}
	}
	return ""
}
