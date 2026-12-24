package apk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// patience is how long a request waits for a newer index when there is
	// an older one to serve, and downloadPatience how long a download does.
	patience         = 10 * time.Second
	downloadPatience = time.Second
	// viewTTL is how long one evaluation of every package of an index is
	// reused: verdicts of time-based rules (min-age) change while the
	// rule set does not. A download is always judged anew.
	viewTTL = 10 * time.Minute
	// judgeChunk is how many versions are judged at once.
	judgeChunk = 5000
	// maxAudited is how many refusals one evaluation of an index audits,
	// each once a day (format.AuditMemory). A rule that refuses more, as
	// min-age does with all of a branch seen for the first time, is logged
	// with their number instead: nobody asked for these packages, and a
	// refused download is always audited.
	maxAudited = 10000
	// maxRestricted is how many indexes for readers who may not see all
	// packages are kept.
	maxRestricted = 4
)

// builds bounds the indexes the process reads or writes at once. Each takes
// a core, and the memory of an index's text.
var builds = make(chan struct{}, 2)

func building(ctx context.Context, fn func() error) error {
	select {
	case builds <- struct{}{}:
		defer func() { <-builds }()
		return fn()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// served is an APKINDEX.tar.gz as it is served.
type served struct {
	doc         []byte
	sum         [sha256.Size]byte
	description string
	records     []*record
	// withheld are the packages policy refused every version of, sorted.
	withheld []string
	// would counts the versions a dry-run repository would have refused.
	would int
}

func newServed(description string, records []*record, signers *apksign.Signers) (*served, error) {
	doc, err := writeIndex(description, records, signers)
	if err != nil {
		return nil, err
	}
	return &served{doc: doc, sum: sha256.Sum256(doc), description: description, records: records}, nil
}

// restrict returns s, or an index of only the packages canRead allows when
// it lists others: a token scoped to paths lists what it may download.
func (s *served) restrict(ctx context.Context, kept *live.Recent[live.Value[served]], signers *apksign.Signers, canRead func(name string) bool) (*served, error) {
	h := sha256.New()
	h.Write(s.sum[:])
	may := map[string]bool{}
	var records []*record
	for _, r := range s.records {
		ok, known := may[r.name]
		if !known {
			ok = canRead(r.name)
			may[r.name] = ok
			if ok {
				_, _ = io.WriteString(h, r.name+"\x00")
			}
		}
		if ok {
			records = append(records, r)
		}
	}
	if len(records) == len(s.records) {
		return s, nil
	}
	key := string(h.Sum(nil))
	l := kept.Get(key)
	out, err := l.Get(ctx, 0, nil, func(ctx context.Context, last *served) (*served, error) {
		if last != nil {
			return last, nil
		}
		var out *served
		err := building(ctx, func() (err error) {
			out, err = newServed(s.description, records, signers)
			return err
		})
		if out != nil {
			out.would = s.would
		}
		return out, err
	})
	if err != nil {
		kept.Drop(key)
		return nil, err
	}
	kept.Keep(key, l)
	return out, nil
}

// serve answers s. extra is whatever else of the response depends on more
// than the document (headers), for the ETag.
//
// It has no Last-Modified, although apk sends nothing but If-Modified-Since:
// an index changes with the policy as well as with the upstream, and two
// replicas do not make it at the same time, so an honest date is not to be
// had, and a wrong one would keep a client on an index that still lists what
// is refused by now.
func (s *served) serve(w http.ResponseWriter, r *http.Request, extra string) {
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", indexContentType)
	sum := sha256.Sum256(append(s.sum[:], extra...))
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	hdr.Set("ETag", etag)
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(s.doc)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, bytes.NewReader(s.doc)); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// judge evaluates the policy of a repository on every package of an index.
type judge struct {
	repo    string
	deps    format.Deps
	log     *slog.Logger
	now     func() time.Time
	audited format.AuditMemory
}

func newJudge(repo string, deps format.Deps) *judge {
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &judge{repo: repo, deps: deps, log: log, now: time.Now}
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

// verdicts is what policy says of the packages of an index.
type verdicts struct {
	keep     []*record
	withheld []string
	would    int
}

// evaluate judges every package of x. info says what a package is judged
// by, and skip which packages are left out without a word.
func (j *judge) evaluate(ctx context.Context, req audit.Request, x *index, skip func(r *record) bool, info func(r *record) policy.VersionInfo) (*verdicts, error) {
	v := &verdicts{keep: make([]*record, 0, len(x.records))}
	judges := j.deps.Policy.JudgesMetadata()
	listed, refused := map[string]bool{}, map[string]bool{}
	var (
		chunk    []*record
		cs       []coord.Coordinates
		infos    = facts{}
		found    []policy.Result
		refusals int
	)
	keep := func(r *record) {
		listed[r.name] = true
		v.keep = append(v.keep, r)
	}
	flush := func() error {
		var p policy.Provider = infos
		if len(cs) > 0 && infos[cs[0]].CountFromFirstSeen {
			p = firstSeenFacts{infos}
		}
		results, err := j.deps.Policy.EvaluateMany(ctx, cs, p)
		if err != nil {
			return fmt.Errorf("apk: judging the index: %w", err)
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
			if res.Refused() {
				refused[chunk[i].name] = true
			} else {
				keep(chunk[i])
			}
		}
		chunk, cs = chunk[:0], cs[:0]
		clear(infos)
		return nil
	}
	for i := range x.records {
		r := &x.records[i]
		if skip != nil && skip(r) {
			continue
		}
		if !judges {
			keep(r)
			continue
		}
		vi := info(r)
		chunk, cs = append(chunk, r), append(cs, vi.Coordinates)
		infos[vi.Coordinates] = vi
		if len(cs) == judgeChunk {
			if err := flush(); err != nil {
				return nil, err
			}
		}
	}
	if len(cs) > 0 {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	for name := range refused {
		if !listed[name] {
			v.withheld = append(v.withheld, name)
		}
	}
	slices.Sort(v.withheld)
	j.audit(ctx, req, found, refusals)
	return v, nil
}

// audit records the refusals found while judging an index, of which there
// were n.
func (j *judge) audit(ctx context.Context, req audit.Request, found []policy.Result, n int) {
	if n > maxAudited {
		j.log.WarnContext(ctx, "apk: too many packages refused to audit each; refused downloads are audited",
			"repo", j.repo, "refused", n, "example", found[0].Coordinates.String(), "reason", found[0].Reason)
		return
	}
	for _, res := range found {
		if !j.audited.First(res, j.deps.Policy.RuleSetHash(), j.now()) {
			continue
		}
		if err := j.deps.Audit.Decision(ctx, req, res); err != nil {
			j.log.ErrorContext(ctx, "apk: audit decision", "repo", j.repo, "coords", res.Coordinates.String(), "err", err)
		}
	}
}

// setGroupHeaders tells a group which packages the member keeps out, and
// returns what it wrote for the ETag.
func setGroupHeaders(hdr http.Header, withheld []string, up *config.Upstream) string {
	var patterns []string
	if up != nil {
		for _, p := range up.Include {
			patterns = append(patterns, "+"+p)
		}
		for _, p := range up.Exclude {
			patterns = append(patterns, "-"+p)
		}
	}
	format.SetList(hdr, format.HeaderRefusedPackages, withheld)
	format.SetList(hdr, format.HeaderUpstreamPatterns, patterns)
	return "\x00" + strings.Join(append(slices.Clone(withheld), patterns...), "\x00")
}

// serveKeys answers p, a path below keys/: the public keys the repository
// signs its indexes with, by the file names clients must keep them under, or
// a list of those names. ok is false for any other path.
func serveKeys(w http.ResponseWriter, r *http.Request, p string, signers *apksign.Signers) (ok bool) {
	file, ok := strings.CutPrefix(p, keysDir+"/")
	if !ok {
		return false
	}
	var names strings.Builder
	if signers != nil {
		for _, k := range signers.All() {
			if file == k.KeyName() {
				format.Sandbox(w.Header())
				hosted.WriteGenerated(w, r, "application/x-pem-file", k.PublicKey())
				return true
			}
			names.WriteString(k.KeyName() + "\n")
		}
	}
	switch {
	case signers == nil:
		format.WriteTextError(w, http.StatusNotFound, "not found: this repository passes the upstream's own indexes through (apk.filter_index: false), which its upstream's keys verify")
	case file == "":
		hosted.WriteGenerated(w, r, "text/plain; charset=utf-8", []byte(names.String()))
	default:
		format.WriteTextError(w, http.StatusNotFound, "not found: "+keysDir+"/ lists the keys this repository signs with")
	}
	return true
}

// deny answers a write to a read-only repository.
func deny(w http.ResponseWriter) {
	w.Header().Set("Allow", "GET, HEAD")
	format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
}
