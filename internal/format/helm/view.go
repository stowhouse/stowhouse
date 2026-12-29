package helm

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// viewTTL is how long one evaluation of every version of an index is
// reused: verdicts of time-based rules (min-age) change while the rule
// set does not. A download is always judged anew.
const viewTTL = 10 * time.Minute

// buildTimeout bounds reading and judging an index, which every request
// waiting for it shares and which therefore outlives the one that began
// it.
const buildTimeout = 5 * time.Minute

// indexLine is one chart in a served index: its name and the JSON array
// of its entries. Each is a line of its own (see splitLines).
type indexLine struct {
	name    string
	entries []byte
}

// indexTail is what a served index holds besides its entries.
type indexTail struct {
	Generated  string      `json:"generated,omitempty"`
	ServerInfo *serverInfo `json:"serverInfo,omitempty"`
}

type serverInfo struct {
	ContextPath string `json:"contextPath"`
}

// rendered is a served index.yaml: compressed, since a large one is mostly
// repetition, with the size and SHA-256 of the document itself.
type rendered struct {
	gz   []byte
	size int64
	sum  [sha256.Size]byte
}

const indexHead = `{"apiVersion":"v1","entries":{`

// render writes an index of lines. The same lines give the same bytes.
func render(lines []indexLine, tail indexTail) (*rendered, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	out := &rendered{}
	h := sha256.New()
	w := io.MultiWriter(zw, h)
	put := func(parts ...[]byte) {
		for _, p := range parts {
			n, _ := w.Write(p) // neither a bytes.Buffer nor a hash fails
			out.size += int64(n)
		}
	}
	put([]byte(indexHead))
	for i, l := range lines {
		sep := ",\n"
		if i == 0 {
			sep = "\n"
		}
		key, err := json.Marshal(l.name)
		if err != nil {
			return nil, err
		}
		put([]byte(sep), key, []byte(":"), l.entries)
	}
	t, err := json.Marshal(tail)
	if err != nil {
		return nil, err
	}
	put([]byte("\n}"))
	if len(t) > len("{}") {
		put([]byte(","), t[1:])
	} else {
		put([]byte("}"))
	}
	put([]byte("\n"))
	if err := zw.Close(); err != nil {
		return nil, err
	}
	out.gz = buf.Bytes()
	h.Sum(out.sum[:0])
	return out, nil
}

// splitLines reads back an index that render wrote.
func splitLines(doc []byte) ([]indexLine, indexTail, error) {
	bad := errors.New("not an index as stowhouse writes it")
	var tail indexTail
	rest, ok := bytes.CutPrefix(doc, []byte(indexHead+"\n"))
	if !ok {
		return nil, tail, bad
	}
	var lines []indexLine
	for {
		line, more, ok := bytes.Cut(rest, []byte("\n"))
		if !ok {
			return nil, tail, bad
		}
		if len(line) > 0 && line[0] == '}' {
			if end := bytes.TrimPrefix(line[1:], []byte(",")); len(end) > 1 {
				if err := json.Unmarshal(append([]byte("{"), end...), &tail); err != nil {
					return nil, tail, bad
				}
			}
			return lines, tail, nil
		}
		line = bytes.TrimSuffix(line, []byte(","))
		i := bytes.Index(line, []byte(`":[`))
		if i < 1 || line[0] != '"' || !validName(string(line[1:i])) {
			return nil, tail, bad
		}
		lines = append(lines, indexLine{name: string(line[1:i]), entries: line[i+2:]})
		rest = more
	}
}

// view is an index as policy lets it be served.
type view struct {
	idx *index
	// lines are the charts with a version that is served.
	lines []indexLine
	tail  indexTail
	body  *rendered
	// refused are the refused versions, as "<chart>@<version>", and would
	// the number a dry-run repository would have refused.
	refused []string
	would   int
}

// judge evaluates the policy of a repository on every version of an index
// and audits each refusal once in a while (format.AuditMemory): nobody
// asked for the version, but the index leaves it out.
type judge struct {
	repo    string
	deps    format.Deps
	log     *slog.Logger
	now     func() time.Time
	audited format.AuditMemory
	views   slot[*view]
}

// view returns idx without the versions policy refuses and the charts skip
// reports, which are left out without a word. tail is written after the
// entries.
func (j *judge) view(r *http.Request, idx *index, tail indexTail, skip func(name string) bool, info func(c *chart, rel *release) policy.VersionInfo) (*view, error) {
	// The live approvals are part of the key: one added or revoked shows
	// in the next request (ADR 0052), not viewTTL later.
	key := strings.Join([]string{idx.id, tail.Generated, j.deps.Policy.RuleSetHash(), j.deps.Policy.ApprovalState(ecosystem, ""),
		strconv.FormatInt(j.now().Unix()/int64(viewTTL/time.Second), 10)}, "\x00")
	return j.views.get(key, func() (*view, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), buildTimeout)
		defer cancel()
		return j.evaluate(ctx, r, idx, tail, skip, info)
	})
}

func (j *judge) evaluate(ctx context.Context, r *http.Request, idx *index, tail indexTail, skip func(string) bool, info func(*chart, *release) policy.VersionInfo) (*view, error) {
	var cs []coord.Coordinates
	infos := map[coord.Coordinates]policy.VersionInfo{}
	charts := make([]*chart, 0, len(idx.charts))
	for i := range idx.charts {
		c := &idx.charts[i]
		if skip != nil && skip(c.name) {
			continue
		}
		charts = append(charts, c)
		for k := range c.releases {
			vi := info(c, &c.releases[k])
			cs = append(cs, vi.Coordinates)
			infos[vi.Coordinates] = vi
		}
	}
	results, err := j.deps.Policy.EvaluateMany(ctx, cs, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return infos[c], nil
	}))
	if err != nil {
		return nil, fmt.Errorf("helm: judging the index: %w", err)
	}
	v := &view{idx: idx, tail: tail}
	req := format.AuditRequest(r, j.repo, j.deps.TrustedProxies)
	refused := map[coord.Coordinates]bool{}
	for _, res := range results {
		if (res.Refused() || format.DryRunWouldRefuse(res)) && j.audited.First(res, j.deps.Policy.RuleSetHash(), j.now()) {
			if err := j.deps.Audit.Decision(ctx, req, res); err != nil {
				j.log.ErrorContext(ctx, "helm: audit decision", "repo", j.repo, "coords", res.Coordinates.String(), "err", err)
			}
		}
		if j.deps.Policy.DryRun() && res.WouldRefuse() {
			v.would++
		}
		if res.Refused() {
			refused[res.Coordinates] = true
			v.refused = append(v.refused, res.Coordinates.Name+"@"+res.Coordinates.Version)
		}
	}
	for _, c := range charts {
		var kept [][]byte
		for k := range c.releases {
			if !refused[coords(c.name, c.releases[k].version)] {
				kept = append(kept, c.releases[k].line)
			}
		}
		if len(kept) > 0 {
			v.lines = append(v.lines, newLine(c.name, kept))
		}
	}
	v.body, err = render(v.lines, tail)
	return v, err
}

// newLine is the line of chart name with entries.
func newLine(name string, entries [][]byte) indexLine {
	return indexLine{name: name, entries: slices.Concat([]byte("["), bytes.Join(entries, []byte(",")), []byte("]"))}
}

// readable returns body, or an index of only the lines canRead allows
// when there are others: a token scoped to paths lists what it may
// download.
func readable(lines []indexLine, tail indexTail, body *rendered, canRead func(name string) bool) (*rendered, error) {
	kept := make([]indexLine, 0, len(lines))
	for _, l := range lines {
		if canRead(l.name) {
			kept = append(kept, l)
		}
	}
	if len(kept) == len(lines) {
		return body, nil
	}
	return render(kept, tail)
}

// serveIndex answers an index. extra is whatever else of the response
// depends on more than the document (headers), for the ETag.
func serveIndex(w http.ResponseWriter, r *http.Request, body *rendered, extra string) {
	sum := sha256.Sum256(append(body.sum[:], extra...))
	tag := hex.EncodeToString(sum[:16])
	gz := acceptsGzip(r.Header.Values("Accept-Encoding"))
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Vary", "Accept-Encoding")
	// Two representations of one document have two strong validators.
	etag := `"` + tag + `"`
	if gz {
		etag = `"` + tag + `-gzip"`
	}
	hdr.Set("ETag", etag)
	if inm := r.Header.Get("If-None-Match"); hosted.ETagMatches(inm, `"`+tag+`"`) || hosted.ETagMatches(inm, `"`+tag+`-gzip"`) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", indexContentType)
	size := body.size
	if gz {
		hdr.Set("Content-Encoding", "gzip")
		size = int64(len(body.gz))
	}
	hdr.Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if gz {
		_, _ = w.Write(body.gz)
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(body.gz))
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	_, _ = io.CopyN(w, zr, body.size)
}

// acceptsGzip reports whether an Accept-Encoding names gzip, and does not
// refuse it with q=0.
func acceptsGzip(values []string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			enc, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
				continue
			}
			q, isQ := strings.CutPrefix(strings.ReplaceAll(params, " ", ""), "q=")
			f, err := strconv.ParseFloat(q, 64)
			return !isQ || err == nil && f > 0
		}
	}
	return false
}

// later returns the later of two "generated" times, "" being none.
func later(a, b string) string {
	ta, _ := time.Parse(time.RFC3339Nano, a)
	tb, err := time.Parse(time.RFC3339Nano, b)
	if err != nil || !tb.After(ta) {
		return a
	}
	return b
}
