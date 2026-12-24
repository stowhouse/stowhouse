package load

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1" //nolint:gosec // npm's dist.shasum is SHA-1 by definition.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// errNoVersion is the error of an edit answer without a version.
var errNoVersion = errors.New("no version")

// MaxBody is the most of a response body an operation reads.
const MaxBody = 64 << 20

// BalancerErrorHeader is set on a response the Balancer made itself
// because no replica answered.
const BalancerErrorHeader = "X-Load-Balancer-Error"

// Target is where operations send requests: a base URL (the load
// balancer's) and the token to send as a bearer token.
type Target struct {
	URL   string
	Token string
}

// Response is an answer an operation read in full.
type Response struct {
	Code   int
	Header http.Header
	Body   []byte
}

// Fetch sends method to t.URL+path with body (nil for none) and the
// extra headers in hdr (name, value pairs), reads the whole answer, and
// returns it. An answer whose status is not in want (200 when want is
// empty) is returned with a *StatusError; a request that got no answer
// returns that error.
func (t Target) Fetch(ctx context.Context, c *http.Client, method, path string, body []byte, want []int, hdr ...string) (*Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.URL+path, rd)
	if err != nil {
		return nil, err
	}
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err != nil {
		return nil, fmt.Errorf("%s %s: reading the body: %w", method, path, err)
	}
	r := &Response{Code: resp.StatusCode, Header: resp.Header, Body: b}
	if len(want) == 0 {
		want = []int{http.StatusOK}
	}
	if !slices.Contains(want, resp.StatusCode) {
		return r, &StatusError{Method: method, Path: path, Code: resp.StatusCode, Body: snippet(b),
			Balancer: resp.Header.Get(BalancerErrorHeader) != ""}
	}
	return r, nil
}

func snippet(b []byte) string {
	const n = 200
	s := strings.TrimSpace(string(b))
	if len(s) > n {
		s = s[:n] + "..."
	}
	return s
}

// SHA256 returns the hex SHA-256 of b.
func SHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Get is an idempotent operation that GETs path from t, wants 200 and, if
// sha256 is set, a body with that hex SHA-256. accept, if set, is sent as
// the Accept header.
func Get(name string, weight int, t Target, path, accept, sha256 string) Op {
	return Op{Name: name, Idempotent: true, Weight: weight, Do: func(ctx context.Context, w *Worker) error {
		var hdr []string
		if accept != "" {
			hdr = []string{"Accept", accept}
		}
		r, err := t.Fetch(ctx, w.Client, http.MethodGet, path, nil, nil, hdr...)
		if err != nil {
			return err
		}
		if sha256 != "" {
			if got := SHA256(r.Body); got != sha256 {
				return &MismatchError{Path: path, Want: sha256, Got: got}
			}
		}
		return nil
	}}
}

// Publish is one publish attempt.
type Publish struct {
	Package, Version string
	// SHA256 is the hex SHA-256 of the published file.
	SHA256  string
	Outcome Outcome
	// Conflict is set for an attempt stowhouse refused because the
	// version exists: the expected answer to every attempt at a contended
	// version but one.
	Conflict bool
	Err      string
}

// PublishLog records publish attempts. It is safe for concurrent use.
type PublishLog struct {
	mu   sync.Mutex
	list []Publish
}

func (l *PublishLog) add(p Publish) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, p)
}

// All returns every attempt so far.
func (l *PublishLog) All() []Publish {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.list)
}

// Packages returns the attempts grouped by package name, sorted by name.
func (l *PublishLog) Packages() ([]string, map[string][]Publish) {
	m := map[string][]Publish{}
	for _, p := range l.All() {
		m[p.Package] = append(m[p.Package], p)
	}
	return sortedKeys(m), m
}

// NPMTarballPath is the path of name@version's tarball in the npm
// repository at repoPath ("/repository/<repo>"), for an unscoped name.
func NPMTarballPath(repoPath, name, version string) string {
	return repoPath + "/" + name + "/-/" + name + "-" + version + ".tgz"
}

// NPMPublish is a non-idempotent operation publishing unique versions to
// the hosted npm repository at repoPath ("/repository/<repo>"): worker w
// publishes versions 1.<w>.<n> of <prefix>-<w>, one package per worker,
// with n counting every call of the operation (so a later Run, whose
// workers reuse the IDs, still publishes new versions). 200 and 201 are
// OK; every attempt is logged.
func NPMPublish(name string, weight int, t Target, repoPath, prefix string, log *PublishLog) Op {
	var calls atomic.Int64
	return Op{Name: name, Weight: weight, Do: func(ctx context.Context, w *Worker) error {
		pkg := fmt.Sprintf("%s-%d", prefix, w.ID)
		ver := fmt.Sprintf("1.%d.%d", w.ID, calls.Add(1))
		return npmPublish(ctx, w.Client, t, repoPath, pkg, ver, false, log)
	}}
}

// NPMContended is a non-idempotent operation publishing version of pkg on
// every call: one attempt should win and every other be refused because
// the version exists (see versionExists), which counts as OK and is
// logged as a Conflict.
func NPMContended(name string, weight int, t Target, repoPath, pkg, version string, log *PublishLog) Op {
	return Op{Name: name, Weight: weight, Do: func(ctx context.Context, w *Worker) error {
		return npmPublish(ctx, w.Client, t, repoPath, pkg, version, true, log)
	}}
}

// npmPublish PUTs the document npm publish sends for pkg@ver and logs the
// attempt. With contended, a 409 is a Conflict and returns nil.
func npmPublish(ctx context.Context, c *http.Client, t Target, repoPath, pkg, ver string, contended bool, log *PublishLog) error {
	tgz, err := NPMTarball(pkg, ver)
	if err != nil {
		return err
	}
	doc, err := json.Marshal(NPMPublishDoc(pkg, ver, tgz))
	if err != nil {
		return err
	}
	want := []int{http.StatusOK, http.StatusCreated}
	_, err = t.Fetch(ctx, c, http.MethodPut, repoPath+"/"+url.PathEscape(pkg), doc, want, "Content-Type", "application/json")
	p := Publish{Package: pkg, Version: ver, SHA256: SHA256(tgz), Outcome: Classify(err)}
	var se *StatusError
	if contended && errors.As(err, &se) && !se.Balancer && versionExists(se) {
		p.Outcome, p.Conflict, err = OK, true, nil
	}
	if err != nil {
		p.Err = err.Error()
	}
	if ctx.Err() == nil {
		log.add(p)
	}
	return err
}

// versionExists reports whether se is stowhouse refusing a publish
// because the version exists: npm's own answer, a 403 "cannot publish
// over the previously published versions", or a 409.
func versionExists(se *StatusError) bool {
	return se.Code == http.StatusConflict ||
		(se.Code == http.StatusForbidden && strings.Contains(se.Body, "cannot publish over the previously published versions"))
}

// NPMTarball returns a package tarball for name@version: a gzipped tar
// holding package/package.json, as npm pack writes it.
func NPMTarball(name, version string) ([]byte, error) {
	pj, err := json.Marshal(map[string]string{"name": name, "version": version, "license": "MIT"})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(pj)), Typeflag: tar.TypeReg}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(pj); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// NPMPublishDoc is the body npm publish PUTs for name@ver with tarball
// tgz, tagged latest.
func NPMPublishDoc(name, ver string, tgz []byte) map[string]any {
	sha1Sum := sha1.Sum(tgz) //nolint:gosec // npm's digest.
	sha512Sum := sha512.Sum512(tgz)
	file := name + "-" + ver + ".tgz"
	return map[string]any{
		"_id":       name,
		"name":      name,
		"dist-tags": map[string]any{"latest": ver},
		"versions": map[string]any{ver: map[string]any{
			"name": name, "version": ver, "_id": name + "@" + ver,
			"dist": map[string]any{
				"shasum":    hex.EncodeToString(sha1Sum[:]),
				"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sha512Sum[:]),
				"tarball":   "http://registry.invalid/" + name + "/-/" + file,
			},
		}},
		"_attachments": map[string]any{file: map[string]any{
			"content_type": "application/octet-stream",
			"data":         base64.StdEncoding.EncodeToString(tgz),
			"length":       len(tgz),
		}},
	}
}

// Edit is one repository edit attempt.
type Edit struct {
	Repo string
	// Marker is the number the attempt's spec was built from, unique
	// among every attempt of one RepositoryEdit operation: the stored
	// repository shows which attempt wrote it.
	Marker  int
	Outcome Outcome
	// Version is the repository's version after an OK attempt. Versions
	// increase, but need not be consecutive (Postgres takes them from one
	// sequence for every repository).
	Version int64
	Err     string
}

// EditLog records repository edit attempts. It is safe for concurrent
// use.
type EditLog struct {
	mu   sync.Mutex
	list []Edit
}

func (l *EditLog) add(e Edit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, e)
}

// Repos returns each repository's attempts in the order they were made,
// keyed by name, and the names sorted. One worker makes every attempt on
// a repository, one after another, so the log's order is their order,
// across Runs too.
func (l *EditLog) Repos() ([]string, map[string][]Edit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := map[string][]Edit{}
	for _, e := range l.list {
		m[e.Repo] = append(m[e.Repo], e)
	}
	return sortedKeys(m), m
}

// PossibleStates returns what stored state may hold after the attempts es
// (one repository's, in order): the last OK attempt (a zero Edit, meaning
// no repository, when there is none), and every ambiguous attempt after
// it, which may or may not have been applied. A Failed attempt was not
// applied.
func PossibleStates(es []Edit) []Edit {
	out := []Edit{{}}
	for _, e := range es {
		switch e.Outcome {
		case OK:
			out = []Edit{e}
		case Ambiguous:
			out = append(out, e)
		case Failed:
		}
	}
	return out
}

// RepositoryEdit is a non-idempotent operation editing runtime
// repositories through the admin API at t (an admin-scope token): worker w
// owns the repository <prefix>-<w>, creates it when the GET finds none and
// otherwise PUTs spec with the version it read as If-Match. spec returns
// the repository's JSON for name built from marker, which is unique to
// the attempt (1, 2, 3, ... across every call of the operation), so the
// stored content shows which attempt wrote it. Every attempt is logged.
func RepositoryEdit(name string, weight int, t Target, prefix string, spec func(name string, marker int) []byte, log *EditLog) Op {
	var markers atomic.Int64
	return Op{Name: name, Weight: weight, Do: func(ctx context.Context, w *Worker) error {
		repo := fmt.Sprintf("%s-%d", prefix, w.ID)
		marker := int(markers.Add(1))
		e, err := editRepository(ctx, w.Client, t, repo, spec(repo, marker))
		e.Repo, e.Marker = repo, marker
		if err != nil {
			e.Err = err.Error()
		}
		if ctx.Err() == nil {
			log.add(e)
		}
		return err
	}}
}

func editRepository(ctx context.Context, c *http.Client, t Target, repo string, body []byte) (Edit, error) {
	const api = "/api/v1/repositories"
	r, err := t.Fetch(ctx, c, http.MethodGet, api+"/"+url.PathEscape(repo), nil, []int{http.StatusOK, http.StatusNotFound})
	if err != nil {
		// Nothing was written.
		return Edit{Outcome: Failed}, err
	}
	ct := []string{"Content-Type", "application/json"}
	if r.Code == http.StatusNotFound {
		r, err = t.Fetch(ctx, c, http.MethodPost, api, body, []int{http.StatusCreated}, ct...)
	} else {
		r, err = t.Fetch(ctx, c, http.MethodPut, api+"/"+url.PathEscape(repo), body, nil, append(ct, "If-Match", r.Header.Get("ETag"))...)
	}
	if err != nil {
		return Edit{Outcome: Classify(err)}, err
	}
	var got struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(r.Body, &got); err != nil || got.Version <= 0 {
		// The write was applied; its version is unknown.
		return Edit{Outcome: Ambiguous}, fmt.Errorf("edit %s: no version in the answer: %w: %s", repo, errors.Join(err, errNoVersion), snippet(r.Body))
	}
	return Edit{Outcome: OK, Version: got.Version}, nil
}
