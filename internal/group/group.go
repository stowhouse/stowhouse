// Package group holds what every group repository handler (npm, PyPI,
// generic, oci) shares: resolving the members, handing them requests in
// process, the order members are asked in and the rules that decide when
// a member's answer is final, routing writes to the writable member, and
// the member metrics. Each format's group handler keeps only its protocol:
// which paths are metadata to merge, how to merge it, and which are
// artifacts to stream.
//
// A group calls each member's complete handler (authentication and
// metrics included, see format.Members) with a clone of the client's
// request whose path is rewritten to the member's mount. Members are
// looked up at every request, so a runtime member that is rebuilt is used
// at once, and one that is not served at the moment answers 503 rather
// than breaking the group.
//
// Reads: the group authorizes the read on itself with the package path
// (AuthorizeRead), then marks the member request with
// auth.WithReadAuthorized, so members decide every read as a read of the
// group: a principal reads every member of a group it may read, and a
// token scoped to paths of the group sees only those paths through any
// member, listings included. Writes are handed to the writable member
// unmarked (Forward), so the member authorizes them against itself.
//
// Member answers, the result label of stowhouse_group_member_requests_total:
//
//   - hit: 2xx or 304. Metadata is collected for merging; an artifact is
//     streamed to the client as the member writes it.
//   - miss: 404 or 410. The next member is asked.
//   - refused: any other 4xx, in practice a policy 403. Final: no later
//     member is asked, so a public proxy can never satisfy what a
//     member's policy refused.
//   - error: 5xx, a member not served now, or a member that aborted its
//     response. From a proxy, the next proxy is asked, and the first
//     error is the answer when none has the content. From a hosted member
//     it is final (below), and so it is for a format whose names come from
//     one member (Probe.OneProxy).
//
// Dependency confusion: if a package name exists in any hosted member, no
// proxy member is asked about it, so a public package that takes an
// internal name (whatever its version) is never merged into the group's
// metadata or served from it, as Nexus and Artifactory do for "exclusive"
// names. A name "exists" in a hosted member when it has content or is
// claimed (meta.HostedClaim: published once, every version since
// unpublished), which the member says with format.HeaderHostedClaim on its
// 404. Names matching the group's exclusive patterns are never asked of a
// proxy either. Hosted members are therefore always asked first (Collect,
// Serve), and a hosted member that fails is final for the whole request:
// without its answer the group cannot tell an internal name from a public
// one, and a merge without it could take a version from a later member
// that it would have answered differently. A member that is not served
// now counts as hosted for this rule, since its type is unknown.
//
// Policy is the union of the members' in member order: a version a member
// refused (format.HeaderRefusedVersions) is left out of every later
// member's contribution to a merge, and a refused artifact is final.
//
// Memory: a merge holds its members' documents at once. One request
// buffers at most MaxDocumentBytes across all members (502 beyond), and
// every group of the server shares format.Deps.GroupMemory (config
// server.group_merge_memory): a request that cannot reserve what it
// buffers within a short wait answers 503 with Retry-After.
package group

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// MaxDocumentBytes bounds the metadata one group request buffers, across
// all its members' answers, to merge it. Proxies stream metadata and have
// no default limit (ADR 0008), but a merge needs every member's document
// at once; 128 MiB is several times the largest npm packument on the
// public registry.
const MaxDocumentBytes = 128 << 20

// mergeWait is how long a request waits for format.Deps.GroupMemory to
// have room before it answers 503.
const mergeWait = 2 * time.Second

// reserveChunk is the least a request reserves of GroupMemory at a time,
// so that a document arriving in small writes does not take the lock for
// each.
const reserveChunk = 1 << 20

// retryAfter is the Retry-After of a 503 for want of merge memory, in
// seconds.
const retryAfter = "5"

// maxErrorBody bounds the body kept of a member answer that is not
// streamed (a miss, refusal or error), which may be relayed to the client.
const maxErrorBody = 64 << 10

// Results of a member request, the result label of
// stowhouse_group_member_requests_total.
const (
	ResultHit     = "hit"
	ResultMiss    = "miss"
	ResultRefused = "refused"
	ResultError   = "error"
)

// WriteErrorFunc writes an error response in a format's convention:
// format.WriteJSONError for npm, format.WriteTextError otherwise.
type WriteErrorFunc func(w http.ResponseWriter, status int, msg string)

// errTooLarge stops a member writing more than the request may buffer,
// and errBusy one writing while the server's merge memory is used up.
var (
	errTooLarge = errors.New("group: member answers larger than the limit")
	errBusy     = errors.New("group: merge memory in use")
)

// Group is what one group repository's handler shares with the others. It
// is safe for concurrent use.
type Group struct {
	name       string
	mount      string
	format     string
	members    []string
	writable   string
	resolve    format.Members
	auth       *auth.Authenticator
	metrics    *metrics.Metrics
	log        *slog.Logger
	baseURL    string
	trusted    []netip.Prefix
	writeError WriteErrorFunc
	// mountOf is the mount path of a repository by name: format.MountPath,
	// or the format's own (WithMount).
	mountOf   func(name string) string
	exclusive []string
	memory    *format.MemoryBudget
	// maxDocument is MaxDocumentBytes and wait mergeWait; tests shrink
	// them.
	maxDocument int64
	wait        time.Duration
}

// Option changes how New builds a Group.
type Option func(*Group)

// WithMount serves the group and asks its members under mount(name)
// rather than format.MountPath(name): oci repositories are mounted at
// "/v2/<name>/" (ADR 0041). mount must end in "/".
func WithMount(mount func(name string) string) Option {
	return func(g *Group) { g.mountOf = mount }
}

// New returns the Group of repo, a group repository that passed config
// validation; deps must pass ValidateGroup.
func New(repo config.Repository, deps format.Deps, writeError WriteErrorFunc, opts ...Option) (*Group, error) {
	if err := deps.ValidateGroup(); err != nil {
		return nil, err
	}
	if repo.Type != config.TypeGroup || repo.Group == nil || len(repo.Group.Members) == 0 {
		return nil, fmt.Errorf("group: repository %s is not a group with members", repo.Name)
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	g := &Group{
		name: repo.Name, format: repo.Format,
		members: repo.Group.Members, writable: repo.Group.WritableMember,
		resolve: deps.Members, auth: deps.Auth, metrics: deps.Metrics, log: log,
		baseURL: deps.BaseURL, trusted: deps.TrustedProxies, mountOf: format.MountPath,
		writeError: writeError, exclusive: repo.Group.Exclusive, memory: deps.GroupMemory,
		maxDocument: MaxDocumentBytes, wait: mergeWait,
	}
	for _, o := range opts {
		o(g)
	}
	g.mount = g.mountOf(repo.Name)
	return g, nil
}

// Name is the group's name.
func (g *Group) Name() string { return g.name }

// Mount is the group's mount path, "/repository/<name>/" (or what
// WithMount gives).
func (g *Group) Mount() string { return g.mount }

// URL is the group's public URL for r, without a trailing slash.
func (g *Group) URL(r *http.Request) string {
	return format.RepoURL(r, g.baseURL, g.trusted, g.name)
}

// MemberURL is member's public URL for r, without a trailing slash: the
// prefix of the URLs member writes into the metadata it answers r's
// clones with, which carry r's host and forwarding headers.
func (g *Group) MemberURL(r *http.Request, member string) string {
	return format.RepoURL(r, g.baseURL, g.trusted, member)
}

// WriteError writes an error response in the format's convention.
func (g *Group) WriteError(w http.ResponseWriter, status int, msg string) {
	g.writeError(w, status, msg)
}

// Log is the group's logger.
func (g *Group) Log() *slog.Logger { return g.log }

// SetMetadataCaching sets the caching headers of a merged metadata
// answer (see format.SetMetadataCaching).
func (g *Group) SetMetadataCaching(hdr http.Header) {
	format.SetMetadataCaching(hdr, g.baseURL, g.trusted)
}

// HasWritable reports whether the group has a writable member.
func (g *Group) HasWritable() bool { return g.writable != "" }

// Principal is the request's principal: a token name, or "anonymous".
func (g *Group) Principal(r *http.Request) string { return auth.Principal(r.Context()) }

// Authenticated reports whether the request presented credentials,
// answering 401 itself when it did not (and authentication is on).
func (g *Group) Authenticated(w http.ResponseWriter, r *http.Request) bool {
	if g.auth == nil || !auth.IdentityFrom(r.Context()).IsAnonymous() {
		return true
	}
	g.auth.Deny(w, r, g.name, g.auth.Authorize(auth.Identity{}, g.name, auth.ActionWrite, ""))
	return false
}

// AuthorizeRead authorizes a read of path (the package name, project or
// file path; "" for a listing) in the group, answering the request itself
// and returning false when it is refused.
func (g *Group) AuthorizeRead(w http.ResponseWriter, r *http.Request, path string) bool {
	if err := g.auth.AuthorizeRequest(r, g.name, auth.ActionRead, path); err != nil {
		g.auth.Deny(w, r, g.name, err)
		return false
	}
	return true
}

// CanRead reports whether the principal may read path in the group.
func (g *Group) CanRead(r *http.Request, path string) bool {
	return g.auth.AuthorizeRequest(r, g.name, auth.ActionRead, path) == nil
}

// Members returns the members in order as served now. A member that is
// not served (or no longer of the group's format) has a nil Handler.
func (g *Group) Members() []format.Member {
	out := make([]format.Member, len(g.members))
	for i, name := range g.members {
		m, ok := g.resolve.Member(name)
		if !ok || m.Handler == nil || m.Format != g.format || (m.Type != config.TypeHosted && m.Type != config.TypeProxy) {
			m = format.Member{Name: name}
		}
		out[i] = m
	}
	return out
}

// Exclusive reports whether name (a package name; "" for none) matches
// one of the group's exclusive patterns: only hosted members serve it.
func (g *Group) Exclusive(name string) bool {
	if name == "" {
		return false
	}
	for _, p := range g.exclusive {
		if config.MatchPathPattern(p, name) {
			return true
		}
	}
	return false
}

// hostedLike reports whether m counts as hosted for the dependency
// confusion rule: hosted, or not served now (its type unknown).
func hostedLike(m format.Member) bool { return m.Type != config.TypeProxy }

// Response is a member's answer, recorded.
type Response struct {
	Member format.Member
	Status int
	Header http.Header
	// Body is the answer's body: the whole document of a metadata hit, at
	// most maxErrorBody bytes of anything else.
	Body []byte
	// stop ends the whole request with this answer: the request's or the
	// server's merge memory ran out.
	stop bool
}

// Claimed reports whether the answer is a hosted member's 404 for a name
// it has claimed (format.HeaderHostedClaim): an internal name with
// nothing published under it now.
func (resp *Response) Claimed() bool {
	return resp.Status == http.StatusNotFound && hostedLike(resp.Member) && format.Claimed(resp.Header)
}

// Buffers is what one group request has buffered of its members'
// answers: at most MaxDocumentBytes in all, reserved from the server's
// format.Deps.GroupMemory as it grows. Release it when the request is
// answered. It is not safe for concurrent use (a request asks its members
// one at a time).
type Buffers struct {
	g *Group
	// left is what the request may still buffer; reserved what it holds
	// of GroupMemory but has not used yet; held all it holds.
	left, reserved, held int64
}

// Buffers returns the buffers of one request.
func (g *Group) Buffers() *Buffers { return &Buffers{g: g, left: g.maxDocument} }

// Release returns what b holds to the server's merge memory.
func (b *Buffers) Release() {
	b.g.memory.Release(b.held)
	b.held, b.reserved = 0, 0
}

// grow accounts n more bytes buffered: errTooLarge beyond the request's
// limit, errBusy when the server's merge memory has no room within the
// wait.
func (b *Buffers) grow(ctx context.Context, n int64) error {
	if err := b.reserve(ctx, n); err != nil {
		return err
	}
	b.reserved -= n
	b.left -= n
	return nil
}

// reserve makes sure b holds n bytes of the server's merge memory, with the
// same errors as grow, without accounting them as buffered: memory is
// reserved before it is allocated.
func (b *Buffers) reserve(ctx context.Context, n int64) error {
	if n > b.left {
		return errTooLarge
	}
	if n > b.reserved {
		chunk := min(max(n-b.reserved, reserveChunk), b.left-b.reserved)
		if err := b.g.memory.Acquire(ctx, chunk, b.g.wait); err != nil {
			return errBusy
		}
		b.reserved += chunk
		b.held += chunk
	}
	return nil
}

// Result classifies the answer: ResultHit, ResultMiss, ResultRefused or
// ResultError.
func (resp *Response) Result() string {
	switch s := resp.Status; {
	case s/100 == 2 || s == http.StatusNotModified:
		return ResultHit
	case s == http.StatusNotFound || s == http.StatusGone:
		return ResultMiss
	case s >= 500 || s < 200:
		return ResultError
	}
	return ResultRefused
}

// failure is the Response of a member that could not answer.
func (g *Group) failure(m format.Member, status int, msg string) *Response {
	// The group's own message: buffered outside the merge memory.
	rec := &recorder{hdr: http.Header{}, ctx: context.Background(), buf: &Buffers{g: g, left: maxErrorBody, reserved: maxErrorBody}}
	g.writeError(rec, status, msg)
	return &Response{Member: m, Status: rec.status, Header: rec.hdr, Body: rec.body.Bytes()}
}

// Failure is the Response a group's handler answers for a member whose
// answer it cannot use (a document it cannot read, 502) or for a failure
// of its own (500), in the format's error convention.
func (g *Group) Failure(m format.Member, status int, msg string) *Response {
	return g.failure(m, status, msg)
}

// unavailable is the Response of a member that is not served now.
func (g *Group) unavailable(r *http.Request, m format.Member) *Response {
	g.log.WarnContext(r.Context(), "group: member is not served; answering as unavailable",
		"repo", g.name, "member", m.Name)
	return g.failure(m, http.StatusServiceUnavailable, fmt.Sprintf("member %s of group %s is not available", m.Name, g.name))
}

func (g *Group) count(ctx context.Context, member, result string) {
	if g.metrics != nil && !inquiry.Active(ctx) {
		g.metrics.GroupMemberRequest(g.name, member, result)
	}
}

// conditional are request headers that would make a member answer
// something other than the whole document a merge needs.
var conditional = []string{"If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "If-Range", "Range"}

// memberRequest is r handed to member m: a clone with the path below the
// group's mount, sub (escaped, starting with "/"), moved below m's mount.
// A sub with a '?' carries its own query, which replaces r's ("?" alone
// clears it); otherwise r's query is kept. A read is marked
// auth.WithReadAuthorized and loses its body.
func (g *Group) memberRequest(r *http.Request, m format.Member, method, sub string, read bool) *http.Request {
	ctx := r.Context()
	if read {
		ctx = auth.WithReadAuthorized(ctx, m.Name, g.name)
	}
	req := r.Clone(ctx)
	req.Method = method
	if path, query, ok := strings.Cut(sub, "?"); ok {
		sub = path
		req.URL.RawQuery = query
	}
	p := g.mountOf(m.Name) + strings.TrimPrefix(sub, "/")
	req.URL.RawPath = p
	if u, err := url.PathUnescape(p); err == nil {
		req.URL.Path = u
	} else {
		req.URL.Path = p
	}
	req.RequestURI = ""
	if read {
		req.Body, req.ContentLength = http.NoBody, 0
		req.Header.Del("Content-Length")
	}
	return req
}

// call serves req with h, reporting whether h aborted its response
// (panic(http.ErrAbortHandler), the way handlers cut a failed stream
// short). Any other panic is a bug and is not recovered here.
func call(h http.Handler, w http.ResponseWriter, req *http.Request) (aborted bool) {
	defer func() {
		if p := recover(); p != nil {
			if p != http.ErrAbortHandler { //nolint:errorlint // The sentinel is panicked as is.
				panic(p)
			}
			aborted = true
		}
	}()
	h.ServeHTTP(w, req)
	return false
}

// Fetch asks member m for sub with method (GET or HEAD) and records the
// answer in buf, for a merge or a decision. The request carries r's
// headers without the conditional ones, then hdr's. An aborted answer and
// a member not served now are answered as errors (502, 503); an answer
// that takes buf beyond MaxDocumentBytes (502) or the server's merge
// memory (503, Retry-After) ends the request (Collect relays it).
func (g *Group) Fetch(r *http.Request, buf *Buffers, m format.Member, method, sub string, hdr http.Header) *Response {
	return g.fetch(r, buf, m, method, sub, hdr, nil)
}

// Post asks member m for sub with a POST of body that only reads (npm's
// audit), as Fetch does: the member decides it as a read of the group.
func (g *Group) Post(r *http.Request, buf *Buffers, m format.Member, sub string, body []byte, hdr http.Header) *Response {
	return g.fetch(r, buf, m, http.MethodPost, sub, hdr, body)
}

// fetch implements Fetch and Post.
func (g *Group) fetch(r *http.Request, buf *Buffers, m format.Member, method, sub string, hdr http.Header, body []byte) *Response {
	var resp *Response
	if m.Handler == nil {
		resp = g.unavailable(r, m)
	} else {
		req := g.memberRequest(r, m, method, sub, true)
		for _, h := range conditional {
			req.Header.Del(h)
		}
		for k, v := range hdr {
			req.Header[k] = slices.Clone(v)
		}
		if body != nil {
			req.Header.Del("Content-Encoding")
			req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		rec := &recorder{hdr: http.Header{}, ctx: r.Context(), buf: buf, head: method == http.MethodHead}
		aborted := call(m.Handler, rec, req)
		switch {
		case errors.Is(rec.err, errTooLarge):
			g.log.WarnContext(r.Context(), "group: member answers too large to merge",
				"repo", g.name, "member", m.Name, "limit", g.maxDocument)
			resp = g.failure(m, http.StatusBadGateway,
				fmt.Sprintf("members answered more than the %d bytes a group merges", g.maxDocument))
			resp.stop = true
		case rec.err != nil:
			g.log.WarnContext(r.Context(), "group: no merge memory left; answering 503", "repo", g.name, "member", m.Name)
			resp = g.failure(m, http.StatusServiceUnavailable,
				fmt.Sprintf("group %s is merging too much at once; retry later", g.name))
			resp.Header.Set("Retry-After", retryAfter)
			resp.stop = true
		case aborted:
			resp = g.failure(m, http.StatusBadGateway, fmt.Sprintf("member %s failed mid-response", m.Name))
		default:
			resp = &Response{Member: m, Status: cmp.Or(rec.status, http.StatusOK), Header: rec.hdr, Body: rec.body.Bytes()}
		}
	}
	g.count(r.Context(), m.Name, resp.Result())
	return resp
}

// Save asks member m for sub with GET as Fetch does, but writes the body
// of a 200 to w, a file of the caller's, instead of keeping it in the
// merge memory: for a merge of documents larger than that. The Response
// has no Body then. A w that fails is an answer of 500.
func (g *Group) Save(r *http.Request, w io.Writer, m format.Member, sub string, hdr http.Header) *Response {
	if m.Handler == nil {
		resp := g.unavailable(r, m)
		g.count(r.Context(), m.Name, resp.Result())
		return resp
	}
	req := g.memberRequest(r, m, http.MethodGet, sub, true)
	for _, h := range conditional {
		req.Header.Del(h)
	}
	for k, v := range hdr {
		req.Header[k] = slices.Clone(v)
	}
	sw := &saveWriter{w: w, hdr: http.Header{}}
	aborted := call(m.Handler, sw, req)
	var resp *Response
	switch {
	case sw.err != nil:
		g.log.ErrorContext(r.Context(), "group: saving a member's answer", "repo", g.name, "member", m.Name, "err", sw.err)
		resp = g.failure(m, http.StatusInternalServerError, "internal error")
	case aborted:
		resp = g.failure(m, http.StatusBadGateway, fmt.Sprintf("member %s failed mid-response", m.Name))
	default:
		resp = &Response{Member: m, Status: cmp.Or(sw.status, http.StatusOK), Header: sw.hdr, Body: sw.body.Bytes()}
	}
	g.count(r.Context(), m.Name, resp.Result())
	return resp
}

// Stream asks member m for sub with r's method and headers. When the
// member answers 2xx, 304 or 307 the answer goes to w as the member writes it,
// never buffered, and Stream reports served. Otherwise nothing reaches w
// and the member's answer is returned for the caller to decide on.
func (g *Group) Stream(w http.ResponseWriter, r *http.Request, m format.Member, sub string) (resp *Response, served bool) {
	if m.Handler == nil {
		resp = g.unavailable(r, m)
		g.count(r.Context(), m.Name, resp.Result())
		return resp, false
	}
	sw := &streamWriter{w: w, hdr: http.Header{}}
	aborted := call(m.Handler, sw, g.memberRequest(r, m, r.Method, sub, true))
	if !aborted && sw.status == 0 {
		// Returned without writing: net/http would answer 200, so does
		// the group.
		sw.WriteHeader(http.StatusOK)
	}
	if sw.committed {
		g.count(r.Context(), m.Name, ResultHit)
		if aborted {
			// Part of the answer is sent: cut the client's response short
			// as the member meant to.
			panic(http.ErrAbortHandler)
		}
		return nil, true
	}
	if aborted {
		resp = g.failure(m, http.StatusBadGateway, fmt.Sprintf("member %s failed mid-response", m.Name))
	} else {
		resp = &Response{Member: m, Status: sw.status, Header: sw.hdr, Body: sw.body.Bytes()}
	}
	g.count(r.Context(), m.Name, resp.Result())
	return resp, false
}

// Relay writes resp, a recorded member answer, to w (without a body for
// HEAD), without the internal headers. A 5xx is not to be cached
// (Cache-Control: no-store): the group failed this once, it did not
// decide anything.
func (g *Group) Relay(w http.ResponseWriter, r *http.Request, resp *Response) {
	hdr := w.Header()
	for k, v := range resp.Header {
		hdr[k] = v
	}
	format.StripInternalHeaders(hdr)
	if resp.Status >= 500 {
		hdr.Set("Cache-Control", "no-store")
	}
	hdr.Set("Content-Length", strconv.Itoa(len(resp.Body)))
	w.WriteHeader(resp.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(resp.Body)
	}
}

// NotFound answers 404.
func (g *Group) NotFound(w http.ResponseWriter, what string) {
	g.writeError(w, http.StatusNotFound, "not found: "+what)
}

// Collect fetches sub from the members into buf for a merge of package
// name ("" for a listing) and returns the hits in member order, or, when
// there is none, the answer to relay (nil: 404). Hosted members are asked
// first. When one of them has the name (a hit, a refusal or a claim), the
// proxies are not asked, nor are they for an exclusive name. A hosted
// member's failure is the answer, whatever the others had, since without
// it the group can neither tell an internal name from a public one nor
// know what that member would have contributed. A refusal is final: no
// member after it is asked, and it is the answer unless an earlier member
// had a hit. An answer beyond the request's or the server's merge memory
// is the answer.
func (g *Group) Collect(r *http.Request, buf *Buffers, name, method, sub string, hdr http.Header) (hits []*Response, fail *Response) {
	return g.CollectWeak(r, buf, name, method, sub, hdr, nil)
}

// CollectWeak is Collect for a merge in which a proxy's hit may be weak
// (weak reports it; nil: none is): an answer that says the member has
// nothing of its own to list, an oci proxy's empty referrers index for a
// subject its upstream does not hold, for example. A weak hit hides
// nothing a miss would not hide: a later proxy's refusal is still the
// answer, and so is a proxy's failure, unless some member had a hit that
// is not weak. The weak hits are returned with the others, in member
// order, and alone when no proxy refused or failed.
func (g *Group) CollectWeak(r *http.Request, buf *Buffers, name, method, sub string, hdr http.Header, weak func(*Response) bool) (hits []*Response, fail *Response) {
	return g.collect(r, buf, name, method, sub, hdr, weak, nil, nil)
}

// CollectOpen is Collect for a merge in which a hosted member's hit may
// be open (open reports it): an answer that is the member's own content
// but does not say the member has the name, a maven hosted member's
// plugin-group document at the path of an artifact it does not hold, for
// example. An open hit does not keep the proxies from being asked; it is
// a hit like any other otherwise, so a proxy's refusal or failure after it
// does not take it away.
func (g *Group) CollectOpen(r *http.Request, buf *Buffers, name, method, sub string, hdr http.Header, open func(*Response) bool) (hits []*Response, fail *Response) {
	return g.collect(r, buf, name, method, sub, hdr, nil, open, nil)
}

// CollectOne is Collect for a format whose names come from one member, as
// Serve is with Probe.OneProxy. Of the proxies, the first that has the name
// answers for it alone: with its hit, or with nothing (nil, nil) when it has
// the name and lacks sub, which probe tells. One that fails is the answer,
// since it may have the name.
func (g *Group) CollectOne(r *http.Request, buf *Buffers, method, sub string, hdr http.Header, probe Probe) (hit, fail *Response) {
	hits, fail := g.collect(r, buf, probe.Name, method, sub, hdr, nil, nil, &probe)
	if len(hits) == 0 {
		return nil, fail
	}
	return hits[0], nil
}

func (g *Group) collect(r *http.Request, buf *Buffers, name, method, sub string, hdr http.Header, weak, open func(*Response) bool, one *Probe) (hits []*Response, fail *Response) {
	members := g.Members()
	claimed, closed := false, false
	for _, m := range members {
		if !hostedLike(m) {
			continue
		}
		resp := g.Fetch(r, buf, m, method, sub, hdr)
		switch {
		case resp.stop:
			return nil, resp
		case resp.Result() == ResultHit:
			hits = append(hits, resp)
			if open == nil || !open(resp) {
				closed = true
			}
		case resp.Result() == ResultRefused:
			if len(hits) > 0 {
				return hits, nil
			}
			return nil, resp
		case resp.Result() == ResultError:
			return nil, resp
		case resp.Claimed():
			claimed = true
		}
	}
	if closed || claimed || g.Exclusive(name) {
		return hits, nil
	}
	var firstErr *Response
	strong := len(hits)
	for _, m := range members {
		if hostedLike(m) {
			continue
		}
		resp := g.Fetch(r, buf, m, method, sub, hdr)
		switch {
		case resp.stop:
			return nil, resp
		case resp.Result() == ResultHit:
			hits = append(hits, resp)
			if weak == nil || !weak(resp) {
				strong++
			}
		case resp.Result() == ResultRefused:
			if strong > 0 {
				return hits, nil
			}
			return nil, resp
		case one != nil:
			if resp.Result() == ResultError {
				return nil, resp
			}
			if has, fail := g.has(r, buf, m, one); has || fail != nil {
				return nil, fail
			}
			continue
		case resp.Result() == ResultError && firstErr == nil:
			firstErr = resp
		}
		if one != nil {
			return hits, nil
		}
	}
	if strong > 0 || (len(hits) > 0 && firstErr == nil) {
		return hits, nil
	}
	return nil, firstErr
}

// Probe is how Serve asks a hosted member whether it has an artifact's
// package name, Name: a metadata request (method HEAD) for Sub with
// Header, marked format.WithGroupProbe.
type Probe struct {
	Name   string
	Sub    string
	Header http.Header
	// OneProxy says that a name that a proxy has comes from that proxy
	// alone, because another one's package of that name is a different
	// one. A proxy that lacks the artifact is then asked for Sub too, and
	// no later proxy is unless both are misses: a failure is final, since
	// it leaves open whether that proxy has the name.
	OneProxy bool
}

// Serve answers an artifact request for sub: hosted members first, in
// order, then, unless the name is exclusive or probe finds it in a hosted
// member that lacks this artifact (content or a claim), the proxies in
// order; the first hit is streamed. A refusal is relayed as final, and so
// is a hosted member's failure, before any later member is asked: the
// artifact a merge attributed to that member must not come from another.
// A proxy's failure is relayed when no later proxy has the artifact, or at
// once with probe.OneProxy. A nil probe asks nothing more.
func (g *Group) Serve(w http.ResponseWriter, r *http.Request, sub string, probe *Probe) {
	members := g.Members()
	var missed []format.Member
	var proxies bool
	for _, m := range members {
		if !hostedLike(m) {
			proxies = true
			continue
		}
		resp, served := g.Stream(w, r, m, sub)
		switch {
		case served:
			return
		case resp.Result() == ResultMiss:
			missed = append(missed, m)
		default:
			g.Relay(w, r, resp)
			return
		}
	}
	if !proxies || probe != nil && g.Exclusive(probe.Name) {
		g.NotFound(w, strings.TrimPrefix(sub, "/"))
		return
	}
	if probe != nil && !g.probe(w, r, missed, probe) {
		return
	}
	var firstErr *Response
	for _, m := range members {
		if hostedLike(m) {
			continue
		}
		resp, served := g.Stream(w, r, m, sub)
		switch {
		case served:
			return
		case resp.Result() == ResultRefused:
			g.Relay(w, r, resp)
			return
		case probe != nil && probe.OneProxy:
			if resp.Result() == ResultError {
				g.Relay(w, r, resp)
				return
			}
			if !g.probe(w, r, []format.Member{m}, probe) {
				return
			}
		case resp.Result() == ResultError && firstErr == nil:
			firstErr = resp
		}
	}
	if firstErr != nil {
		g.Relay(w, r, firstErr)
		return
	}
	g.NotFound(w, strings.TrimPrefix(sub, "/"))
}

// probe asks the members that lacked an artifact whether they have its
// package name, answering the request itself (404 for a name one of them
// has, a member's failure) and returning false unless later members may be
// asked.
func (g *Group) probe(w http.ResponseWriter, r *http.Request, missed []format.Member, probe *Probe) bool {
	buf := g.Buffers()
	defer buf.Release()
	for _, m := range missed {
		switch has, fail := g.has(r, buf, m, probe); {
		case fail != nil:
			g.Relay(w, r, fail)
			return false
		case has:
			// An internal name, for which the public registries are not
			// asked, or with OneProxy another registry's.
			g.NotFound(w, probe.Name)
			return false
		}
	}
	return true
}

// has asks m whether it has the package that probe names, and returns its
// failure if it cannot say.
func (g *Group) has(r *http.Request, buf *Buffers, m format.Member, probe *Probe) (has bool, fail *Response) {
	// Marked as a probe, so a member that judges its versions to answer
	// does not audit their refusals again for a request nobody made.
	resp := g.Fetch(r.WithContext(format.WithGroupProbe(r.Context())), buf, m, http.MethodHead, probe.Sub, probe.Header)
	if resp.stop || resp.Result() == ResultError {
		return false, resp
	}
	return resp.Result() != ResultMiss || resp.Claimed(), nil
}

// Writable returns the writable member as served now, or answers the
// request itself (405 without one, 503 when it is not served) and returns
// false.
func (g *Group) Writable(w http.ResponseWriter, r *http.Request) (format.Member, bool) {
	if g.writable == "" {
		w.Header().Set("Allow", "GET, HEAD")
		g.writeError(w, http.StatusMethodNotAllowed,
			fmt.Sprintf("method not allowed: group %s has no writable_member; publish to one of its hosted members", g.name))
		return format.Member{}, false
	}
	m, ok := g.resolve.Member(g.writable)
	if !ok || m.Handler == nil || m.Type != config.TypeHosted || m.Format != g.format {
		resp := g.unavailable(r, format.Member{Name: g.writable})
		g.count(r.Context(), g.writable, ResultError)
		g.Relay(w, r, resp)
		return format.Member{}, false
	}
	return m, true
}

// Forward hands r, a write (or a read only the writable member can
// answer), to the writable member with the path below the mount, sub, and
// streams the member's answer to w, with a Location below the member's
// mount moved below the group's. A write is not marked read-authorized,
// so the member authorizes it against itself. Without a writable member
// it answers 405.
func (g *Group) Forward(w http.ResponseWriter, r *http.Request, sub string) {
	g.forward(w, r, sub, r.Method == http.MethodGet || r.Method == http.MethodHead)
}

// ForwardWrite is Forward for a request that belongs to a write whatever
// its method (an oci upload session's GET): it is never marked
// read-authorized, so the writable member authorizes even its reads
// against itself rather than as reads of the group.
func (g *Group) ForwardWrite(w http.ResponseWriter, r *http.Request, sub string) {
	g.forward(w, r, sub, false)
}

// forward implements Forward and ForwardWrite; read marks the member
// request read-authorized.
func (g *Group) forward(w http.ResponseWriter, r *http.Request, sub string, read bool) {
	m, ok := g.Writable(w, r)
	if !ok {
		return
	}
	fw := &forwardWriter{ResponseWriter: w, from: g.mountOf(m.Name), to: g.mount}
	m.Handler.ServeHTTP(fw, g.memberRequest(r, m, r.Method, sub, read))
	if fw.status == 0 {
		fw.status = http.StatusOK
	}
	g.count(r.Context(), m.Name, (&Response{Status: fw.status}).Result())
}

// recorder records a member's answer into the request's Buffers.
type recorder struct {
	hdr    http.Header
	status int
	body   bytes.Buffer
	ctx    context.Context //nolint:containedctx // The request's, for one call.
	buf    *Buffers
	// head is set for a HEAD request: its answer has no body to buffer.
	head bool
	// err is errTooLarge or errBusy once a write did not fit.
	err error
}

func (rec *recorder) Header() http.Header { return rec.hdr }

// WriteHeader records the first final status; 1xx answers are not final.
func (rec *recorder) WriteHeader(code int) {
	if rec.status != 0 || code < 200 {
		return
	}
	rec.status = code
	if rec.head {
		return
	}
	// A declared length is buffered in one allocation, not by doubling, but
	// only once the merge memory for it is reserved; when it is not, the
	// first Write reports the same error.
	if n, err := strconv.ParseInt(rec.hdr.Get("Content-Length"), 10, 64); err == nil && n > 0 && n <= math.MaxInt32 &&
		rec.buf.reserve(rec.ctx, n) == nil {
		rec.body.Grow(int(n))
	}
}

func (rec *recorder) Write(p []byte) (int, error) {
	rec.WriteHeader(http.StatusOK)
	if rec.err != nil {
		return 0, rec.err
	}
	if err := rec.buf.grow(rec.ctx, int64(len(p))); err != nil {
		rec.err = err
		return 0, err
	}
	return rec.body.Write(p)
}

// saveWriter writes the body of a member's 200 to w, and keeps that of
// anything else up to maxErrorBody.
type saveWriter struct {
	w      io.Writer
	hdr    http.Header
	status int
	body   bytes.Buffer
	err    error // of w
}

func (s *saveWriter) Header() http.Header { return s.hdr }

func (s *saveWriter) WriteHeader(code int) {
	if s.status == 0 && code >= 200 {
		s.status = code
	}
}

func (s *saveWriter) Write(p []byte) (int, error) {
	s.WriteHeader(http.StatusOK)
	if s.err != nil {
		return 0, s.err
	}
	if s.status == http.StatusOK {
		var n int
		n, s.err = s.w.Write(p)
		return n, s.err
	}
	if room := maxErrorBody - s.body.Len(); room > 0 {
		s.body.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// streamWriter passes a member's 2xx, 304 or 307 answer to the client as it is
// written, and holds anything else back (its body up to maxErrorBody).
type streamWriter struct {
	w         http.ResponseWriter
	hdr       http.Header
	status    int
	committed bool
	body      bytes.Buffer
}

func (s *streamWriter) Header() http.Header {
	if s.committed {
		return s.w.Header()
	}
	return s.hdr
}

// WriteHeader commits a 2xx, a 304 or a 307 (an oci member's redirect to the
// blob store, ADR 0126) to the client and holds anything else back; 1xx
// answers are not final and are ignored.
func (s *streamWriter) WriteHeader(code int) {
	if s.status != 0 || code < 200 {
		return
	}
	s.status = code
	if code/100 == 2 || code == http.StatusNotModified || code == http.StatusTemporaryRedirect {
		dst := s.w.Header()
		for k, v := range s.hdr {
			dst[k] = v
		}
		format.StripInternalHeaders(dst)
		s.w.WriteHeader(code)
		s.committed = true
	}
}

func (s *streamWriter) Write(p []byte) (int, error) {
	s.WriteHeader(http.StatusOK)
	if s.committed {
		return s.w.Write(p)
	}
	if room := maxErrorBody - s.body.Len(); room > 0 {
		s.body.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Flush passes a flush of a committed answer on.
func (s *streamWriter) Flush() {
	if s.committed {
		_ = http.NewResponseController(s.w).Flush()
	}
}

// forwardWriter passes the writable member's answer through, recording
// its status and moving a Location below the member's mount below the
// group's.
type forwardWriter struct {
	http.ResponseWriter
	from, to string
	status   int
}

func (f *forwardWriter) WriteHeader(code int) {
	if f.status != 0 {
		return
	}
	format.StripInternalHeaders(f.Header())
	f.status = code
	if loc, ok := strings.CutPrefix(f.Header().Get("Location"), f.from); ok {
		f.Header().Set("Location", f.to+loc)
	}
	f.ResponseWriter.WriteHeader(code)
}

func (f *forwardWriter) Write(p []byte) (int, error) {
	if f.status == 0 {
		f.WriteHeader(http.StatusOK)
	}
	return f.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the client's writer.
func (f *forwardWriter) Unwrap() http.ResponseWriter { return f.ResponseWriter }
