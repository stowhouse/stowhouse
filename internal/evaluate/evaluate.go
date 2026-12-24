// Package evaluate answers what a repository's policy would say to a
// download, without making one (ADR 0091): POST /api/v1/policy/evaluate,
// and which version next to a refused one it lets through (ADR 0133): POST
// /api/v1/policy/nearest.
//
// It has no judgement of its own. For each version it asks the
// repository's handler, the one that serves clients, for the file an
// install downloads, in process and with a HEAD request, under an inquiry
// (package inquiry): the handler then gathers the version's facts, asks
// its policy engine and, in a group, its members in order, as for a
// client, while nothing is recorded and no content is read. What the
// engines concluded and what they could not find out is the answer.
package evaluate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Limits of one request and of the server (ADR 0091).
const (
	// MaxItems bounds the versions of one request that asks no upstream,
	// and MaxFetchItems those of one that may.
	MaxItems      = 1000
	MaxFetchItems = 100
	// Workers is how many versions one request evaluates at once.
	Workers = 4
	// MaxRequests is how many requests the server evaluates at once; one
	// more waits slotWait and is then answered 503.
	MaxRequests = 4
	// MaxCallerRequests is how many of them one principal may have, so
	// that none keeps the others from asking.
	MaxCallerRequests = MaxRequests - 1
	slotWait          = 2 * time.Second
	// Timeout bounds the evaluation of one request. A version it did not
	// get to is answered as unknown.
	Timeout = 60 * time.Second
	// maxFiles bounds the files judged of one PyPI release.
	maxFiles = 200
	// maxPage bounds a PyPI project page read to find them.
	maxPage = 64 << 20
)

// Outcome is what a download of a version would be answered.
type Outcome string

// Outcomes.
const (
	// Allowed: policy lets the version through.
	Allowed Outcome = "allowed"
	// Refused: a rule or the upstream patterns refuse it (403).
	Refused Outcome = "refused"
	// Unknown: a fact the answer depends on is not known without asking
	// the upstream or reading the content.
	Unknown Outcome = "unknown"
	// NotFound: the repository has no such version (404).
	NotFound Outcome = "not_found"
	// Forbidden: the caller may not read the package (403).
	Forbidden Outcome = "forbidden"
	// Failed: the repository could not answer (5xx).
	Failed Outcome = "error"
)

// RuleOutcomeUnknown is Rule.Outcome of a rule that lacked a fact.
const RuleOutcomeUnknown = "unknown"

// Rule is one rule's part in an answer.
type Rule struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Outcome is what the rule concludes, before dry-run and approvals:
	// allow, deny, hold or unknown.
	Outcome string `json:"outcome"`
	// Enforced is whether that outcome counts: false for a dry-run rule
	// and one an approval overrides.
	Enforced bool `json:"enforced"`
	DryRun   bool `json:"dry_run"`
	// Approval is the approval that overrides the rule, left out for a
	// Limited caller.
	Approval string `json:"approval,omitempty"`
	// Waivers are the waivers of advisories the outcome owes something to,
	// left out for a Limited caller.
	Waivers []string `json:"waivers,omitempty"`
	Reason  string   `json:"reason"`
	// ValidUntil is when the outcome changes on its own.
	ValidUntil *time.Time `json:"valid_until,omitempty"`
	Missing    []string   `json:"missing,omitempty"`
	// Failed is whether the rule could not decide, so that on_error did,
	// and Advisories what a rule that judges advisories refuses for
	// (policy.RuleResult). They are for the view of refused versions
	// (ADR 0105) and no part of the endpoint's answer.
	Failed     bool                     `json:"-"`
	Advisories []policy.RefusedAdvisory `json:"-"`
}

// File is the answer for one file of a release whose files are not all
// answered alike.
type File struct {
	Name    string  `json:"name"`
	Outcome Outcome `json:"outcome"`
	Rule    string  `json:"rule,omitempty"`
	Reason  string  `json:"reason,omitempty"`
}

// Result is the answer for one Item.
type Result struct {
	// Coordinates is the item as asked.
	Coordinates string  `json:"coordinates"`
	Outcome     Outcome `json:"outcome"`
	// Rule and Reason are, for a refusal, those the client is told.
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason"`
	// Approvals are the approvals that let the version past a rule, and
	// DryRunFindings the dry-run rules that would refuse it.
	Approvals []string `json:"approvals,omitempty"`
	// Waivers are the waivers that kept a finding from counting against
	// the version (ADR 0101), whatever the outcome.
	Waivers        []string `json:"waivers,omitempty"`
	DryRunFindings []string `json:"dry_run_findings,omitempty"`
	// Cached is whether the verdict is a cached decision, as a download's
	// would be.
	Cached bool `json:"cached"`
	// Stale is whether metadata past its TTL was judged, which a download
	// has revalidated first.
	Stale bool `json:"stale"`
	// Missing names what an unknown outcome lacks.
	Missing []string `json:"missing,omitempty"`
	Rules   []Rule   `json:"rules"`
	Files   []File   `json:"files,omitempty"`
}

// Repository is a repository as the server serves it.
type Repository struct {
	Config config.Repository
	// Handler serves the repository's mount behind its authorization,
	// deciding on the identity in the request's context.
	Handler http.Handler
}

// Repositories finds a served repository by name.
type Repositories interface {
	Repository(name string) (Repository, bool)
}

// Caller is who asks.
type Caller struct {
	Identity auth.Identity
	// RemoteAddr and Host are the request's, which a handler reads.
	RemoteAddr, Host string
	// Limited is whether the caller may not read every repository:
	// reasons it is given that a client is not are then redacted
	// (api.Redact).
	Limited bool
}

// Request is a question about versions of one repository.
type Request struct {
	Repo  string
	Items []Item
	// Fetch lets the repository ask its upstream for metadata.
	Fetch bool
}

// Errors of Evaluate.
var (
	ErrInvalid  = errors.New("invalid request")
	ErrNotFound = errors.New("not found")
	ErrBusy     = errors.New("too many evaluations at once; retry later")
)

// Service evaluates. It is safe for concurrent use.
type Service struct {
	repos   Repositories
	log     *slog.Logger
	slots   chan struct{}
	wait    time.Duration
	timeout time.Duration

	mu sync.Mutex
	// callers are the slots of each principal with a request here.
	callers map[string]*callerSlots
}

// callerSlots are one principal's; requests counts those that wait for one
// or have one.
type callerSlots struct {
	slots    chan struct{}
	requests int
}

// acquire waits for a slot, of c's and of the server's, and returns what
// gives them back.
func (s *Service) acquire(ctx context.Context, c Caller) (release func(), err error) {
	name := c.Identity.Name()
	s.mu.Lock()
	own := s.callers[name]
	if own == nil {
		own = &callerSlots{slots: make(chan struct{}, MaxCallerRequests)}
		s.callers[name] = own
	}
	own.requests++
	s.mu.Unlock()
	var held []chan struct{}
	release = func() {
		for _, ch := range held {
			<-ch
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if own.requests--; own.requests == 0 {
			delete(s.callers, name)
		}
	}
	t := time.NewTimer(s.wait)
	defer t.Stop()
	for _, ch := range []chan struct{}{own.slots, s.slots} {
		select {
		case ch <- struct{}{}:
			held = append(held, ch)
		case <-t.C:
			release()
			return nil, ErrBusy
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		}
	}
	return release, nil
}

// New returns a Service. log may be nil.
func New(repos Repositories, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{repos: repos, log: log, slots: make(chan struct{}, MaxRequests), wait: slotWait, timeout: Timeout, callers: map[string]*callerSlots{}}
}

// Evaluate answers req for c, whom the caller of Evaluate has found
// allowed to read req.Repo; the results are aligned with req.Items.
func (s *Service) Evaluate(ctx context.Context, c Caller, req Request) ([]Result, error) {
	limit := MaxItems
	if req.Fetch {
		limit = MaxFetchItems
	}
	switch n := len(req.Items); {
	case n == 0:
		return nil, fmt.Errorf("%w: coordinates: at least one is needed", ErrInvalid)
	case n > limit:
		return nil, fmt.Errorf("%w: coordinates: %d are more than the %d one request may have (%d with fetch)", ErrInvalid, n, MaxItems, MaxFetchItems)
	}
	a, base, done, err := s.begin(ctx, c, req.Repo, req.Fetch, req.Items)
	if err != nil {
		return nil, err
	}
	defer done()
	return a.items(base, req.Items), ctx.Err()
}

// begin finds the repository, checks that items can be asked of it and
// takes a slot. base is the context to ask under; done ends it and gives
// the slot back.
func (s *Service) begin(ctx context.Context, c Caller, name string, fetch bool, items []Item) (a *asker, base context.Context, done func(), err error) {
	repo, ok := s.repos.Repository(name)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%w: repository %s", ErrNotFound, name)
	}
	for _, i := range items {
		if err := i.check(repo.Config); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	release, err := s.acquire(ctx, c)
	if err != nil {
		return nil, nil, nil, err
	}
	// The request's context carries what belongs to the one request a
	// client made (its access log line), which the handler of another must
	// not write to: only its end is taken over.
	base, cancel := context.WithTimeout(context.Background(), s.timeout)
	stop := context.AfterFunc(ctx, cancel)
	base = auth.WithIdentity(base, c.Identity)
	return &asker{s: s, c: c, repo: repo, fetch: fetch}, base, func() {
		stop()
		cancel()
		release()
	}, nil
}

// items answers for each of is, Workers at once.
func (a *asker) items(ctx context.Context, is []Item) []Result {
	out := make([]Result, len(is))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(Workers, len(is)) {
		wg.Go(func() {
			for n := range next {
				out[n] = a.item(ctx, is[n])
			}
		})
	}
	for n := range is {
		next <- n
	}
	close(next)
	wg.Wait()
	return out
}

// asker asks one repository for one request.
type asker struct {
	s     *Service
	c     Caller
	repo  Repository
	fetch bool
}

// item answers for i.
func (a *asker) item(ctx context.Context, i Item) Result {
	r := a.version(ctx, i)
	r.Coordinates = i.String()
	if r.Rules == nil {
		r.Rules = []Rule{}
	}
	return r
}

const noTime = "not evaluated: the time one request may take was used up"

func (a *asker) version(ctx context.Context, i Item) Result {
	if ctx.Err() != nil {
		return Result{Outcome: Unknown, Reason: noTime}
	}
	if i.Coordinates.Ecosystem == config.FormatPyPI && i.File == "" {
		return a.release(ctx, i)
	}
	p, ok := i.path()
	if !ok {
		return Result{Outcome: NotFound, Reason: "no version of this name and number can exist in the repository"}
	}
	got := a.ask(ctx, p, nil, inquiry.Options{Fetch: a.fetch}, nil)
	if why := misnamed(i, got); why != "" {
		return Result{Outcome: NotFound, Reason: why}
	}
	r := a.answer(got)
	if i.Coordinates.Ecosystem == config.FormatMaven && i.File == "" && r.Outcome == NotFound {
		// The jar is asked about first, since a rule may serve a POM that
		// it refuses the rest of the version of, but not every packaging
		// has one.
		i.File = mavenFile(i.Coordinates, ".pom")
		return a.version(ctx, i)
	}
	if i.Coordinates.Ecosystem == config.FormatConda && i.File == "" && r.Outcome == NotFound {
		// Older builds have only the other kind of file.
		i.File = condaFile(i.Coordinates, conda.ExtTarBz2)
		return a.version(ctx, i)
	}
	if i.Coordinates.Ecosystem == config.FormatAPK && i.File == "" && r.Outcome == NotFound && a.repo.Config.Type != config.TypeHosted {
		r.Reason = "the repository has no such package file at its top; if several of Alpine's repositories are below it, name the file by its path, after a '#'"
	}
	if i.Coordinates.Ecosystem == config.FormatTerraform && i.File == "" {
		for _, p := range terraformFiles(i.Coordinates)[1:] {
			if r.Outcome != NotFound {
				break
			}
			i.File = path.Base(p)
			r = a.version(ctx, i)
		}
	}
	return r
}

// misnamed says why the file i names by its path is not one of i's
// version: it is another's, or it is served without a version being judged,
// as an index is; "" when it is right, or not served.
func misnamed(i Item, got asked) string {
	if f := i.Coordinates.Ecosystem; f != config.FormatApt && f != config.FormatRPM && f != config.FormatAPK {
		return ""
	}
	why := ""
	if got.status/100 == 2 {
		why = "the file is not one of a package: no version is judged for it"
	}
	for _, e := range got.events {
		res, ok := e.Value.(policy.Result)
		// The name alone is judged by the upstream patterns.
		if !ok || res.Coordinates.Version == "" {
			continue
		}
		if res.Coordinates == i.Coordinates {
			return ""
		}
		why = "the file is of " + res.Coordinates.String()
	}
	return why
}

// asked is what came of one in-process request.
type asked struct {
	status  int
	message string
	events  []inquiry.Event
	stale   bool
	ended   bool // the time was up
}

// ask makes a request for the path rel (escaped) below the repository's
// mount: HEAD, or GET with body.
func (a *asker) ask(ctx context.Context, rel string, hdr http.Header, o inquiry.Options, body io.Writer) (out asked) {
	ctx, q := inquiry.With(ctx, o)
	method := http.MethodHead
	if body != nil {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://stowhouse.invalid"+mount(a.repo.Config)+rel, http.NoBody)
	if err != nil {
		return asked{status: http.StatusNotFound, message: "not a path of the repository"}
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.RemoteAddr = a.c.RemoteAddr
	if a.c.Host != "" {
		req.Host = a.c.Host
	}
	w := &recorder{header: http.Header{}, body: body}
	defer func() {
		// Evaluations run outside net/http's own recovery.
		if p := recover(); p != nil {
			if p != http.ErrAbortHandler { //nolint:errorlint // The sentinel net/http documents for the panic.
				a.s.log.ErrorContext(ctx, "evaluate: panic", "repo", a.repo.Config.Name, "path", rel, "panic", fmt.Sprint(p))
			}
			w.status = http.StatusInternalServerError
		}
		out = asked{status: w.status, message: strings.TrimSpace(w.msg.String()), events: q.Events(), stale: q.Stale(), ended: ctx.Err() != nil}
	}()
	a.repo.Handler.ServeHTTP(w, req)
	if w.status == 0 && ctx.Err() == nil {
		w.status = http.StatusOK
	}
	return out
}

// recorder is the http.ResponseWriter of an in-process request: a 200's
// body goes to body, the start of any other is kept.
type recorder struct {
	header http.Header
	status int
	body   io.Writer
	msg    bytes.Buffer
}

func (w *recorder) Header() http.Header { return w.header }

func (w *recorder) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
}

func (w *recorder) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.status == http.StatusOK {
		if w.body == nil {
			return len(p), nil
		}
		return w.body.Write(p)
	}
	if room := 512 - w.msg.Len(); room > 0 {
		w.msg.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// release answers for a PyPI release, which is several files that the
// client chooses from and that policy judges each by its own upload time
// and digest. It is allowed when a file is.
func (a *asker) release(ctx context.Context, i Item) Result {
	project := pypiProject(i.Coordinates)
	rel, ok := version.PEP440Release(i.Coordinates.Version)
	if !ok {
		return Result{Outcome: NotFound, Reason: "the version is not one PEP 440 describes"}
	}
	page := &limited{left: maxPage}
	got := a.ask(ctx, pypi.CachedProjectPath(project), http.Header{"Accept": {pypi.SimpleJSON}},
		inquiry.Options{Fetch: a.fetch, Listing: true}, page)
	if got.status != http.StatusOK || page.over {
		if page.over {
			got.status = http.StatusBadGateway
		}
		return a.answer(got)
	}
	for _, e := range got.events {
		if e.Kind == inquiry.Missed {
			// A member that was not asked may have, or refuse, the release.
			return a.answer(got)
		}
	}
	files, err := pypi.CachedFiles(page.b.Bytes(), project, rel)
	page.b = bytes.Buffer{}
	if err != nil {
		return Result{Outcome: Failed, Reason: "the project page cannot be read"}
	}
	if len(files) == 0 {
		got.status, got.message, got.events = http.StatusNotFound, "the project page lists no file of the release", nil
		return a.answer(got)
	}
	left := max(0, len(files)-maxFiles)
	files = files[:len(files)-left]
	var all []Result
	for _, f := range files {
		if ctx.Err() != nil {
			return Result{Outcome: Unknown, Reason: noTime}
		}
		all = append(all, a.answer(a.ask(ctx, f.Proxy, nil, inquiry.Options{Fetch: a.fetch}, nil)))
	}
	// The best answer any file gets is the release's.
	best := 0
	order := []Outcome{Allowed, Unknown, Refused, Forbidden, Failed, NotFound}
	alike := true
	for n, r := range all {
		if slices.Index(order, r.Outcome) < slices.Index(order, all[best].Outcome) {
			best = n
		}
		alike = alike && r.Outcome == all[0].Outcome && r.Rule == all[0].Rule
	}
	out := all[best]
	if !alike {
		for n, r := range all {
			f := File{Name: files[n].Filename, Outcome: r.Outcome, Rule: r.Rule}
			if r.Outcome != Allowed {
				f.Reason = r.Reason
			}
			out.Files = append(out.Files, f)
		}
	}
	if left > 0 && out.Outcome == Refused {
		out.Outcome, out.Rule = Unknown, ""
		out.Reason = fmt.Sprintf("the first %d files are refused; %d more were not judged", maxFiles, left)
	}
	return out
}

// limited keeps what is written to it, up to left bytes.
type limited struct {
	b    bytes.Buffer
	left int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if len(p) > l.left {
		l.over = true
		return 0, errors.New("evaluate: page too large")
	}
	l.left -= len(p)
	return l.b.Write(p)
}

// answer reads the answer off an in-process request. A repository, or a
// group's members in the order they were asked, contributes one run of
// events: the first run that decides is the answer, since a download would
// have ended there.
func (a *asker) answer(got asked) Result {
	ok := got.status/100 == 2
	for n := 0; n < len(got.events); {
		end := n + 1
		for end < len(got.events) && got.events[end].Repo == got.events[n].Repo {
			end++
		}
		if r, decided := a.decide(got.events[n:end], ok && end == len(got.events)); decided {
			r.Stale = got.stale
			return r
		}
		n = end
	}
	r := Result{Stale: got.stale}
	switch {
	case got.ended:
		r.Outcome, r.Reason = Unknown, noTime
	case ok:
		// A repository without rules is judged too, by none. Where nothing
		// was, there is no answer to give.
		r.Outcome, r.Reason = Unknown, "the repository serves it without policy judging a version"
	case got.status == http.StatusUnauthorized || got.status == http.StatusForbidden:
		r.Outcome, r.Reason = Forbidden, "the token may not read this package"
	case got.status == http.StatusNotFound && got.stale:
		r.Outcome, r.Reason = Unknown, "not in the cached metadata, which is past its TTL"
		r.Missing = []string{"current metadata"}
	case got.status == http.StatusNotFound:
		r.Outcome, r.Reason = NotFound, "the repository has no such version"
	default:
		r.Outcome, r.Reason = Failed, fmt.Sprintf("the repository would answer %d", got.status)
		if got.message != "" {
			r.Reason += ": " + a.redact(got.message)
		}
	}
	return r
}

// decide is the answer of one repository's run of events, if it decides.
// served is whether the request was answered with the content's headers by
// this repository.
func (a *asker) decide(events []inquiry.Event, served bool) (Result, bool) {
	var allowed, refused []policy.Result
	last := true
	for _, e := range events {
		switch e.Kind {
		case inquiry.Missed:
			return Result{Outcome: Unknown, Reason: "metadata of the package is not in the cache", Missing: []string{a.redact(e.What)}}, true
		case inquiry.Reached:
			served = true
		case inquiry.Judged:
			res, ok := e.Value.(policy.Result)
			if !ok {
				continue
			}
			if last = !res.Refused(); last {
				allowed = append(allowed, res)
			} else {
				refused = append(refused, res)
			}
		}
	}
	undecided := func(rs []policy.Result) bool { return slices.ContainsFunc(rs, policy.Result.Undecided) }
	switch {
	case len(allowed)+len(refused) == 0:
		return Result{}, false
	case last && served:
		// Of several versions that hold one file (an apt source), the
		// allowed one serves it.
		if undecided(allowed) {
			return a.verdict(Unknown, allowed), true
		}
		return a.verdict(Allowed, allowed), true
	case last && undecided(allowed):
		return a.verdict(Unknown, allowed), true
	case last:
		// Allowed, and the handler failed all the same: over a fact it
		// lacks and only a dry-run or an overridden rule asks for, which a
		// download has, or for a reason that is not policy's.
		lacks := func(r policy.RuleResult) bool { return len(r.Missing) > 0 }
		return a.verdict(Allowed, allowed), slices.ContainsFunc(allowed, func(r policy.Result) bool { return slices.ContainsFunc(r.Rules, lacks) })
	case undecided(refused):
		return a.verdict(Unknown, refused), true
	}
	// The first refusal is the one the client is told, after the checks
	// that let the version through to it.
	return a.verdict(Refused, append(refused[:1:1], allowed...)), true
}

// verdict is the answer o made from the results rs, the first of which
// gives its reason.
func (a *asker) verdict(o Outcome, rs []policy.Result) Result {
	out := Result{Outcome: o, Rules: []Rule{}, Reason: a.redact(rs[0].Reason)}
	if o == Refused {
		// Word for word what the client is told.
		out.Rule, out.Reason = rs[0].Rule, rs[0].Reason
	}
	at := map[string]int{}
	for _, res := range rs {
		out.Cached = out.Cached || res.FromCache
		for _, f := range res.DryRunFindings {
			if !slices.Contains(out.DryRunFindings, f) {
				out.DryRunFindings = append(out.DryRunFindings, f)
			}
		}
		for _, rr := range res.Rules {
			r := a.rule(rr, o == Refused && rr.Rule == out.Rule)
			for _, m := range r.Missing {
				if o == Unknown && !slices.Contains(out.Missing, m) {
					out.Missing = append(out.Missing, m)
				}
			}
			if r.Approval != "" && !slices.Contains(out.Approvals, r.Approval) {
				out.Approvals = append(out.Approvals, r.Approval)
			}
			for _, w := range r.Waivers {
				if !slices.Contains(out.Waivers, w) {
					out.Waivers = append(out.Waivers, w)
				}
			}
			// A PyPI file is judged by its release's age and its own: one
			// line for the rule, the one that says more than "allow".
			n, seen := at[r.Name]
			switch {
			case !seen:
				at[r.Name] = len(out.Rules)
				out.Rules = append(out.Rules, r)
			case out.Rules[n].Outcome == string(policy.Allow):
				out.Rules[n] = r
			}
		}
	}
	if o == Unknown {
		out.Reason = "a rule needs a fact that is not known without a download"
	}
	return out
}

// rule is rr as the caller may see it; told says that its reason is what
// the client is told.
func (a *asker) rule(rr policy.RuleResult, told bool) Rule {
	r := Rule{Name: rr.Rule, Type: rr.Type, Outcome: string(rr.Outcome), Enforced: !rr.DryRun && rr.Approval == "",
		DryRun: rr.DryRun, Approval: rr.Approval, Waivers: rr.Waivers, Reason: rr.Reason, Missing: rr.Missing,
		Failed: rr.Err != nil, Advisories: rr.Advisories}
	if !told {
		r.Reason = a.redact(rr.Reason)
	}
	if a.c.Limited {
		// The reason of an approved rule leaves out which approval it is
		// (api.Redact), and so does this. A waiver is an approval too.
		r.Approval, r.Waivers = "", nil
		r.Missing = slices.Clone(rr.Missing)
		for n, m := range r.Missing {
			r.Missing[n] = a.redact(m)
		}
	}
	if len(r.Missing) > 0 {
		r.Outcome, r.Reason = RuleOutcomeUnknown, "needs "+strings.Join(r.Missing, ", ")
	}
	if !rr.ValidUntil.IsZero() {
		t := rr.ValidUntil.UTC()
		r.ValidUntil = &t
	}
	return r
}

func (a *asker) redact(s string) string {
	if a.c.Limited {
		return api.Redact(s)
	}
	return s
}
