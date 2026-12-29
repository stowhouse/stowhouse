package builds

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/session"
)

const (
	// Path lists builds.
	Path = "/api/v1/builds"
	// BuildPath is one build; a name with a '/' has it as %2F.
	BuildPath = Path + "/{name}/{number}"
)

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	Service *Service
	// Releases, when set, serves ReleasesPath too.
	Releases       *Releases
	Auth           *auth.Authenticator
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
}

// Handler serves Path, ReleasesPath and what is below them with the credentials
// repositories take. A session is no credential here, so no other site can
// write with one, and nothing is anonymous. Errors are {"error": "...",
// "code": "..."}.
type Handler struct{ o HandlerOptions }

// NewHandler returns a Handler.
func NewHandler(o HandlerOptions) *Handler {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Handler{o: o}
}

// Mount registers the routes through mount (pattern, handler).
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	routes := map[string]func(http.ResponseWriter, *http.Request, Caller) error{
		"GET " + Path:                       h.list,
		"GET " + BuildPath:                  h.get,
		"PUT " + BuildPath:                  h.put,
		"DELETE " + BuildPath:               h.delete,
		"GET " + BuildPath + "/diff":        h.diff,
		"POST " + BuildPath + "/promotions": h.promote,
	}
	if h.o.Releases != nil {
		maps.Copy(routes, h.releaseRoutes())
	}
	for pattern, serve := range routes {
		mount(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				session.LimitBodyTime(w, r)
			}
			id, err := h.o.Auth.Authenticate(r)
			if err == nil {
				c := Caller{Principal: id.Name(), OwnerUserID: id.OwnerUserID(), ClientIP: audit.ClientIP(r, h.o.TrustedProxies),
					Readable: h.o.Auth.ReadableRepositories(id), Authorize: func(repo string, a auth.Action, path string) error {
						return h.o.Auth.Authorize(id, repo, a, path)
					}}
				err = serve(w, r, c)
			}
			if err != nil {
				h.fail(w, r, err)
			}
		}))
	}
}

// fileJSON, artifactJSON and buildJSON are what the API shows.
type fileJSON struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type artifactJSON struct {
	Repository string     `json:"repository"`
	Format     string     `json:"format"`
	Package    string     `json:"package,omitempty"`
	Version    string     `json:"version,omitempty"`
	Tag        string     `json:"tag,omitempty"`
	Path       string     `json:"path,omitempty"`
	State      string     `json:"state,omitempty"`
	Module     string     `json:"module,omitempty"`
	Files      []fileJSON `json:"files,omitempty"`
}

type dependencyJSON struct {
	Module     string `json:"module,omitempty"`
	Repository string `json:"repository,omitempty"`
	Package    string `json:"package"`
	Version    string `json:"version,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

func toDependency(d meta.BuildDependency) dependencyJSON {
	out := dependencyJSON{Module: d.Module, Repository: d.Repo, Package: d.Name, Version: d.Version, Scope: d.Scope}
	if !d.Digest.IsZero() {
		out.SHA256 = d.Digest.Hex()
	}
	return out
}

func toDependencies(ds []meta.BuildDependency) []dependencyJSON {
	out := make([]dependencyJSON, len(ds))
	for i, d := range ds {
		out[i] = toDependency(d)
	}
	return out
}

type buildJSON struct {
	Name       string         `json:"name"`
	Number     string         `json:"number"`
	StartedAt  time.Time      `json:"started_at,omitzero"`
	URL        string         `json:"url,omitempty"`
	Revision   string         `json:"revision,omitempty"`
	RecordedAt time.Time      `json:"recorded_at"`
	RecordedBy string         `json:"recorded_by,omitempty"`
	Artifacts  []artifactJSON `json:"artifacts"`
	Hidden     int            `json:"hidden_artifacts,omitempty"`
	// What follows is absent from a list.
	FinishedAt         time.Time         `json:"finished_at,omitzero"`
	DurationSeconds    *float64          `json:"duration_seconds,omitempty"`
	VCS                *DocumentVCS      `json:"vcs,omitempty"`
	Agent              *DocumentAgent    `json:"agent,omitempty"`
	Environment        map[string]string `json:"environment,omitempty"`
	Issues             []DocumentIssue   `json:"issues,omitempty"`
	Dependencies       []dependencyJSON  `json:"dependencies,omitempty"`
	HiddenDependencies int               `json:"hidden_dependencies,omitempty"`
}

func toArtifact(a meta.BuildArtifact) artifactJSON {
	out := artifactJSON{Repository: a.Repo, Format: a.Ecosystem, Package: a.Name, Version: a.Version, Tag: a.Tag, State: a.State, Module: a.Module}
	if a.Ecosystem == config.FormatGeneric {
		out.Package, out.Path = "", a.Name
	}
	for _, f := range a.Files {
		out.Files = append(out.Files, fileJSON{f.Path, f.Digest.Hex(), f.Size})
	}
	return out
}

func toArtifacts(as []meta.BuildArtifact) []artifactJSON {
	out := make([]artifactJSON, len(as))
	for i, a := range as {
		out[i] = toArtifact(a)
	}
	return out
}

func toBuild(v View) buildJSON {
	out := buildJSON{Name: v.Name, Number: v.Number, StartedAt: v.StartedAt, URL: v.URL, Revision: v.Revision,
		RecordedAt: v.CreatedAt, RecordedBy: v.CreatedBy, Artifacts: toArtifacts(v.Artifacts), Hidden: v.Hidden,
		FinishedAt: v.FinishedAt, Environment: v.Environment, HiddenDependencies: v.HiddenDependencies}
	if !v.FinishedAt.IsZero() && !v.StartedAt.IsZero() {
		out.DurationSeconds = new(v.FinishedAt.Sub(v.StartedAt).Seconds())
	}
	if v.VCSURL != "" || v.Branch != "" {
		out.VCS = &DocumentVCS{URL: v.VCSURL, Branch: v.Branch}
	}
	if v.AgentName != "" || v.AgentVersion != "" {
		out.Agent = &DocumentAgent{Name: v.AgentName, Version: v.AgentVersion}
	}
	for _, i := range v.Issues {
		out.Issues = append(out.Issues, DocumentIssue(i))
	}
	if len(v.Dependencies) > 0 {
		out.Dependencies = toDependencies(v.Dependencies)
	}
	return out
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, c Caller) error {
	v, err := h.o.Service.Get(r.Context(), c, r.PathValue("name"), r.PathValue("number"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, toBuild(v))
	return nil
}

func (h *Handler) put(w http.ResponseWriter, r *http.Request, c Caller) error {
	var d Document
	if err := readBody(w, r, MaxDocumentBytes, &d); err != nil {
		return err
	}
	v, created, err := h.o.Service.Record(r.Context(), c, r.PathValue("name"), r.PathValue("number"), d)
	if err != nil {
		return err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, toBuild(v))
	return nil
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request, c Caller) error {
	if err := h.o.Service.Delete(r.Context(), c, r.PathValue("name"), r.PathValue("number")); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ParseList reads the parameters of a list: name, repository with package
// and version or with path, before and limit. An unknown one is an error: a
// misspelt filter would list everything.
func ParseList(r *http.Request) (ListFilter, error) {
	f := ListFilter{Limit: DefaultListLimit}
	var a DocumentArtifact
	q := r.URL.Query()
	for _, k := range slices.Sorted(maps.Keys(q)) { // Always the same error.
		vs := q[k]
		if len(vs) != 1 {
			return f, fail(ErrInvalid, "a parameter is given more than once")
		}
		number := func(limit int64) (int64, error) {
			n, err := strconv.ParseInt(vs[0], 10, 64)
			if err != nil || n < 1 || n > limit {
				return 0, fail(ErrInvalid, "before must be a positive number and limit one from 1 to %d", MaxListLimit)
			}
			return n, nil
		}
		var err error
		switch k {
		case "name":
			f.Name = vs[0]
		case "repository":
			a.Repository = vs[0]
		case "package":
			a.Package = vs[0]
		case "version":
			a.Version = vs[0]
		case "path":
			a.Path = vs[0]
		case "before":
			f.Before, err = number(1<<63 - 1)
		case "limit":
			var n int64
			n, err = strconv.ParseInt(vs[0], 10, 32)
			if err != nil || n < 1 || n > MaxListLimit {
				err = fail(ErrInvalid, "before must be a positive number and limit one from 1 to %d", MaxListLimit)
			} else {
				f.Limit = int(n)
			}
		default:
			err = fail(ErrInvalid, "the parameters are name, repository, package, version, path, before and limit")
		}
		if err != nil {
			return f, err
		}
	}
	if a != (DocumentArtifact{}) {
		f.Artifact = &a
	}
	return f, nil
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, c Caller) error {
	f, err := ParseList(r)
	if err != nil {
		return err
	}
	vs, next, err := h.o.Service.List(r.Context(), c, f)
	if err != nil {
		return err
	}
	out := struct {
		Builds     []buildJSON `json:"builds"`
		NextBefore int64       `json:"next_before,omitempty"`
	}{make([]buildJSON, len(vs)), next}
	for i, v := range vs {
		out.Builds[i] = toBuild(v)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (h *Handler) diff(w http.ResponseWriter, r *http.Request, c Caller) error {
	d, err := h.o.Service.Diff(r.Context(), c, r.PathValue("name"), r.URL.Query().Get("from"), r.PathValue("number"))
	if err != nil {
		return err
	}
	type side struct {
		Number   string `json:"number"`
		URL      string `json:"url,omitempty"`
		Revision string `json:"revision,omitempty"`
		Hidden   int    `json:"hidden_artifacts,omitempty"`
	}
	type change struct {
		From artifactJSON `json:"from"`
		To   artifactJSON `json:"to"`
	}
	type dependencyChange struct {
		From dependencyJSON `json:"from"`
		To   dependencyJSON `json:"to"`
	}
	type dependencies struct {
		Added     []dependencyJSON   `json:"added"`
		Removed   []dependencyJSON   `json:"removed"`
		Changed   []dependencyChange `json:"changed"`
		Unchanged int                `json:"unchanged"`
	}
	out := struct {
		Name      string         `json:"name"`
		From      side           `json:"from"`
		To        side           `json:"to"`
		Added     []artifactJSON `json:"added"`
		Removed   []artifactJSON `json:"removed"`
		Changed   []change       `json:"changed"`
		Unchanged int            `json:"unchanged"`
		// Dependencies is what differs in what the builds used.
		Dependencies dependencies `json:"dependencies"`
	}{Name: d.To.Name, From: side{d.From.Number, d.From.URL, d.From.Revision, d.From.Hidden},
		To: side{d.To.Number, d.To.URL, d.To.Revision, d.To.Hidden}, Added: toArtifacts(d.Added), Removed: toArtifacts(d.Removed),
		Changed: make([]change, len(d.Changed)), Unchanged: d.Unchanged}
	for i, ch := range d.Changed {
		out.Changed[i] = change{toArtifact(ch.From), toArtifact(ch.To)}
	}
	out.Dependencies = dependencies{Added: toDependencies(d.DependenciesAdded), Removed: toDependencies(d.DependenciesRemoved),
		Changed: make([]dependencyChange, len(d.DependenciesChanged)), Unchanged: d.DependenciesUnchanged}
	for i, ch := range d.DependenciesChanged {
		out.Dependencies.Changed[i] = dependencyChange{toDependency(ch.From), toDependency(ch.To)}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// versionJSON is what became of one version of a promoted build.
type versionJSON struct {
	From        string   `json:"from"`
	To          string   `json:"to"`
	Package     string   `json:"package"`
	Version     string   `json:"version"`
	Status      string   `json:"status"`
	PromotionID int64    `json:"promotion_id,omitempty"`
	Error       string   `json:"error,omitempty"`
	Code        string   `json:"code,omitempty"`
	Rule        string   `json:"rule,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Stage       string   `json:"stage,omitempty"`
	DryRun      []string `json:"dry_run_findings,omitempty"`
}

func (h *Handler) promote(w http.ResponseWriter, r *http.Request, c Caller) error {
	var p Promotion
	if err := readBody(w, r, maxPromotionBytes, &p); err != nil {
		return err
	}
	ps, err := h.o.Service.Promote(r.Context(), c, r.PathValue("name"), r.PathValue("number"), p)
	if ps == nil {
		return err
	}
	vs, done := h.versions(r, ps)
	out := struct {
		Error    string        `json:"error,omitempty"`
		Code     string        `json:"code,omitempty"`
		Versions []versionJSON `json:"versions"`
	}{Versions: vs}
	status := http.StatusOK
	if err != nil {
		status, out.Code = promoteCode(err)
		out.Error = "nothing was promoted: versions says what stands in the way"
		if done > 0 {
			out.Error = "promoted in part, " + strconv.Itoa(done) + " of " + strconv.Itoa(len(ps)) +
				" versions: what was promoted stays, and repeating the request promotes the rest once the cause is gone"
		}
	}
	writeJSON(w, status, out)
	return nil
}

// promoteCode is the status and code of an answer for the error of a
// promotion of several versions.
func promoteCode(err error) (status int, code string) {
	status, _ = promote.Status(err)
	if status == http.StatusUnprocessableEntity {
		return status, promote.CodeRefused
	}
	return status, format.ErrorCode(status)
}

// versions is what the API shows of ps, and how many were promoted.
func (h *Handler) versions(r *http.Request, ps []Promoted) (out []versionJSON, done int) {
	out = make([]versionJSON, len(ps))
	for i, v := range ps {
		j := versionJSON{From: v.Request.From, To: v.Request.To, Package: v.Request.Package, Version: v.Request.Version, Status: v.Status,
			PromotionID: v.Result.Promotion.ID, DryRun: v.Result.DryRunFindings}
		if v.Status == promote.BuildPromoted {
			done++
		}
		if v.Err != nil {
			var status int
			status, j.Error = h.promoteStatus(r, v.Err)
			j.Code = format.ErrorCode(status)
			if re, ok := errors.AsType[*promote.RefusedError](v.Err); ok {
				j.Code, j.Rule, j.Reason, j.Stage = promote.CodeRefused, re.Rule, re.Reason, re.Stage
			}
		}
		out[i] = j
	}
	return out, done
}

// promoteStatus is promote.Status; an error it hides is logged, with r.
func (h *Handler) promoteStatus(r *http.Request, err error) (int, string) {
	status, msg := promote.Status(err)
	if status == http.StatusInternalServerError && r != nil && r.Context().Err() == nil {
		h.o.Logger.LogAttrs(r.Context(), slog.LevelError, "builds: promotion", slog.String("path", r.URL.Path), slog.String("error", err.Error()))
	}
	return status, msg
}

// errMediaType and errTooLarge are answered 415 and 413.
var (
	errMediaType = errors.New("the body must be application/json")
	errTooLarge  = errors.New("the body is too large")
)

func readBody(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return errMediaType
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return errTooLarge
	case err != nil:
		return fail(ErrInvalid, "the body could not be read")
	}
	return decode(b, v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Status maps an error of the Service to an HTTP status and a message safe
// to show; ok is false for one that the caller should log.
func Status(err error) (status int, msg string, ok bool) {
	for _, k := range []struct {
		kind   error
		status int
	}{{ErrInvalid, http.StatusBadRequest}, {ErrNotFound, http.StatusNotFound}, {ErrForbidden, http.StatusForbidden}, {ErrConflict, http.StatusConflict}} {
		if errors.Is(err, k.kind) {
			return k.status, strings.TrimPrefix(err.Error(), k.kind.Error()+": "), true
		}
	}
	return http.StatusInternalServerError, "internal error; the server log has the details", false
}

// fail answers r with err.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	var limited *auth.RateLimitedError
	status, msg, known := Status(err)
	switch {
	case known:
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", limited.RetryAfter())
		status, msg = http.StatusTooManyRequests, limited.Message("too many failed attempts; retry later")
	case errors.Is(err, auth.ErrUnauthenticated), errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrNoCredentials):
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		status, msg = http.StatusUnauthorized, "send a token or workload identity token that repositories take"
	case errors.Is(err, errMediaType):
		status, msg = http.StatusUnsupportedMediaType, err.Error()
	case errors.Is(err, errTooLarge):
		status, msg = http.StatusRequestEntityTooLarge, err.Error()
	case r.Context().Err() != nil:
		return
	default:
		h.o.Logger.LogAttrs(r.Context(), slog.LevelError, "builds", slog.String("method", r.Method), slog.String("error", err.Error()))
	}
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, format.ErrorCode(status)})
}
