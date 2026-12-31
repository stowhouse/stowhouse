package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Prefix is the path every admin API route lives under.
const Prefix = "/api/v1/"

// MaxBodyBytes bounds a request body. A repository specification is a few
// hundred bytes; the bound keeps an authenticated caller from making the
// server buffer more than this.
const MaxBodyBytes = 64 << 10

// maxHistoryLimit bounds a history page; without a limit it holds
// meta.DefaultChangeLimit changes.
const maxHistoryLimit = 1000

// Handler serves the admin API over a Service. Every route is behind the
// session middleware (internal/session): a request reaches a route only
// with an identity, by session cookie or admin- or viewer-scope bearer
// token, and a
// cookie request with an unsafe method only after its CSRF check. What the
// identity may do is then Service's (Authorize's) decision.
//
// Responses are JSON with Cache-Control: no-store, errors are
// {"error": "...", "field": "..."} (see Status for the statuses), and a
// single runtime repository or rule carries its version as a strong ETag,
// which an update, delete or restore over it must send back in If-Match
// ("3", or 3 without quotes).
//
// Rule routes live under /api/v1/rules/{name} with no fixed segment
// directly under /api/v1/rules/, which would shadow a rule of that name
// (ADR 0015); the rules export is /api/v1/export/rules for the same
// reason. Federation rules (federation.go) follow the same scheme under
// /api/v1/federation/{name}, exported at /api/v1/export/federation.
//
// Hosted content routes live under /api/v1/hosted/{repo}/ (hosted.go). A
// package name is one path segment: the "/" of a scoped npm name is sent
// as %2F (/api/v1/hosted/npm-internal/packages/@acme%2Fwidget/versions),
// as npm itself sends it.
type Handler struct {
	svc      *Service
	sessions *session.Manager
	log      *slog.Logger
	gc       GC
	// projectUsage is nil until SetProjectUsage.
	projectUsage ProjectUsage
	// retention is nil until SetRetention: its routes answer 404.
	retention Retention
	// usage is nil until SetUsage: its routes answer 404.
	usage Usage
	// configReplication is nil until SetConfigReplication: its route
	// answers 404.
	configReplication meta.ConfigReplication
	// replication is nil until SetReplication: its routes answer 404.
	replication Replication
	// webhooks is nil until SetWebhooks: its routes answer 404.
	webhooks Webhooks
	// auditChain is nil until SetAuditChain: its route answers 404.
	auditChain AuditChainVerifier
	// jobs is nil until SetJobs: its routes answer 404.
	jobs Jobs
	// logLevel is nil until SetLogLevel: its routes answer 404.
	logLevel LogLevel
	// auditExports holds one value for each export of the audit log that
	// runs.
	auditExports chan struct{}
	// reportExports is the same for the exports of licences and findings.
	reportExports chan struct{}
}

// NewHandler returns a Handler. log receives failures (never a secret); nil
// discards.
func NewHandler(svc *Service, sessions *session.Manager, log *slog.Logger) (*Handler, error) {
	if svc == nil || sessions == nil {
		return nil, errors.New("api: NewHandler needs a Service and a session Manager")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Handler{svc: svc, sessions: sessions, log: log, auditExports: make(chan struct{}, maxAuditExports),
		reportExports: make(chan struct{}, maxReportExports)}, nil
}

// Mount registers the routes through mount (pattern, handler), so the
// server can wrap them like its other endpoints. A path under Prefix that
// is no route (or a route with another method) answers 404 as JSON, after
// authentication, so an anonymous caller learns nothing about the routes.
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	routes := []struct {
		pattern string
		fn      func(w http.ResponseWriter, r *http.Request, id session.Identity)
	}{
		{"GET " + Prefix + "me", h.me},
		{"GET " + OpenAPIPath, h.openAPIDocument},
		{"GET " + Prefix + "repositories", h.listRepositories},
		{"POST " + Prefix + "repositories", h.createRepository},
		{"GET " + Prefix + "export/repositories", h.export},
		{"GET " + Prefix + "repositories/{name}", h.getRepository},
		{"PUT " + Prefix + "repositories/{name}", h.updateRepository},
		{"DELETE " + Prefix + "repositories/{name}", h.deleteRepository},
		{"DELETE " + Prefix + "repositories/{name}/cache", h.invalidateCache},
		{"GET " + Prefix + "repositories/{name}/client-config", h.clientConfig},
		{"GET " + Prefix + "repositories/{name}/history", h.history},
		{"GET " + Prefix + "repositories/{name}/history/{id}", h.changeDetail(meta.ChangeKindRepository)},
		{"POST " + Prefix + "repositories/{name}/history/{id}/restore", h.restoreRepository},
		{"GET " + Prefix + "repositories/{name}/packages", h.packages},
		{"GET " + Prefix + "repositories/{name}/versions", h.versions},
		{"GET " + Prefix + "repositories/{name}/downloads", h.downloads},
		{"GET " + Prefix + "rules", h.listRules},
		{"POST " + Prefix + "rules", h.createRule},
		{"GET " + Prefix + "export/rules", h.exportRules},
		{"GET " + Prefix + "rules/{name}", h.getRule},
		{"PUT " + Prefix + "rules/{name}", h.updateRule},
		{"DELETE " + Prefix + "rules/{name}", h.deleteRule},
		{"GET " + Prefix + "rules/{name}/history", h.ruleHistory},
		{"GET " + Prefix + "rules/{name}/history/{id}", h.changeDetail(meta.ChangeKindRule)},
		{"POST " + Prefix + "rules/{name}/history/{id}/restore", h.restoreRule},
		{"GET " + Prefix + "changes", h.changes},
		{"GET " + Prefix + "audit", h.audit},
		{"GET " + Prefix + "refused", h.listRefused},
		{"GET " + Prefix + "refused/{id}", h.getRefused},
		{"GET " + Prefix + "osv", h.osv},
		{"GET " + Prefix + "settings", h.settings},
		{"GET " + Prefix + "upstream-credentials", h.upstreamCredentials},
		{"GET " + Prefix + "signing-keys", h.signingKeys},
		{"GET " + Prefix + "search", h.search},
		{"GET " + Prefix + "search/assets", h.searchAssets},
		{"GET " + Prefix + "tokens", h.listTokens},
		{"POST " + Prefix + "tokens", h.createToken},
		{"GET " + Prefix + "tokens/{name}", h.getToken},
		{"DELETE " + Prefix + "tokens/{name}", h.revokeToken},
		{"POST " + Prefix + "tokens/{name}/rotate", h.rotateToken},
		{"GET " + Prefix + "users", h.listUsers},
		{"POST " + Prefix + "users", h.createUser},
		{"GET " + Prefix + "users/{id}", h.getUser},
		{"DELETE " + Prefix + "users/{id}", h.deleteUser},
		{"PUT " + Prefix + "users/{id}/role", h.setUserRole},
		{"PUT " + Prefix + "users/{id}/password", h.resetPassword},
		{"POST " + Prefix + "users/{id}/unlock", h.unlockUser},
		{"DELETE " + Prefix + "users/{id}/mfa", h.resetMFA},
		{"GET " + Prefix + "users/{id}/sessions", h.listSessions},
		{"DELETE " + Prefix + "users/{id}/sessions", h.endSessions},
		{"DELETE " + Prefix + "users/{id}/sessions/{session}", h.endSession},
		{"POST " + Prefix + "users/{id}/disable", h.disableUser},
		{"POST " + Prefix + "users/{id}/enable", h.enableUser},
		{"GET " + Prefix + "role-bindings", h.listRoleBindings},
		{"POST " + Prefix + "role-bindings", h.createRoleBinding},
		{"GET " + Prefix + "role-bindings/{id}", h.getRoleBinding},
		{"PUT " + Prefix + "role-bindings/{id}", h.setRoleBindingRole},
		{"DELETE " + Prefix + "role-bindings/{id}", h.deleteRoleBinding},
		{"GET " + Prefix + "roles", h.listRoles},
		{"POST " + Prefix + "roles", h.createRole},
		{"GET " + Prefix + "roles/{name}", h.getRole},
		{"PUT " + Prefix + "roles/{name}", h.updateRole},
		{"DELETE " + Prefix + "roles/{name}", h.deleteRole},
		{"GET " + Prefix + "projects", h.projectRoute(h.listProjects)},
		{"POST " + Prefix + "projects", h.projectRoute(h.createProject)},
		{"GET " + Prefix + "projects/{key}", h.projectRoute(h.getProject)},
		{"PUT " + Prefix + "projects/{key}", h.projectRoute(h.updateProject)},
		{"DELETE " + Prefix + "projects/{key}", h.projectRoute(h.deleteProject)},
		{"GET " + Prefix + "projects/{key}/repositories", h.projectRoute(h.listProjectRepositories)},
		{"POST " + Prefix + "projects/{key}/repositories", h.projectRoute(h.createProjectRepository)},
		{"GET " + Prefix + "projects/{key}/repositories/{name}", h.projectRoute(h.getProjectRepository)},
		{"PUT " + Prefix + "projects/{key}/repositories/{name}", h.projectRoute(h.updateProjectRepository)},
		{"DELETE " + Prefix + "projects/{key}/repositories/{name}", h.projectRoute(h.deleteProjectRepository)},
		{"PUT " + Prefix + "projects/{key}/repositories/{name}/sharing", h.projectRoute(h.shareProjectRepository)},
		{"PUT " + Prefix + "projects/{key}/assignments/{name}", h.projectRoute(h.assignProjectRepository)},
		{"DELETE " + Prefix + "projects/{key}/assignments/{name}", h.projectRoute(h.removeProjectRepository)},
		{"GET " + Prefix + "projects/{key}/members", h.projectRoute(h.listProjectMembers)},
		{"POST " + Prefix + "projects/{key}/members", h.projectRoute(h.addProjectMember)},
		{"PUT " + Prefix + "projects/{key}/members/{id}", h.projectRoute(h.setProjectMemberRole)},
		{"DELETE " + Prefix + "projects/{key}/members/{id}", h.projectRoute(h.removeProjectMember)},
		{"GET " + Prefix + "projects/{key}/groups", h.projectRoute(h.listProjectGroups)},
		{"GET " + Prefix + "projects/{key}/role-bindings", h.projectRoute(h.listProjectRoleBindings)},
		{"POST " + Prefix + "projects/{key}/role-bindings", h.projectRoute(h.createProjectRoleBinding)},
		{"PUT " + Prefix + "projects/{key}/role-bindings/{id}", h.projectRoute(h.setProjectRoleBindingRole)},
		{"DELETE " + Prefix + "projects/{key}/role-bindings/{id}", h.projectRoute(h.deleteProjectRoleBinding)},
		{"GET " + Prefix + "projects/{key}/tokens", h.projectRoute(h.listProjectTokens)},
		{"POST " + Prefix + "projects/{key}/tokens", h.projectRoute(h.createProjectToken)},
		{"POST " + Prefix + "projects/{key}/tokens/{name}/rotate", h.projectRoute(h.rotateProjectToken)},
		{"DELETE " + Prefix + "projects/{key}/tokens/{name}", h.projectRoute(h.revokeProjectToken)},
		{"GET " + Prefix + "projects/{key}/usage", h.projectRoute(h.getProjectUsage)},
		{"GET " + Prefix + "projects/{key}/audit", h.projectRoute(h.listProjectAudit)},
		{"GET " + Prefix + "user-groups", h.listUserGroups},
		{"POST " + Prefix + "user-groups", h.createUserGroup},
		{"GET " + Prefix + "user-groups/{id}", h.getUserGroup},
		{"PUT " + Prefix + "user-groups/{id}", h.updateUserGroup},
		{"DELETE " + Prefix + "user-groups/{id}", h.deleteUserGroup},
		{"GET " + Prefix + "user-groups/{id}/members", h.listUserGroupMembers},
		{"PUT " + Prefix + "user-groups/{id}/members/{user_id}", h.setUserGroupMember(true)},
		{"DELETE " + Prefix + "user-groups/{id}/members/{user_id}", h.setUserGroupMember(false)},
		{"GET " + Prefix + "federation", h.listFederation},
		{"POST " + Prefix + "federation", h.createFederation},
		{"GET " + Prefix + "export/federation", h.exportFederation},
		{"GET " + Prefix + "federation/{name}", h.getFederation},
		{"PUT " + Prefix + "federation/{name}", h.updateFederation},
		{"DELETE " + Prefix + "federation/{name}", h.deleteFederation},
		{"GET " + Prefix + "federation/{name}/history", h.federationHistory},
		{"GET " + Prefix + "hosted/{repo}/packages", h.hostedPackages},
		{"GET " + Prefix + "hosted/{repo}/packages/{name}/versions", h.hostedVersions},
		{"DELETE " + Prefix + "hosted/{repo}/packages/{name}/versions/{version}", h.deleteHostedVersion},
		{"GET " + Prefix + "hosted/{repo}/files", h.hostedFiles},
		{"GET " + Prefix + "hosted/{repo}/tree", h.hostedFolder},
		{"DELETE " + Prefix + "hosted/{repo}/files/{path...}", h.deleteHostedFile},
		{"GET " + Prefix + "hosted/{repo}/claims", h.hostedClaims},
		{"DELETE " + Prefix + "hosted/{repo}/claims/{name}", h.releaseHostedClaim},
		{"GET " + Prefix + "packages/{repo}/{name}/{version}/sbom", h.sboms},
		{"GET " + Prefix + "packages/{repo}/{name}/{version}/vex", h.listVEX},
		{"GET " + Prefix + "gc/runs", h.listGCRuns},
		{"POST " + Prefix + "gc/runs", h.startGCRun},
		{"GET " + Prefix + "gc/runs/{id}", h.getGCRun},
		{"DELETE " + Prefix + "gc/pins", h.releaseGCPins},
		{"GET " + Prefix + "retention/runs", h.listRetentionRuns},
		{"POST " + Prefix + "retention/runs", h.startRetentionRun},
		{"GET " + Prefix + "retention/runs/{id}", h.getRetentionRun},
		{"GET " + Prefix + "retention/runs/{id}/items", h.listRetentionItems},
		{"GET " + Prefix + "replication/config/status", h.configReplicationStatus},
		{"GET " + Prefix + "trash", h.listTrash},
		{"DELETE " + Prefix + "trash/{repo}", h.emptyTrash},
		{"GET " + Prefix + "trash/{repo}/{id}", h.getTrashEntry},
		{"DELETE " + Prefix + "trash/{repo}/{id}", h.purgeTrash},
		{"POST " + Prefix + "trash/{repo}/{id}/restore", h.restoreTrash},
		{"GET " + Prefix + "replication/status", h.replicationStatus},
		{"POST " + Prefix + "replication/push", h.replicationPush},
		{"GET " + Prefix + "usage", h.listUsage},
		{"POST " + Prefix + "usage/reconcile", h.reconcileUsage},
		{"GET " + Prefix + "repositories/{name}/usage", h.getUsage},
		{"GET " + Prefix + "held-names", h.listHeldNames},
		{"GET " + Prefix + "held-names/{id}", h.getHeldName},
		{"POST " + Prefix + "held-names/{id}/approve", h.decideHeldName(meta.HeldApproved)},
		{"POST " + Prefix + "held-names/{id}/refuse", h.decideHeldName(meta.HeldRefused)},
		{"GET " + Prefix + "approvals", h.listApprovals},
		{"POST " + Prefix + "approvals", h.createApproval},
		{"GET " + Prefix + "approvals/{id}", h.getApproval},
		{"PUT " + Prefix + "approvals/{id}", h.updateApproval},
		{"POST " + Prefix + "approvals/{id}/revoke", h.revokeApproval},
		{"GET " + Prefix + "sboms", h.listSBOMs},
		{"GET " + Prefix + "sboms/coverage", h.sbomCoverage},
		{"GET " + Prefix + "components", h.searchComponents},
		{"GET " + Prefix + "licences", h.listLicences},
		{"GET " + Prefix + "licences/components", h.listLicensed},
		{"GET " + Prefix + "vulnerabilities", h.listVulnerabilities},
		{"GET " + Prefix + "vulnerabilities.sarif", h.exportSARIF},
		{"GET " + Prefix + "vulnerabilities.vex", h.exportVEX},
		{"GET " + Prefix + "vulnerabilities/proxied", h.listProxiedVulnerabilities},
		{"GET " + Prefix + "vulnerabilities/summary", h.vulnerabilitySummary},
		{"POST " + Prefix + "vulnerabilities/rescan", h.requestRescan},
		{"GET " + Prefix + "inspections", h.listInspections},
		{"GET " + Prefix + "jobs", h.jobRoute(ActionRead, h.listJobs)},
		{"GET " + Prefix + "jobs/{id}", h.jobRoute(ActionRead, h.getJob)},
		{"POST " + Prefix + "jobs/{id}/run", h.jobRoute(ActionJobs, h.runJob)},
		{"GET " + Prefix + "log-level", h.logLevelRoute(ActionRead, h.getLogLevel)},
		{"PUT " + Prefix + "log-level", h.logLevelRoute(ActionLogLevel, h.setLogLevel)},
		{"DELETE " + Prefix + "log-level", h.logLevelRoute(ActionLogLevel, h.resetLogLevel)},
		{"GET " + Prefix + "audit/chain", h.verifyAuditChain},
		{"GET " + Prefix + "webhooks", h.webhookRoute(ActionAudit, h.listWebhooks)},
		{"POST " + Prefix + "webhooks/{name}/test", h.webhookRoute(ActionWebhooks, h.testWebhook)},
		{"POST " + Prefix + "webhooks", h.webhookRoute(ActionWebhooks, h.createWebhook)},
		{"PUT " + Prefix + "webhooks/{name}", h.webhookRoute(ActionWebhooks, h.updateWebhook)},
		{"DELETE " + Prefix + "webhooks/{name}", h.webhookRoute(ActionWebhooks, h.deleteWebhook)},
		{"GET " + Prefix + "webhook-deliveries", h.webhookRoute(ActionAudit, h.listWebhookDeliveries)},
		{"GET " + Prefix + "webhook-deliveries/{id}", h.webhookRoute(ActionAudit, h.getWebhookDelivery)},
		{"POST " + Prefix + "webhook-deliveries/{id}/redeliver", h.webhookRoute(ActionWebhooks, h.redeliverWebhook)},
		{Prefix, func(w http.ResponseWriter, _ *http.Request, _ session.Identity) {
			writeError(w, Problem{Status: http.StatusNotFound, Message: "no such endpoint or method", Code: CodeNoSuchEndpoint})
		}},
	}
	for _, rt := range routes {
		mount(rt.pattern, h.sessions.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			id, _ := session.IdentityFrom(r.Context())
			if id.Via == session.ViaToken && id.OwnerUserID != 0 {
				// A personal token's writes are audited with its owner
				// beside the token's name (ADR 0062).
				r = r.WithContext(audit.WithOwner(r.Context(), id.Principal, id.OwnerUserID))
			}
			rt.fn(w, r, id)
		}), h.deny))
	}
}

// deny answers a request the session middleware refused.
func (h *Handler) deny(w http.ResponseWriter, _ *http.Request, status int, err error) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	p := Problem{Status: status}
	var limited *auth.RateLimitedError
	switch {
	case status == http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", `Bearer realm="stowhouse"`)
		p.Message = "not signed in: send a session cookie or a bearer token with the admin scope"
	case errors.Is(err, session.ErrCSRF):
		p.Code = CodeCSRF
		p.Message = "CSRF check failed: a request with the session cookie must come from this site and carry the session's CSRF token in " + session.CSRFHeader
	case errors.Is(err, session.ErrMustChangePassword):
		p.Message = "forbidden: change your password first, at " + session.PasswordPath
	case errors.Is(err, session.ErrMustEnrolMFA):
		p.Message = "forbidden: set up two-step sign-in first, at " + session.MFAPath
	case errors.Is(err, session.ErrForbidden):
		p.Message = "forbidden: the token lacks the admin or viewer scope"
	case errors.As(err, &limited):
		p.Message = limited.Message("too many failed attempts; retry later")
	default:
		p.Message = "internal error; the server log has the details"
	}
	writeError(w, p)
}

// fail answers an error from Service, logging the details of a 500.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	p := Status(err)
	if p.Status == http.StatusInternalServerError {
		h.log.LogAttrs(r.Context(), slog.LevelError, "api: request failed",
			slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.String("error", err.Error()))
	}
	if errors.Is(err, admin.ErrPasswordBusy) || errors.Is(err, ErrReportBusy) {
		w.Header().Set("Retry-After", "2")
	}
	writeError(w, p)
}

// errorJSON is every error body: Error is for people, Code for
// automation (see the Code constants), Field locates the problem.
type errorJSON struct {
	Error string `json:"error"`
	Field string `json:"field,omitempty"`
	Code  string `json:"code"`
}

func writeError(w http.ResponseWriter, p Problem) {
	writeJSON(w, p.Status, errorJSON{Error: p.Message, Field: p.Field, Code: cmp.Or(p.Code, DefaultCode(p.Status))})
}

// writeJSON writes v. encoding/json escapes <, > and & in strings, so even
// a response a browser were tricked into rendering carries no markup.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readSpec reads a repository specification from a JSON body: the file's
// field names, unknown fields refused (config.ParseRepositoryJSON).
func readSpec(w http.ResponseWriter, r *http.Request) (config.Repository, error) {
	b, err := readJSONBody(w, r)
	if err != nil {
		return config.Repository{}, err
	}
	return config.ParseRepositoryJSON(b)
}

// readRule reads a rule specification from a JSON body as readSpec reads a
// repository (config.ParseRuleJSON).
func readRule(w http.ResponseWriter, r *http.Request) (config.Rule, error) {
	b, err := readJSONBody(w, r)
	if err != nil {
		return config.Rule{}, err
	}
	return config.ParseRuleJSON(b)
}

// readJSONBody reads an application/json body of at most MaxBodyBytes.
func readJSONBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return nil, &bodyError{status: http.StatusUnsupportedMediaType, msg: "the body must be application/json"}
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return nil, &bodyError{status: http.StatusRequestEntityTooLarge, msg: "the body is larger than 64 KiB"}
		}
		return nil, &bodyError{status: http.StatusBadRequest, msg: "the body could not be read"}
	}
	return b, nil
}

// bodyError is a body refused before it was parsed.
type bodyError struct {
	status int
	msg    string
}

func (e *bodyError) Error() string { return e.msg }

func (h *Handler) failBody(w http.ResponseWriter, r *http.Request, err error) {
	if be, ok := errors.AsType[*bodyError](err); ok {
		writeError(w, Problem{Status: be.status, Message: be.msg})
		return
	}
	h.fail(w, r, err)
}

// ifMatch returns the version an If-Match header names: one strong entity
// tag "N" (or a bare N), N > 0. A missing header, or "*", which would match
// any version and so defeat the check, is 0 (Service answers 428).
func ifMatch(r *http.Request) (int64, error) {
	vals := r.Header.Values("If-Match")
	if len(vals) == 0 {
		return 0, nil
	}
	v := strings.TrimSpace(vals[0])
	if len(vals) > 1 || v == "" {
		return 0, &InvalidError{Field: "If-Match", Msg: "must be one entity tag, the repository's version"}
	}
	if v == "*" {
		return 0, nil
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, &InvalidError{Field: "If-Match", Msg: `must be the repository's version as its ETag, such as "3"`}
	}
	return n, nil
}

func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// queryInt parses the query parameter name as a non-negative integer, 0
// when absent.
func queryInt(q url.Values, name string) (int64, error) {
	s := q.Get(name)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, &InvalidError{Field: name, Msg: "must be a non-negative integer"}
	}
	return n, nil
}

// queryLimit parses the limit parameter of a listing that returns at most
// upper, the default, answering 400 when it is not 1 to upper.
func queryLimit(w http.ResponseWriter, q url.Values, upper int) (int, bool) {
	if !q.Has("limit") {
		return upper, true
	}
	n, err := queryInt(q, "limit")
	if err != nil || n < 1 || n > int64(upper) {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: fmt.Sprintf("limit must be 1 to %d", upper), Field: "limit"})
		return 0, false
	}
	return clampInt(n, upper), true
}

// clampInt returns n as an int, clamped to [0, upper].
func clampInt(n int64, upper int) int {
	if n < 0 {
		return 0
	}
	if n > math.MaxInt32 {
		return min(upper, math.MaxInt32)
	}
	if n > int64(upper) {
		return upper
	}
	return int(n)
}

// boundedLimit returns a parsed limit as an int. One above MaxPageLimit
// becomes MaxPageLimit+1, which the service refuses, so that no value is
// cut to a smaller one where an int has 32 bits.
func boundedLimit(n int64) int {
	return clampInt(n, MaxPageLimit+1)
}

type meJSON struct {
	Principal string    `json:"principal"`
	Name      string    `json:"name,omitempty"`
	Email     string    `json:"email,omitempty"`
	Role      string    `json:"role"`
	Auth      string    `json:"auth"`
	CanWrite  bool      `json:"can_write"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// CSRFToken is the session's token, for a same-origin client that
	// writes with the session cookie. A cross-origin page cannot read this
	// response (the API sends no CORS headers).
	CSRFToken string `json:"csrf_token,omitempty"`
	// UserID is the user a session belongs to (ADR 0062); absent for a
	// token caller and a session without a user.
	UserID int64 `json:"user_id,omitempty"`
	// RepositoryRoles are the user's roles on single repositories, by name
	// (ADR 0063); absent for a token caller and while
	// auth.repository_roles is off.
	RepositoryRoles []OwnRole `json:"repository_roles,omitzero"`
	// Grants are what the user's bindings give beyond RepositoryRoles (ADR
	// 0139): custom roles, roles on patterns of repository names and roles
	// limited to paths. Absent without any.
	Grants []OwnGrant `json:"grants,omitempty"`
	// Projects are the projects the user is a member of (ADR 0156);
	// absent without any and while projects.enabled is off.
	Projects []OwnProject `json:"projects,omitempty"`
}

func (h *Handler) me(w http.ResponseWriter, _ *http.Request, id session.Identity) {
	id = h.svc.Me(id)
	writeJSON(w, http.StatusOK, meJSON{
		Principal: id.Principal, Name: id.Name, Email: id.Email, Role: string(id.Role), Auth: string(id.Via),
		CanWrite: h.svc.CanWrite(id), ExpiresAt: id.ExpiresAt, CSRFToken: id.CSRFToken, UserID: id.UserID,
		RepositoryRoles: OwnRoles(id), Grants: OwnGrants(id), Projects: OwnProjects(id),
	})
}

type repositoryJSON struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	DryRun bool   `json:"dry_run"`
	// AnonymousRead is the effective setting (admin.Repository).
	AnonymousRead bool            `json:"anonymous_read"`
	Config        json.RawMessage `json:"config"`
	// Version and the change fields are for runtime repositories.
	Version   int64     `json:"version,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	Problem   string    `json:"problem,omitempty"`
	// CredentialProblem is admin.Repository's.
	CredentialProblem string `json:"credential_problem,omitempty"`
	// Replicated is admin.Repository's.
	Replicated bool `json:"replicated,omitempty"`
}

// specJSON encodes a repository configuration with the file's field
// names, or null for one that could not be decoded.
func specJSON(r config.Repository) (json.RawMessage, error) {
	if r.Name == "" {
		return json.RawMessage("null"), nil
	}
	return config.MarshalRepositoryJSON(r)
}

func toRepositoryJSON(r admin.Repository) (repositoryJSON, error) {
	spec, err := specJSON(r.Config)
	if err != nil {
		return repositoryJSON{}, err
	}
	return repositoryJSON{
		Name: r.Name, Source: r.Source, DryRun: r.DryRun, AnonymousRead: r.AnonymousRead, Config: spec, Version: r.Version,
		CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt, Problem: r.Problem,
		CredentialProblem: r.CredentialProblem, Replicated: r.Replicated,
	}, nil
}

// limitedRepositoryJSON is a repository as a Limited caller sees it.
type limitedRepositoryJSON struct {
	Name   string `json:"name"`
	Format string `json:"format"`
	Type   string `json:"type"`
	// URL is the repository's client URL.
	URL string `json:"url"`
}

func (h *Handler) toLimitedRepositoryJSON(r admin.Repository) limitedRepositoryJSON {
	u, _ := clientconfig.SnippetsOn(h.svc.cfg.Server.BaseURL, ociHost(h.svc.cfg, r.Config), r.Config, false)
	return limitedRepositoryJSON{Name: r.Name, Format: r.Config.Format, Type: r.Config.Type, URL: u}
}

func (h *Handler) listRepositories(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repos, err := h.svc.ListRepositories(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if Limited(id) {
		out := struct {
			Repositories []limitedRepositoryJSON `json:"repositories"`
		}{Repositories: make([]limitedRepositoryJSON, 0, len(repos))}
		for _, x := range repos {
			out.Repositories = append(out.Repositories, h.toLimitedRepositoryJSON(x))
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	out := struct {
		Repositories []repositoryJSON `json:"repositories"`
	}{Repositories: make([]repositoryJSON, 0, len(repos))}
	for _, x := range repos {
		j, err := toRepositoryJSON(x)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		out.Repositories = append(out.Repositories, j)
	}
	writeJSON(w, http.StatusOK, out)
}

// writeRepository writes one repository with its ETag when it has a
// version.
func (h *Handler) writeRepository(w http.ResponseWriter, r *http.Request, status int, repo admin.Repository) {
	j, err := toRepositoryJSON(repo)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if repo.Version > 0 {
		w.Header().Set("ETag", etag(repo.Version))
	}
	if status == http.StatusCreated {
		w.Header().Set("Location", Prefix+"repositories/"+url.PathEscape(repo.Name))
	}
	writeJSON(w, status, j)
}

func (h *Handler) getRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, err := h.svc.GetRepository(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if Limited(id) {
		writeJSON(w, http.StatusOK, h.toLimitedRepositoryJSON(repo))
		return
	}
	h.writeRepository(w, r, http.StatusOK, repo)
}

// createRepository authorizes before reading the body, so a viewer gets 403
// whatever it sends.
func (h *Handler) createRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionWrite); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readSpec(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	repo, err := h.svc.CreateRepository(r.Context(), id, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRepository(w, r, http.StatusCreated, repo)
}

func (h *Handler) updateRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionWrite); err != nil {
		h.fail(w, r, err)
		return
	}
	version, err := ifMatch(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readSpec(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	repo, err := h.svc.UpdateRepository(r.Context(), id, r.PathValue("name"), version, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRepository(w, r, http.StatusOK, repo)
}

func (h *Handler) deleteRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.deleteNamed(w, r, id, ActionWrite, h.svc.DeleteRepository)
}

// deleteNamed answers the DELETE of the object the path names: it
// authorizes action, reads the version to delete from If-Match and has del
// delete it, answering 204 without a body.
func (h *Handler) deleteNamed(w http.ResponseWriter, r *http.Request, id session.Identity, action Action,
	del func(ctx context.Context, id session.Identity, name string, version int64) error) {
	err := Authorize(id, action)
	var version int64
	if err == nil {
		version, err = ifMatch(r)
	}
	if err == nil {
		err = del(r.Context(), id, r.PathValue("name"), version)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) export(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := h.svc.Export(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeYAML(w, "repositories.yaml", b)
}

func (h *Handler) exportRules(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := h.svc.ExportRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeYAML(w, "rules.yaml", b)
}

// writeYAML writes an export as a YAML attachment named filename.
func writeYAML(w http.ResponseWriter, filename string, b []byte) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	// A browser that opens this URL saves the file; API clients ignore the
	// disposition unless asked to honour it (curl -OJ).
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

type changeJSON struct {
	ID     int64  `json:"id"`
	Action string `json:"action"`
	// RestoredFrom is the change a restore wrote back, or null.
	RestoredFrom *int64          `json:"restored_from"`
	Actor        string          `json:"actor"`
	Time         time.Time       `json:"time"`
	Config       json.RawMessage `json:"config"`
}

// historyLimit parses a history page's limit parameter.
func historyLimit(r *http.Request) (int, error) {
	limit, err := queryInt(r.URL.Query(), "limit")
	if err != nil {
		return 0, err
	}
	if limit > maxHistoryLimit {
		return 0, &InvalidError{Field: "limit", Msg: "must be at most " + strconv.Itoa(maxHistoryLimit)}
	}
	return int(limit), nil
}

func (h *Handler) history(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := historyLimit(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	name := r.PathValue("name")
	changes, err := h.svc.History(r.Context(), id, name, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Repository string       `json:"repository"`
		Changes    []changeJSON `json:"changes"`
	}{Repository: name, Changes: make([]changeJSON, 0, len(changes))}
	for _, c := range changes {
		spec, err := specJSON(c.Config)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		out.Changes = append(out.Changes, changeJSON{ID: c.ID, Action: c.Action, RestoredFrom: restoredFrom(c.RestoredFrom), Actor: c.Actor, Time: c.Time, Config: spec})
	}
	writeJSON(w, http.StatusOK, out)
}

// restoredFrom is a change's restored_from: the ID of the change a
// restore wrote back, or null.
func restoredFrom(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

// changeID returns the {id} path value, or 0 (no change has it, so the
// lookup answers 404) when it is not a positive integer.
func changeID(r *http.Request) int64 {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n < 1 {
		return 0
	}
	return n
}

type diffLineJSON struct {
	Op   string `json:"op"`
	Text string `json:"text"`
}

type changeDetailJSON struct {
	Kind         string    `json:"kind"`
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Action       string    `json:"action"`
	RestoredFrom *int64    `json:"restored_from"`
	Actor        string    `json:"actor"`
	Time         time.Time `json:"time"`
	// Spec is the change's stored specification (for a delete, the one
	// it removed); Previous the object before the change, or null when it
	// did not exist.
	Spec       json.RawMessage `json:"spec"`
	PreviousID int64           `json:"previous_id,omitempty"`
	Previous   json.RawMessage `json:"previous"`
	// Diff turns Previous into the object after the change.
	Diff    []diffLineJSON `json:"diff"`
	Problem string         `json:"problem,omitempty"`
}

// rawJSON returns s as a JSON value, or null when it is empty or not JSON.
func rawJSON(s string) json.RawMessage {
	if s == "" || !json.Valid([]byte(s)) {
		return json.RawMessage("null")
	}
	return json.RawMessage(s)
}

// changeDetail serves one change of a runtime object of kind.
func (h *Handler) changeDetail(kind string) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		d, err := h.svc.ChangeDetail(r.Context(), id, kind, r.PathValue("name"), changeID(r))
		if err != nil {
			h.fail(w, r, err)
			return
		}
		out := changeDetailJSON{
			Kind: d.Kind, ID: d.ID, Name: d.Name, Action: d.Action, RestoredFrom: restoredFrom(d.RestoredFrom),
			Actor: d.Actor, Time: d.Time, Spec: rawJSON(d.Spec), PreviousID: d.PreviousID, Previous: rawJSON(d.Previous),
			Diff: make([]diffLineJSON, 0, len(d.Diff)), Problem: d.Problem,
		}
		for _, l := range d.Diff {
			out.Diff = append(out.Diff, diffLineJSON{Op: l.Op, Text: l.Text})
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// restoreRepository writes a past version of a runtime repository back:
// 200 when it replaced the repository (If-Match of its current version
// required), 201 when it re-created a deleted one (no If-Match).
func (h *Handler) restoreRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	err := Authorize(id, ActionWrite)
	var version int64
	if err == nil {
		version, err = ifMatch(r)
	}
	var repo admin.Repository
	var created bool
	if err == nil {
		repo, created, err = h.svc.RestoreRepository(r.Context(), id, r.PathValue("name"), changeID(r), version)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRepository(w, r, createdStatus(created), repo)
}

// restoreRule is restoreRepository for a runtime rule.
func (h *Handler) restoreRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	err := Authorize(id, ActionWrite)
	var version int64
	if err == nil {
		version, err = ifMatch(r)
	}
	var rule admin.Rule
	var created bool
	if err == nil {
		rule, created, err = h.svc.RestoreRule(r.Context(), id, r.PathValue("name"), changeID(r), version)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRule(w, r, createdStatus(created), rule)
}

func createdStatus(created bool) int {
	if created {
		return http.StatusCreated
	}
	return http.StatusOK
}

type ruleJSON struct {
	Name   string          `json:"name"`
	Source string          `json:"source"`
	Config json.RawMessage `json:"config"`
	// UsedBy are the repositories (file and runtime) naming the rule.
	UsedBy []string `json:"used_by"`
	// Version and the change fields are for runtime rules.
	Version   int64     `json:"version,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	Problem   string    `json:"problem,omitempty"`
	// Replicated is admin.Rule's.
	Replicated bool `json:"replicated,omitempty"`
}

// ruleSpecJSON encodes a rule with the file's field names, or null for
// one that could not be decoded.
func ruleSpecJSON(r config.Rule) (json.RawMessage, error) {
	if r.Name == "" {
		return json.RawMessage("null"), nil
	}
	return config.MarshalRuleJSON(r)
}

func toRuleJSON(r admin.Rule) (ruleJSON, error) {
	spec, err := ruleSpecJSON(r.Config)
	if err != nil {
		return ruleJSON{}, err
	}
	usedBy := r.UsedBy
	if usedBy == nil {
		usedBy = []string{}
	}
	return ruleJSON{
		Name: r.Name, Source: r.Source, Config: spec, UsedBy: usedBy, Version: r.Version,
		CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt, Problem: r.Problem, Replicated: r.Replicated,
	}, nil
}

func (h *Handler) listRules(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rules, err := h.svc.ListRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Rules []ruleJSON `json:"rules"`
	}{Rules: make([]ruleJSON, 0, len(rules))}
	for _, x := range rules {
		j, err := toRuleJSON(x)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		out.Rules = append(out.Rules, j)
	}
	writeJSON(w, http.StatusOK, out)
}

// writeRule writes one rule with its ETag when it has a version.
func (h *Handler) writeRule(w http.ResponseWriter, r *http.Request, status int, rule admin.Rule) {
	j, err := toRuleJSON(rule)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if rule.Version > 0 {
		w.Header().Set("ETag", etag(rule.Version))
	}
	if status == http.StatusCreated {
		w.Header().Set("Location", Prefix+"rules/"+url.PathEscape(rule.Name))
	}
	writeJSON(w, status, j)
}

func (h *Handler) getRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, err := h.svc.GetRule(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRule(w, r, http.StatusOK, rule)
}

// createRule authorizes before reading the body, as createRepository.
func (h *Handler) createRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionWrite); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readRule(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	rule, err := h.svc.CreateRule(r.Context(), id, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRule(w, r, http.StatusCreated, rule)
}

func (h *Handler) updateRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionWrite); err != nil {
		h.fail(w, r, err)
		return
	}
	version, err := ifMatch(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readRule(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	rule, err := h.svc.UpdateRule(r.Context(), id, r.PathValue("name"), version, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeRule(w, r, http.StatusOK, rule)
}

func (h *Handler) deleteRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.deleteNamed(w, r, id, ActionWrite, h.svc.DeleteRule)
}

func (h *Handler) ruleHistory(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := historyLimit(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	name := r.PathValue("name")
	changes, err := h.svc.RuleHistory(r.Context(), id, name, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Rule    string       `json:"rule"`
		Changes []changeJSON `json:"changes"`
	}{Rule: name, Changes: make([]changeJSON, 0, len(changes))}
	for _, c := range changes {
		spec, err := ruleSpecJSON(c.Config)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		out.Changes = append(out.Changes, changeJSON{ID: c.ID, Action: c.Action, RestoredFrom: restoredFrom(c.RestoredFrom), Actor: c.Actor, Time: c.Time, Config: spec})
	}
	writeJSON(w, http.StatusOK, out)
}

// EncodeChangeCursor encodes a position in the global changes log as the
// opaque before parameter of GET /api/v1/changes: base64url (unpadded) of
// "<unix nanoseconds>:<kind>:<id>". The zero cursor is "".
func EncodeChangeCursor(c meta.RuntimeChangeCursor) string {
	if c == (meta.RuntimeChangeCursor{}) {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%d:%s:%d", c.Time.UnixNano(), c.Kind, c.ID))
}

// DecodeChangeCursor reverses EncodeChangeCursor; "" is the zero cursor.
// Anything else that is not a cursor it made is an *InvalidError on
// "before".
func DecodeChangeCursor(s string) (meta.RuntimeChangeCursor, error) {
	if s == "" {
		return meta.RuntimeChangeCursor{}, nil
	}
	bad := &InvalidError{Field: "before", Msg: "must be the next_before of a previous page"}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return meta.RuntimeChangeCursor{}, bad
	}
	parts := strings.Split(string(b), ":")
	if len(parts) != 3 {
		return meta.RuntimeChangeCursor{}, bad
	}
	ns, err1 := strconv.ParseInt(parts[0], 10, 64)
	id, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil || id < 1 || (parts[1] != meta.ChangeKindRepository && parts[1] != meta.ChangeKindRule) {
		return meta.RuntimeChangeCursor{}, bad
	}
	return meta.RuntimeChangeCursor{Time: time.Unix(0, ns).UTC(), Kind: parts[1], ID: id}, nil
}

type changeEntryJSON struct {
	Kind         string    `json:"kind"`
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Action       string    `json:"action"`
	RestoredFrom *int64    `json:"restored_from"`
	Actor        string    `json:"actor"`
	Time         time.Time `json:"time"`
}

func (h *Handler) changes(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && limit == 0 && q.Has("limit") {
		err = &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	var before meta.RuntimeChangeCursor
	if err == nil {
		before, err = DecodeChangeCursor(q.Get("before"))
	}
	if err == nil && q.Has("before") && q.Get("before") == "" {
		err = &InvalidError{Field: "before", Msg: "must be the next_before of a previous page"}
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.Changes(r.Context(), id, ChangesQuery{Kind: q.Get("kind"), Before: before, Limit: boundedLimit(limit)})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Changes    []changeEntryJSON `json:"changes"`
		NextBefore string            `json:"next_before,omitempty"`
	}{Changes: make([]changeEntryJSON, 0, len(page.Changes)), NextBefore: EncodeChangeCursor(page.Next)}
	for _, c := range page.Changes {
		out.Changes = append(out.Changes, changeEntryJSON{Kind: c.Kind, ID: c.ID, Name: c.Name, Action: c.Action,
			RestoredFrom: restoredFrom(c.RestoredFrom), Actor: c.Actor, Time: c.Time})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) packages(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && limit == 0 && q.Has("limit") {
		err = &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	name := r.PathValue("name")
	page, err := h.svc.Packages(r.Context(), id, name, q.Get("prefix"), q.Get("after"), boundedLimit(limit))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Repository string   `json:"repository"`
		Packages   []string `json:"packages"`
		NextAfter  string   `json:"next_after,omitempty"`
	}{name, page.Packages, page.Next})
}

type artifactJSON struct {
	Ecosystem   string    `json:"ecosystem"`
	Filename    string    `json:"filename"`
	Size        int64     `json:"size"`
	Digest      string    `json:"digest"`
	UpstreamURL string    `json:"upstream_url"`
	CachedAt    time.Time `json:"cached_at"`
}

type eventJSON struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Repo      string    `json:"repo"`
	Action    string    `json:"action"`
	Ecosystem string    `json:"ecosystem"`
	Package   string    `json:"package"`
	Version   string    `json:"version,omitempty"`
	Decision  string    `json:"decision,omitempty"`
	Rule      string    `json:"rule,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	DryRun    bool      `json:"dry_run,omitempty"`
	ClientIP  string    `json:"client_ip,omitempty"`
	Principal string    `json:"principal,omitempty"`
	// Owner is the user who owned the token Principal names, as in the
	// audit log line (ADR 0062); omitted without one.
	Owner int64 `json:"owner,omitempty"`
	// AgentRun, AgentName and RunID name the agent run whose token was used
	// (ADR 0134); omitted for any other request.
	AgentRun  int64  `json:"agent_run,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	RunID     string `json:"run_id,omitempty"`
}

func toEventJSON(e meta.AuditEvent) eventJSON {
	c := e.Coordinates
	return eventJSON{ID: e.ID, Time: e.Time, Repo: e.Repo, Action: e.Action, Ecosystem: c.Ecosystem, Package: c.Name,
		Version: c.Version, Decision: e.Decision, Rule: e.Rule, Reason: e.Reason, DryRun: e.DryRun,
		ClientIP: e.ClientIP, Principal: e.Principal, Owner: e.OwnerUserID,
		AgentRun: e.AgentRun, AgentName: e.AgentName, RunID: e.RunID}
}

func toEventsJSON(es []meta.AuditEvent) []eventJSON {
	out := make([]eventJSON, len(es))
	for i, e := range es {
		out[i] = toEventJSON(e)
	}
	return out
}

type versionJSON struct {
	Version  string         `json:"version"`
	Files    []artifactJSON `json:"files"`
	Decision *eventJSON     `json:"decision"`
	countsJSON
}

func (h *Handler) versions(w http.ResponseWriter, r *http.Request, id session.Identity) {
	pv, err := h.svc.Versions(r.Context(), id, r.PathValue("name"), r.URL.Query().Get("package"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Repository string        `json:"repository"`
		Package    string        `json:"package"`
		Versions   []versionJSON `json:"versions"`
		Decisions  []eventJSON   `json:"decisions"`
		Since      *time.Time    `json:"downloads_since,omitempty"`
	}{Repository: pv.Repo, Package: pv.Package, Since: timePtr(pv.DownloadsSince), Versions: make([]versionJSON, 0, len(pv.Versions)), Decisions: toEventsJSON(pv.Decisions)}
	for _, v := range pv.Versions {
		vj := versionJSON{Version: v.Version, Files: make([]artifactJSON, 0, len(v.Files)), countsJSON: toCountsJSON(v.Downloads)}
		for _, a := range v.Files {
			vj.Files = append(vj.Files, artifactJSON{Ecosystem: a.Coordinates.Ecosystem, Filename: a.Filename, Size: a.Size,
				Digest: a.Digest.String(), UpstreamURL: a.UpstreamURL, CachedAt: a.CreatedAt})
		}
		if v.Decision != nil {
			e := toEventJSON(*v.Decision)
			vj.Decision = &e
		}
		out.Versions = append(out.Versions, vj)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) audit(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && limit == 0 && q.Has("limit") {
		err = &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	var before int64
	if err == nil {
		before, err = queryInt(q, "before")
	}
	if err == nil && before == 0 && q.Has("before") {
		err = &InvalidError{Field: "before", Msg: "must be a positive event ID"}
	}
	aq := AuditQuery{Repo: q.Get("repo"), Package: q.Get("package"), Decision: q.Get("decision"), Version: q.Get("version"),
		Principal: q.Get("principal"), Action: q.Get("action"), Before: before, Limit: boundedLimit(limit),
		AgentName: q.Get("agent_name"), RunID: q.Get("run_id")}
	if err == nil {
		aq.AgentRun, err = ParseAgentRun(q.Get("agent_run"))
	}
	if err == nil {
		aq.Since, err = ParseAuditTime("since", q.Get("since"))
	}
	if err == nil {
		aq.Until, err = ParseAuditTime("until", q.Get("until"))
	}
	asCSV := false
	if err == nil {
		asCSV, err = csvFormat(q, "limit", "before")
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if asCSV {
		h.exportAudit(w, r, id, aq)
		return
	}
	page, err := h.svc.Audit(r.Context(), id, aq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Events     []eventJSON `json:"events"`
		NextBefore int64       `json:"next_before,omitempty"`
	}{toEventsJSON(page.Events), page.Next})
}

type feedJSON struct {
	Ecosystem   string    `json:"ecosystem"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	Records     int       `json:"records"`
	Error       string    `json:"error,omitempty"`
}

// exploitFeedJSON is feedJSON for an exploit feed.
type exploitFeedJSON struct {
	Feed        string    `json:"feed"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	Records     int       `json:"records"`
	Error       string    `json:"error,omitempty"`
}

func (h *Handler) osv(w http.ResponseWriter, r *http.Request, id session.Identity) {
	feeds, err := h.svc.Feeds(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	vulnerabilities, err := h.svc.VulnerabilityFeeds(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	states, err := h.svc.ExploitFeeds(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	exploits := make([]exploitFeedJSON, 0, len(states))
	for _, f := range states {
		exploits = append(exploits, exploitFeedJSON{Feed: f.Ecosystem, LastSuccess: f.LastSuccess, LastAttempt: f.LastAttempt,
			Records: f.Records, Error: f.LastError})
	}
	writeJSON(w, http.StatusOK, struct {
		Enabled            bool              `json:"enabled"`
		Feeds              []feedJSON        `json:"feeds"`
		VulnerabilityFeeds []feedJSON        `json:"vulnerability_feeds,omitempty"`
		ExploitFeeds       []exploitFeedJSON `json:"exploit_feeds,omitempty"`
	}{Enabled: h.svc.cfg.OSV.Enabled, Feeds: toFeedsJSON(feeds), VulnerabilityFeeds: toFeedsJSON(vulnerabilities), ExploitFeeds: exploits})
}

func toFeedsJSON(feeds []meta.FeedState) []feedJSON {
	out := make([]feedJSON, 0, len(feeds))
	for _, f := range feeds {
		out = append(out, feedJSON{Ecosystem: f.Ecosystem, LastSuccess: f.LastSuccess, LastAttempt: f.LastAttempt,
			Records: f.Records, Error: f.LastError})
	}
	return out
}
