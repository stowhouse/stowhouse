// Package ui is the web UI (ADR 0015): server-rendered html/template pages
// under /ui/ for browsing repositories, policy rules, cached packages,
// package search (ADR 0026),
// policy decisions, the OSV feed state, the audit log, the changes log and
// robot tokens, and for admins to create, edit, delete and restore runtime
// proxy repositories ("remotes", ADR 0014) and runtime policy rules, and to
// create, rotate and revoke robot tokens (ADR 0020), and to see and disable users
// (ADR 0062).
//
// Pages call internal/api's Service to render their data. Promotions also calls
// the JSON API from the browser to populate its filters. Service decides
// what an identity may do, and the UI's hiding of edit controls from a
// viewer is a courtesy on top. A viewer who posts a form anyway gets the
// 403 Service returns.
//
// Edits are plain HTML forms, which can only
// GET and POST, so an edit or a delete is a POST to its own page carrying
// the session's CSRF token in the "csrf" field (checked by the session
// middleware together with the Origin, before a handler runs) and the
// version the form was rendered from in the "version" field, which stands
// in for the API's If-Match: if someone saved the repository in between, the
// write is refused and the form says so instead of overwriting their
// change.
//
// Every response under /ui/, including errors, redirects and the
// stylesheet, carries the security headers of session.SetUIHeaders: a
// Content-Security-Policy that allows nothing but this origin's stylesheet,
// scripts, fonts, images and form targets, with same-origin connections also
// allowed on Promotions. The only script on every page is the search
// shortcut (static/shortcut.js), which makes no request. Other headers
// enable nosniff,
// same-origin referrers and no-store. The embedded IBM Plex fonts under
// /ui/static/fonts/ are the one exception to no-store: they are public
// files that never change under their name, so browsers may keep them.
package ui

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/npmlogin"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Paths of the UI.
const (
	// Prefix is the path every UI page lives under.
	Prefix = "/ui/"
	// StylePath is the stylesheet, served without sign-in so that the
	// sign-in pages are styled too.
	StylePath = "/ui/static/style.css"
	// ShortcutPath is the search shortcut script every signed-in page
	// loads, served without sign-in like the stylesheet.
	ShortcutPath = "/ui/static/shortcut.js"
	// FontsPath is where the embedded IBM Plex fonts are served, without
	// sign-in like the stylesheet that names them.
	FontsPath = "/ui/static/fonts/"
	// NewRemotePath is the form that creates a runtime proxy repository.
	// It is not under /ui/repositories/, where it would shadow a
	// repository named "new".
	NewRemotePath = "/ui/remotes/new"
	// NewRemoteJSONPath creates a runtime proxy repository from its whole
	// specification as JSON, for settings the form does not show.
	NewRemoteJSONPath = NewRemotePath + "/json"
	// NewRepositoryPath is the chooser of the type of repository to
	// create; the hosted and group forms are under it. Like
	// NewRemotePath it is not under /ui/repositories/ (or /ui/hosted/),
	// where it would shadow a repository's name.
	NewRepositoryPath = "/ui/new"
	// NewHostedPath is the form that creates a runtime hosted repository.
	NewHostedPath = NewRepositoryPath + "/hosted"
	// NewGroupPath is the form that creates a runtime group repository.
	NewGroupPath = NewRepositoryPath + "/group"
	// ExportPath shows the runtime repositories and rules as
	// configuration.
	ExportPath = "/ui/export"
	// ExportDownloadPath serves the repositories' YAML as a file download.
	ExportDownloadPath = "/ui/export.yaml"
	// ExportRulesDownloadPath serves the rules' YAML as a file download.
	ExportRulesDownloadPath = "/ui/export-rules.yaml"
	// AuditPath is the audit log.
	AuditPath = "/ui/audit"
	// RepositoriesPath lists the repositories; a repository's pages are
	// under it.
	RepositoriesPath = "/ui/repositories"
	// PoliciesPath lists the policy rules.
	PoliciesPath = "/ui/policies"
	// NewRulePath is the form that creates a runtime rule. It is not under
	// /ui/rules/, where it would shadow a rule named "new".
	NewRulePath = PoliciesPath + "/new"
	// RulesPath is the prefix of a rule's pages, /ui/rules/<name>. No page
	// has a fixed segment directly under it, which would shadow a rule
	// name.
	RulesPath = "/ui/rules"
	// ChangesPath is the global log of changes to runtime repositories and
	// rules.
	ChangesPath = "/ui/changes"
	// TokensPath lists the robot tokens and is the prefix of a token's
	// pages, /ui/tokens/<name>. No page has a fixed segment directly under
	// it, which would shadow a token name.
	TokensPath = "/ui/tokens"
	// NewTokenPath is the form that creates a robot token. It is not
	// under /ui/tokens/, where it would shadow a token named "new".
	NewTokenPath = "/ui/robots/new" //nolint:gosec // A path, not a credential.
)

// maxFormBody bounds a form body, like the session package's CSRF read.
const maxFormBody = 64 << 10

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/style.css
var styleCSS []byte

//go:embed static/promotions.js
var promotionsJS []byte

//go:embed static/copy.js
var copyJS []byte

//go:embed static/shortcut.js
var shortcutJS []byte

// fontFS holds the IBM Plex fonts the stylesheet names (Latin 1 subsets,
// WOFF2) and their licence, the SIL Open Font License 1.1.
//
//go:embed static/fonts/*.woff2 static/fonts/LICENSE.txt
var fontFS embed.FS

// fontFile is one servable file of fontFS.
type fontFile struct {
	contentType string
	body        []byte
}

// fontFiles are the files of fontFS by name, read once: a request can
// only pick one of them, never name a path.
var fontFiles = mustReadFonts()

func mustReadFonts() map[string]fontFile {
	entries, err := fontFS.ReadDir("static/fonts")
	if err != nil {
		panic(err)
	}
	files := make(map[string]fontFile, len(entries))
	for _, e := range entries {
		b, err := fontFS.ReadFile("static/fonts/" + e.Name())
		if err != nil {
			panic(err)
		}
		contentType := "font/woff2"
		if e.Name() == "LICENSE.txt" {
			contentType = "text/plain; charset=utf-8"
		}
		files[e.Name()] = fontFile{contentType: contentType, body: b}
	}
	return files
}

// fontCacheControl lets browsers and shared caches keep a font for a year
// without asking again. A font file is public and its bytes never change
// under its name: a new version of a font gets a new file name.
const fontCacheControl = "public, max-age=31536000, immutable"

// pages are the parsed templates, by file name: each is the layout plus
// one page's "content" template.
var pages = mustParsePages()

func mustParsePages() map[string]*template.Template {
	layout := template.Must(template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html"))
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		panic(err)
	}
	out := map[string]*template.Template{}
	for _, n := range names {
		base := strings.TrimPrefix(n, "templates/")
		if base == "layout.html" {
			continue
		}
		out[base] = template.Must(template.Must(layout.Clone()).ParseFS(templateFS, n))
	}
	return out
}

// Options configure a Handler.
type Options struct {
	// Config is the validated configuration. Required.
	Config *config.Config
	// API is the authorized service every page calls. Required.
	API *api.Service
	// Sessions identifies callers and checks CSRF. Required.
	Sessions *session.Manager
	// Ready reports the node's readiness for the overview. Nil shows none.
	Ready func(ctx context.Context) (bool, []string)
	// LastReady returns the result and time of the node's latest
	// readiness check without running one, for the status footer of every
	// page; a zero time means none has finished yet. Nil, or a zero time,
	// makes the footer run Ready itself, at most every ten seconds.
	LastReady func() (bool, time.Time)
	// BuildInfo is the line /version answers ("stowhouse v0.1.0 (...)"),
	// shown in the status footer. Empty shows no version.
	BuildInfo string
	// Promote, when set, gives hosted repositories' pages a form to
	// promote a version (ADR 0035) or generic files (ADR 0119).
	Promote *promote.Service
	// Builds, when set, answers the pages of recorded CI builds (ADR 0112).
	Builds *builds.Service
	// Releases, when set, answers the pages of releases (ADR 0127).
	Releases *builds.Releases
	// Retention, when set, shows each repository's retention block, its
	// arming state and the last report on the repository's page (ADR 0040).
	Retention Retention
	// Usage, when set, shows each repository's storage usage and limit
	// (ADR 0044).
	Usage UsageReader
	// Replication, when set, shows a replica's state and a source
	// repository's re-seed horizon on the repository's page (ADR 0045).
	Replication Replication
	// ProjectUsage, when set, shows a project's usage on its page (ADR
	// 0156).
	ProjectUsage api.ProjectUsage
	// UsageList, when set, gives the storage page every repository's usage
	// and admins its recount (ADR 0044). Without it the page says usage is
	// not enabled.
	UsageList api.Usage
	// RetentionRuns, when set, lists retention runs and their reports and
	// lets admins start one (ADR 0040).
	RetentionRuns api.Retention
	// GC, when set, lists blob garbage collection runs and lets admins
	// start one (ADR 0038).
	GC api.GC
	// NPMLogins, when set, are the npm logins the npm login page approves
	// (ADR 0069).
	NPMLogins *npmlogin.Service
	// Webhooks, when set, lists webhooks and their deliveries and lets
	// admins send one again (ADR 0068).
	Webhooks api.Webhooks
	// Jobs, when set, lists the background jobs and lets an admin start one.
	Jobs api.Jobs
	// LogLevel, when set, shows the level of the operational log on the
	// settings page and lets an admin change it (ADR 0155).
	LogLevel api.LogLevel
	// Repositories, when set, finds the repositories the upload form
	// publishes to (ADR 0084). Without it there is no form.
	Repositories Repositories
	// Logger receives failures (never a secret). Nil discards.
	Logger *slog.Logger
	// Now is the clock for ages. Nil means time.Now.
	Now func() time.Time
}

// Handler serves the web UI.
type Handler struct {
	cfg      *config.Config
	svc      *api.Service
	sessions *session.Manager
	ready    func(ctx context.Context) (bool, []string)
	promote  *promote.Service
	builds   *builds.Service
	releases *builds.Releases
	ret      Retention
	usage    UsageReader
	repl     Replication
	// usageList, runs and gc are the storage operations' services, as the
	// admin API gets them; nil disables their pages.
	usageList api.Usage
	runs      api.Retention
	gc        api.GC
	logins    *npmlogin.Service
	webhooks  api.Webhooks
	jobs      api.Jobs
	logLevel  api.LogLevel
	served    Repositories
	log       *slog.Logger
	now       func() time.Time

	projectUsage api.ProjectUsage
	// lastReady and buildInfo feed the status footer (see status).
	lastReady func() (bool, time.Time)
	buildInfo string
	// writePage writes the pages of people who are not signed in.
	writePage session.PageFunc
	// statusMu guards fallback and fallbackAt, the footer's own check
	// (see fallbackReady), and is held while one runs.
	statusMu   sync.Mutex
	fallback   bool
	fallbackAt time.Time
}

// New checks o and returns a Handler.
func New(o Options) (*Handler, error) {
	if o.Config == nil || o.API == nil || o.Sessions == nil {
		return nil, errors.New("ui: Options.Config, API and Sessions are required")
	}
	h := &Handler{cfg: o.Config, writePage: PageWriter(o.Config), svc: o.API, sessions: o.Sessions, ready: o.Ready, promote: o.Promote, builds: o.Builds, releases: o.Releases, ret: o.Retention, usage: o.Usage, repl: o.Replication, log: o.Logger, now: o.Now}
	h.usageList, h.runs, h.gc = o.UsageList, o.RetentionRuns, o.GC
	h.projectUsage = o.ProjectUsage
	h.logins = o.NPMLogins
	h.webhooks = o.Webhooks
	h.jobs = o.Jobs
	h.logLevel = o.LogLevel
	h.served = o.Repositories
	h.lastReady, h.buildInfo = o.LastReady, o.BuildInfo
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	if h.now == nil {
		h.now = time.Now
	}
	return h, nil
}

// Mount registers the UI routes through mount (pattern, handler). Every
// route but the stylesheet and the fonts is behind the session middleware: an anonymous
// GET is redirected to sign-in, and a POST without the session's CSRF token
// or from another origin is refused with 403 before its handler runs. Any
// other path under /ui/ is a 404 page, after sign-in, so an anonymous
// caller learns nothing about which pages exist.
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	mount("GET "+StylePath, headers(http.HandlerFunc(serveStyle)))
	mount("GET "+FontsPath+"{file}", headers(http.HandlerFunc(serveFont)))
	mount("GET "+Prefix+"static/promotions.js", headers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(promotionsJS)
	})))
	mount("GET "+copyScriptPath, headers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(copyJS)
	})))
	mount("GET "+ShortcutPath, headers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(shortcutJS)
	})))
	routes := []route{
		{"GET " + Prefix + "{$}", h.overview},
		{"GET " + RepositoriesPath, h.repositories},
		{"GET " + RepositoriesPath + "/{name}", h.repository},
		{"GET " + RepositoriesPath + "/{name}/versions", h.versions},
		{"GET " + RepositoriesPath + "/{name}/edit", h.editForm},
		{"POST " + RepositoriesPath + "/{name}/edit", h.update},
		{"GET " + RepositoriesPath + "/{name}/edit/json", h.editJSON},
		{"POST " + RepositoriesPath + "/{name}/edit/json", h.updateJSON},
		{"GET " + RepositoriesPath + "/{name}/delete", h.deleteForm},
		{"POST " + RepositoriesPath + "/{name}/delete", h.remove},
		{"GET " + RepositoriesPath + "/{name}/history/{id}", h.change(meta.ChangeKindRepository)},
		{"POST " + RepositoriesPath + "/{name}/history/{id}/restore", h.restore(meta.ChangeKindRepository)},
		{"GET " + NewRemotePath, h.newForm},
		{"POST " + NewRemotePath, h.create},
		{"GET " + NewRepositoryPath, h.chooseType},
		{"GET " + NewHostedPath, h.newTyped(config.TypeHosted)},
		{"POST " + NewHostedPath, h.createTyped(config.TypeHosted)},
		{"GET " + NewGroupPath, h.newTyped(config.TypeGroup)},
		{"POST " + NewGroupPath, h.createTyped(config.TypeGroup)},
		{"GET " + NewRemoteJSONPath, h.newJSON},
		{"POST " + NewRemoteJSONPath, h.createJSON},
		{"GET " + AuditPath, h.audit},
		{"GET " + SearchPath, h.search},
		{"GET " + AssetsPath, h.assets},
		{"GET " + CLISetupPath, h.cliSetup},
		{"GET " + ExportPath, h.export},
		{"GET " + ExportDownloadPath, h.exportDownload},
		{"GET " + ExportRulesDownloadPath, h.exportRulesDownload},
		{"GET " + PoliciesPath, h.policies},
		{"GET " + NewRulePath, h.newRuleForm},
		{"POST " + NewRulePath, h.createRule},
		{"GET " + RulesPath + "/{name}", h.rule},
		{"GET " + RulesPath + "/{name}/edit", h.editRuleForm},
		{"POST " + RulesPath + "/{name}/edit", h.updateRule},
		{"GET " + RulesPath + "/{name}/delete", h.deleteRuleForm},
		{"POST " + RulesPath + "/{name}/delete", h.removeRule},
		{"GET " + RulesPath + "/{name}/history/{id}", h.change(meta.ChangeKindRule)},
		{"POST " + RulesPath + "/{name}/history/{id}/restore", h.restore(meta.ChangeKindRule)},
		{"GET " + ChangesPath, h.changes},
		{"GET " + TokensPath, h.tokens},
		{"GET " + TokensPath + "/{name}", h.token},
		{"GET " + TokensPath + "/{name}/revoke", h.revokeTokenForm},
		{"POST " + TokensPath + "/{name}/revoke", h.revokeToken},
		{"GET " + TokensPath + "/{name}/rotate", h.rotateTokenForm},
		{"POST " + TokensPath + "/{name}/rotate", h.rotateToken},
		{"GET " + NewTokenPath, h.newTokenForm},
		{"POST " + NewTokenPath, h.createToken},
		{Prefix, func(w http.ResponseWriter, r *http.Request, id session.Identity) {
			h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such page."})
		}},
	}
	if h.promote != nil {
		routes = append(routes, route{"POST " + RepositoriesPath + "/{name}/promote", h.promoteVersion})
	}
	routes = append(routes, h.federationRoutes()...)
	routes = append(routes, h.hostedRoutes()...)
	routes = append(routes, h.buildRoutes()...)
	routes = append(routes, h.releaseRoutes()...)
	routes = append(routes, h.operationsRoutes()...)
	routes = append(routes, h.webhookRoutes()...)
	routes = append(routes, h.runtimeWebhookRoutes()...)
	routes = append(routes, h.jobRoutes()...)
	routes = append(routes, h.trashRoutes()...)
	routes = append(routes, h.heldNameRoutes()...)
	routes = append(routes, h.refusedRoutes()...)
	routes = append(routes, h.approvalRoutes()...)
	routes = append(routes, h.sbomRoutes()...)
	routes = append(routes, h.vulnerabilityRoutes()...)
	routes = append(routes, h.licenceRoutes()...)
	routes = append(routes, h.settingsRoutes()...)
	routes = append(routes, h.userRoutes()...)
	routes = append(routes, h.sessionRoutes()...)
	routes = append(routes, h.roleBindingRoutes()...)
	routes = append(routes, h.accessRoutes()...)
	routes = append(routes, h.projectRoutes()...)
	routes = append(routes, h.npmLoginRoutes()...)
	routes = append(routes, h.uploadRoutes()...)
	for _, rt := range routes {
		mount(rt.pattern, headers(h.sessions.Middleware(identified(rt.fn), h.deny)))
	}
	if h.served != nil {
		// Its body is read by its handler, after the CSRF token only.
		mount("POST "+uploadPattern, headers(h.sessions.UploadMiddleware(identified(h.upload), h.deny)))
	}
}

// identified calls fn with the caller a session middleware identified.
func identified(fn func(w http.ResponseWriter, r *http.Request, id session.Identity)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := session.IdentityFrom(r.Context())
		// A personal token's writes are audited with its owner, as
		// through the API (ADR 0062); a session has none.
		r = r.WithContext(audit.WithOwner(r.Context(), id.Principal, id.OwnerUserID))
		fn(w, r, id)
	})
}

// route is one UI page: a ServeMux pattern and the handler that answers
// it for the signed-in caller.
type route struct {
	pattern string
	fn      func(w http.ResponseWriter, r *http.Request, id session.Identity)
}

// headers sets the UI security headers before anything else can answer.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session.SetUIHeaders(w.Header())
		next.ServeHTTP(w, r)
	})
}

func serveStyle(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(styleCSS)
}

// serveFont serves one embedded font file, or the fonts' licence. The
// security headers stay as on every UI response, except that a font may be
// cached; anything else under FontsPath is a plain 404 that is not cached.
func serveFont(w http.ResponseWriter, r *http.Request) {
	f, ok := fontFiles[r.PathValue("file")]
	if !ok {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", f.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(f.body)))
	w.Header().Set("Cache-Control", fontCacheControl)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(f.body)
	}
}

// deny answers a request the session middleware refused. An anonymous GET
// is sent to sign-in, returning to the page it asked for.
func (h *Handler) deny(w http.ResponseWriter, r *http.Request, status int, err error) {
	var limited *auth.RateLimitedError
	switch {
	case status == http.StatusUnauthorized && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		target := session.LoginPath
		if ret := r.URL.RequestURI(); session.ValidReturnPath(ret) && ret != session.DefaultReturn {
			target += "?" + url.Values{"return": {ret}}.Encode()
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	case errors.Is(err, session.ErrMustChangePassword) && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		http.Redirect(w, r, session.PasswordPath, http.StatusSeeOther)
	case errors.Is(err, session.ErrMustChangePassword):
		h.writePage(w, status, session.Page{Title: "Change your password first",
			Message: "Nothing was changed: your password must be changed before anything else, at " + session.PasswordPath + "."})
	case errors.Is(err, session.ErrMustEnrolMFA) && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		http.Redirect(w, r, session.MFAPath, http.StatusSeeOther)
	case errors.Is(err, session.ErrMustEnrolMFA):
		h.writePage(w, status, session.Page{Title: "Set up two-step sign-in first",
			Message: "Nothing was changed: this server requires two-step sign-in of you, and you have not set it up yet.",
			Next:    &session.Link{Href: session.MFAPath, Text: "Set it up"}})
	case status == http.StatusUnauthorized:
		h.writePage(w, status, session.Page{Title: "Signed out", SignIn: true,
			Message: "Your session has ended, so nothing was changed. Sign in again and repeat the change."})
	case errors.Is(err, session.ErrCSRF):
		h.writePage(w, status, session.Page{Title: "Request refused",
			Message: "The request did not come from a form of this site, or the form is from an earlier session. Go back, reload the page and try again."})
	case errors.Is(err, session.ErrForbidden):
		h.writePage(w, status, session.Page{Title: "Forbidden", Message: "The token lacks the admin scope."})
	case errors.As(err, &limited):
		h.writePage(w, status, session.Page{Title: "Too many attempts", Message: limited.Message("Too many failed attempts. Wait a little and try again.")})
	default:
		h.writePage(w, http.StatusInternalServerError, session.Page{Title: "Something went wrong",
			Message: "The request failed. Try again later; the server log has the details."})
	}
}

// view is what every page template gets.
type view struct {
	Title string
	// Site is what the configuration says of every page.
	Site site
	// Nav is the main navigation entry to mark as current.
	Nav string
	ID  session.Identity
	// CanWrite is whether to show edit controls.
	CanWrite bool
	// CanCreate is whether to show the "Create repository" button in the
	// top bar: an admin, on a server with runtime repositories on.
	CanCreate bool
	// Limited is whether the caller reads only the repositories it has a
	// role on (ADR 0063): the navigation then has only the pages that work
	// for it.
	Limited bool
	// Notice is a confirmation to show above the content, or "".
	Notice string
	// Page is the page's own data.
	Page any
	// Projects is whether to show the projects in the navigation: they
	// are on, and the caller is in one or reads the registry.
	Projects bool
	// Now is the time ages are measured from.
	Now time.Time
	// Status is the status footer of a signed-in page; execute fills it.
	Status status
}

// site is the installation's own title and banner (ADR 0096), which every
// page shows, signed in or not.
type site struct {
	// Title replaces "stowhouse" in the header and the page titles, or "".
	Title string
	// Banner is the notice above the header, or nil.
	Banner *config.Banner
}

func siteOf(cfg *config.Config) site { return site{Title: cfg.UI.Title, Banner: cfg.UI.Banner} }

// Warning reports whether the banner is a warning.
func (s site) Warning() bool { return s.Banner != nil && s.Banner.Level == config.BannerWarning }

// status is the status footer every signed-in page ends with: this
// replica's readiness and the build's version.
type status struct {
	// Known is false when no readiness check has a result to show.
	Known bool
	Ready bool
	// CheckedAt is when the readiness check behind Ready finished.
	CheckedAt time.Time
	// BuildInfo is the line /version answers, or "".
	BuildInfo string
}

// statusFallbackAge is how long the footer keeps the result of a check it
// ran itself: the pace of the node's own checks.
const statusFallbackAge = 10 * time.Second

// status returns the footer's data. It shows the node's latest readiness
// check rather than running one, so that a page costs no store probes and
// a store that hangs does not hold up every page for the check's timeout.
// Only when the node has no result to give (it has just started, or the
// Handler was given no LastReady) does the footer run a check itself, one
// at a time, and keep the result for statusFallbackAge: pages rendered
// meanwhile wait for that check instead of starting their own.
func (h *Handler) status(ctx context.Context) status {
	st := status{BuildInfo: h.buildInfo}
	if h.lastReady != nil {
		st.Ready, st.CheckedAt = h.lastReady()
	}
	if st.CheckedAt.IsZero() && h.ready != nil {
		st.Ready, st.CheckedAt = h.fallbackReady(ctx)
	}
	st.Known = !st.CheckedAt.IsZero()
	return st
}

// fallbackReady returns the footer's own readiness check and its time,
// running one only when none is younger than statusFallbackAge.
func (h *Handler) fallbackReady(ctx context.Context) (bool, time.Time) {
	h.statusMu.Lock()
	defer h.statusMu.Unlock()
	// A check may have finished while this page waited for the lock.
	if h.lastReady != nil {
		if ready, at := h.lastReady(); !at.IsZero() {
			return ready, at
		}
	}
	if h.fallbackAt.IsZero() || h.now().Sub(h.fallbackAt) >= statusFallbackAge {
		// The check outlives a caller that hangs up: the pages waiting
		// behind it use its result.
		h.fallback, _ = h.ready(context.WithoutCancel(ctx))
		h.fallbackAt = h.now()
	}
	return h.fallback, h.fallbackAt
}

// SignedIn reports whether the view has an identity to show in the header.
func (v view) SignedIn() bool { return v.ID.Principal != "" }

// SignOut reports whether to offer the sign-out form: sessions only (a
// bearer token has nothing to sign out of).
func (v view) SignOut() bool { return v.ID.Via == session.ViaSession }

// LocalUser reports whether the caller is a local user in a session, who has
// a page of their own for the password and the second factor.
func (v view) LocalUser() bool {
	return v.SignOut() && strings.HasPrefix(v.ID.Principal, meta.LocalPrincipalPrefix)
}

// CSRFField is the name of the form field the CSRF token travels in.
func (view) CSRFField() string { return session.CSRFField }

// render writes page with status. The template is executed into a buffer
// first, so a template failure becomes a clean 500 rather than half a page.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, page string, v view) {
	b, err := h.execute(r, page, v)
	if err != nil {
		h.writePage(w, http.StatusInternalServerError, session.Page{Title: "Something went wrong",
			Message: "The page could not be shown. The server log has the details."})
		return
	}
	writeHTML(w, status, b)
}

// execute runs page's template for v, logging a failure, for a caller
// that must answer differently when the page cannot be shown.
func (h *Handler) execute(r *http.Request, page string, v view) ([]byte, error) {
	v.CanWrite = v.CanWrite || (v.ID.Principal != "" && h.svc.CanWrite(v.ID))
	v.Limited = v.ID.Principal != "" && api.Limited(v.ID)
	v.CanCreate = v.CanWrite && h.cfg.RuntimeRepositories.Enabled
	v.Projects = h.cfg.Projects.Enabled && v.ID.Principal != "" && (!v.Limited || len(v.ID.Projects) > 0)
	v.Now = h.now()
	v.Site = siteOf(h.cfg)
	if v.SignedIn() {
		v.Status = h.status(r.Context())
	}
	var buf bytes.Buffer
	if err := pages[page].ExecuteTemplate(&buf, "layout", v); err != nil {
		h.log.LogAttrs(r.Context(), slog.LevelError, "ui: render", slog.String("page", page), slog.String("error", err.Error()))
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeHTML writes a page execute rendered with status.
func writeHTML(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b) //nolint:gosec // html/template output: every value in it is escaped for its context.
}

// message is the data of message.html.
type message struct {
	Title, Message string
	// Items are lines below the message.
	Items  []string
	SignIn bool
	// Back is a link to offer, or "".
	Back, BackText string
	// Form is a sign-in route's form (local sign-in, password change), or
	// nil.
	Form *session.Form
	// Choices, Authenticator, RecoveryCodes, Links and Next are a sign-in
	// route's too.
	Choices       []session.Link
	Authenticator *session.Authenticator
	RecoveryCodes []string
	Links         []session.Link
	Next          *session.Link
	Keys          []session.KeyRow
	Key           *session.KeyForm
}

// PageWriter returns the function that writes a message page (an error, "not
// authorised", "signed out", a sign-in form) in the UI's layout, with no
// navigation; it is the session package's PageFunc. The pages have the title
// and banner of cfg.
func PageWriter(cfg *config.Config) session.PageFunc {
	st := siteOf(cfg)
	return func(w http.ResponseWriter, status int, p session.Page) {
		session.SetUIHeaders(w.Header())
		var buf bytes.Buffer
		if err := pages["message.html"].ExecuteTemplate(&buf, "layout", view{Title: p.Title, Site: st,
			Page: message{Title: p.Title, Message: p.Message, SignIn: p.SignIn, Choices: p.Choices, Form: p.Form,
				Authenticator: p.Authenticator, RecoveryCodes: p.RecoveryCodes, Links: p.Links, Next: p.Next, Keys: p.Keys, Key: p.Key}}); err != nil {
			session.WritePlainPage(w, status, p)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(buf.Bytes())
	}
}

// problem answers a failed Service call (or one the UI refused itself) with
// a message page in the layout, logging a 500's error.
func (h *Handler) problem(w http.ResponseWriter, r *http.Request, id session.Identity, p api.Problem) {
	title := http.StatusText(p.Status)
	msg := p.Message
	switch p.Status {
	case http.StatusForbidden:
		title, msg = "Forbidden", "Your role ("+string(id.Role)+") may only look, not change anything. Ask an administrator if you need to make changes."
		if api.Limited(id) {
			msg = "You may use only the repositories you have a role on, and there only what that role allows. Ask an administrator if you need more."
		}
	case http.StatusNotFound:
		title = "Not found"
		switch msg {
		case "", admin.ErrNotFound.Error():
			msg = "There is no such repository."
		case admin.ErrRuleNotFound.Error():
			msg = "There is no such rule."
		case admin.ErrTokenNotFound.Error():
			msg = "There is no such token."
		case admin.ErrUserNotFound.Error():
			msg = noSuchUser
		}
	}
	h.render(w, r, p.Status, "message.html", view{Title: title, ID: id,
		Page: message{Title: title, Message: msg, Back: "/ui/", BackText: "Back to the overview"}})
}

// fail answers an error from Service.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, id session.Identity, err error) {
	p := api.Status(err)
	if p.Status == http.StatusInternalServerError {
		h.log.LogAttrs(r.Context(), slog.LevelError, "ui: request failed",
			slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.String("error", err.Error()))
	}
	h.problem(w, r, id, p)
}

// forbidden answers a viewer's attempt at an admin page or form.
func (h *Handler) forbidden(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if err := api.Authorize(id, api.ActionWrite); err != nil {
		h.fail(w, r, id, err)
		return true
	}
	return false
}

// parseForm reads a POST body through the 64 KiB bound. The session
// middleware has usually parsed it already for the CSRF token.
func parseForm(w http.ResponseWriter, r *http.Request) error {
	if r.PostForm == nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	}
	if err := r.ParseForm(); err != nil {
		return fmt.Errorf("ui: read form: %w", err)
	}
	return nil
}

// namedPath returns the path below base of the page of the object named
// name, or of one of its subpages: the name is escaped, and sub is joined
// as it is.
func namedPath(base, name string, sub ...string) string {
	p := base + "/" + url.PathEscape(name)
	for _, s := range sub {
		p += "/" + s
	}
	return p
}

// repoPath returns the path of a repository's page, or of one of its
// subpages.
func repoPath(name string, sub ...string) string {
	return namedPath(RepositoriesPath, name, sub...)
}

// rulePath returns the path of a rule's page, or of one of its subpages.
func rulePath(name string, sub ...string) string {
	return namedPath(RulesPath, name, sub...)
}

// objectPath returns the page of the runtime object of kind (a
// meta.ChangeKind) named name, or one of its subpages.
func objectPath(kind, name string, sub ...string) string {
	if kind == meta.ChangeKindRule {
		return rulePath(name, sub...)
	}
	return repoPath(name, sub...)
}
