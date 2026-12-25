package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/oci"
)

// The registry token flow and hostnames that name a repository (ADR 0144).
//
// A client that is answered 401 with a Bearer challenge asks the token
// endpoint the challenge names, GET /v2/token, for a token good for the
// scopes of the challenge, with the credentials it holds as Basic or with
// none, and repeats its request with that token as "Authorization:
// Bearer". The endpoint issues a token for the scopes that those
// credentials allow (auth.IssueRegistryToken); a request that presents
// one is held to the scopes in it here (ociRequest.bearer) and then
// passed on as a request of the credentials the token was issued for, as
// they are now, for the repository's guard and handler to authorize as
// any other.
//
// With oci.hosts a request's host can name its repository: its path below
// /v2/ is then the image's alone. Such a request is rewritten to the path
// the repository is mounted at before its handler sees it, and the
// Location and Link headers of the answer are rewritten back.

// ociTokenPath is the token endpoint. No repository is served there: a
// route below a repository has more segments, and on a hostname that names
// a repository no route is a single segment.
const ociTokenPath = config.OCIPrefix + "token"

// maxOCIScopes bounds the scopes of one token request.
const maxOCIScopes = 32

// ociRequest is what one request under /v2/ addresses.
type ociRequest struct {
	o    ociRouter
	kind int
	// scheme and host are what the client used (format.PublicHost).
	scheme, host string
	// mapped is whether the host names the repository (oci.hosts), and
	// repo the repository addressed: the host's, or the first path
	// segment's; "" when the request names none.
	mapped bool
	repo   string
	// target is repo's route while it is an oci repository that is
	// served, sub the escaped path below it, and rt that path parsed.
	target *repoRoute
	sub    string
	rt     oci.Route
	rtErr  error
	// presented is whether the request presented a registry token, and
	// bearerError what was wrong with it.
	presented   bool
	bearerError string
}

// request describes r.
func (o ociRouter) request(r *http.Request, kind int) *ociRequest {
	q := &ociRequest{o: o, kind: kind}
	q.scheme, q.host = format.PublicHost(r, o.s.cfg.Server.TrustedProxyPrefixes())
	q.repo, q.mapped = o.s.cfg.OCIHostRepository(config.OCIHostName(q.host))
	rest, _ := strings.CutPrefix(r.URL.EscapedPath(), config.OCIPrefix)
	if kind != ociRepository || rest == "" || r.URL.EscapedPath() == oci.CatalogPath {
		return q
	}
	q.sub = rest
	if !q.mapped {
		segment, sub, ok := strings.Cut(rest, "/")
		name, err := url.PathUnescape(segment)
		if err != nil || !ok {
			return q
		}
		q.repo, q.sub = name, sub
	}
	if route := o.s.router.snapshot()[q.repo]; route != nil && route.repo.Format == config.FormatOCI {
		q.target = route
		q.rt, q.rtErr = oci.ParseRoute(q.sub)
	}
	return q
}

// rewritten returns r, which arrived for a hostname that names q.repo, as
// a request below that repository's mount: the path gets the
// repository's name in front, and so does the source of a
// cross-repository mount, which the client names as an image of the host.
func (q *ociRequest) rewritten(r *http.Request) *http.Request {
	out := r.Clone(r.Context())
	escaped := oci.MountPath(q.repo) + q.sub
	if path, err := url.PathUnescape(escaped); err == nil {
		out.URL.Path, out.URL.RawPath = path, escaped
	} else {
		out.URL.Path, out.URL.RawPath = escaped, ""
	}
	if r.Method == http.MethodPost && strings.Contains(r.URL.RawQuery, "from=") {
		if v := r.URL.Query(); v.Get("from") != "" {
			v.Set("from", q.repo+"/"+v.Get("from"))
			out.URL.RawQuery = v.Encode()
		}
	}
	return out
}

// Registry actions, as scopes spell them.
const (
	ociPull   = "pull"
	ociPush   = "push"
	ociDelete = "delete"
)

// action is what a request to route q.rt with method needs of a registry
// token: reading needs pull, deleting a manifest or a blob needs delete,
// and everything else (an upload session at any step, a manifest PUT, and
// any method no route takes) needs push.
func (q *ociRequest) action(method string) string {
	read := method == http.MethodGet || method == http.MethodHead
	switch {
	case read && q.rt.Kind != oci.KindUploads:
		return ociPull
	case method == http.MethodDelete && (q.rt.Kind == oci.KindManifest || q.rt.Kind == oci.KindBlob):
		return ociDelete
	}
	return ociPush
}

// covers reports whether access holds action on image name of repo.
func covers(access []auth.RegistryAccess, repo, name, action string) bool {
	for _, a := range access {
		if a.Catalog || a.Repo != repo || a.Name != name {
			continue
		}
		if action == ociPull && a.Pull || action == ociPush && a.Push || action == ociDelete && a.Delete {
			return true
		}
	}
	return false
}

// mountSource returns the repository and image a cross-repository mount
// in r reads from, and whether r is one that names its source.
func (q *ociRequest) mountSource(r *http.Request) (repo, name string, ok bool) {
	if r.Method != http.MethodPost || q.rt.Kind != oci.KindUploads || !strings.Contains(r.URL.RawQuery, "mount=") {
		return "", "", false
	}
	v := r.URL.Query()
	from := v.Get("from")
	if v.Get("mount") == "" || from == "" {
		return "", "", false
	}
	if q.mapped {
		return q.repo, from, true
	}
	repo, name, ok = strings.Cut(from, "/")
	return repo, name, ok
}

// bearer authenticates the registry token r presents, if it presents one
// and the flow is on, and holds r to the token's scopes. It returns the
// request to serve, as the token's parent's, and true; or false, having
// answered. A request without a registry token is returned as it is: the
// repository's guard authenticates it.
func (q *ociRequest) bearer(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	authn := q.o.s.authn
	if auth.RegistryTokenOf(r) == "" || !authn.RegistryTokensEnabled() {
		return r, true
	}
	q.presented = true
	label := ""
	if q.target != nil {
		label = q.repo
	}
	ri, err := authn.AuthenticateRegistryToken(r, label)
	var rl *auth.RateLimitedError
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		oci.WriteError(w, http.StatusTooManyRequests, oci.CodeTooManyRequests, rl.Message("too many failed authentication attempts; retry later"))
		return nil, false
	case err != nil:
		q.bearerError = "invalid_token"
		oci.WriteError(w, http.StatusUnauthorized, oci.CodeUnauthorized, "the registry token is invalid or expired: ask the token endpoint for another")
		return nil, false
	}
	insufficient := func(what string) (*http.Request, bool) {
		q.bearerError = "insufficient_scope"
		oci.WriteError(w, http.StatusUnauthorized, oci.CodeUnauthorized, "the registry token was not issued for "+what)
		return nil, false
	}
	switch {
	case q.kind == ociCatalog:
		if !hasCatalog(ri.Access) {
			return insufficient("the catalog")
		}
	case q.kind == ociRepository && q.target != nil:
		if q.rtErr != nil {
			// What the handler would answer; no scope names such a path.
			oci.WriteParseError(w, q.rtErr)
			return nil, false
		}
		if action := q.action(r.Method); !covers(ri.Access, q.repo, q.rt.Name, action) {
			return insufficient(action + " of this image")
		}
		if repo, name, ok := q.mountSource(r); ok && !covers(ri.Access, repo, name, ociPull) {
			// A mount whose source the token may not pull is no mount: the
			// handler opens an upload session instead, as it does for a
			// source the principal may not read.
			v := r.URL.Query()
			v.Del("mount")
			v.Del("from")
			r = r.Clone(r.Context())
			r.URL.RawQuery = v.Encode()
		}
	}
	return r.WithContext(auth.WithIdentity(r.Context(), ri.Identity)), true
}

func hasCatalog(access []auth.RegistryAccess) bool {
	for _, a := range access {
		if a.Catalog {
			return true
		}
	}
	return false
}

// visible returns image name of q.repo as the client names it.
func (q *ociRequest) visible(name string) string {
	if q.mapped {
		return name
	}
	return q.repo + "/" + name
}

// scope returns the scopes a token needs for the request, as a challenge
// names them; "" when it needs none or addresses nothing a scope names.
func (q *ociRequest) scope(r *http.Request) string {
	switch {
	case q.kind == ociCatalog:
		return "registry:catalog:*"
	case q.kind != ociRepository || q.target == nil || q.rtErr != nil:
		return ""
	}
	actions := q.action(r.Method)
	if actions == ociPush {
		// As the reference registry asks: a push reads as well.
		actions = ociPull + "," + ociPush
	}
	scope := "repository:" + q.visible(q.rt.Name) + ":" + actions
	if _, _, ok := q.mountSource(r); ok {
		// The source as the client named it, when it is a name at all (it
		// goes into a quoted string).
		if from := r.URL.Query().Get("from"); oci.ValidName(from) {
			scope += " repository:" + from + ":" + ociPull
		}
	}
	return scope
}

// realm returns the URL of the token endpoint for the client of the
// request, and the service name of the challenge. The scheme is
// server.base_url's when that is set; the host is base_url's too, unless
// the request's host names a repository: then the endpoint is on that
// host, where scopes name its images.
func (q *ociRequest) realm() (realm, service string) {
	scheme, host := q.scheme, q.host
	if u, err := url.Parse(q.o.s.cfg.Server.BaseURL); err == nil && u.Host != "" {
		scheme = u.Scheme
		if !q.mapped {
			host = u.Host
		}
	}
	if service = q.o.s.cfg.OCI.TokenAuth.Service; service == "" {
		service = host
	}
	return scheme + "://" + host + ociTokenPath, service
}

// challenges returns the WWW-Authenticate values of an answer that asks
// for credentials, or nil to leave the Basic challenge the handler set.
func (q *ociRequest) challenges(r *http.Request) []string {
	t := q.o.s.cfg.OCI.TokenAuth
	if q.kind == ociToken || !q.o.s.authn.RegistryTokensEnabled() || (!t.Bearer() && !q.presented) {
		return nil
	}
	realm, service := q.realm()
	v := `Bearer realm="` + realm + `",service="` + service + `"`
	if scope := q.scope(r); scope != "" {
		v += `,scope="` + scope + `"`
	}
	if q.bearerError != "" {
		v += `,error="` + q.bearerError + `"`
	}
	if t.Basic() {
		return []string{v, `Basic realm="` + auth.Realm + `"`}
	}
	return []string{v}
}

// ociWriter finishes the headers of an answer under /v2/: the challenge of
// one that asks for credentials, and the paths of one from a hostname
// that names a repository.
type ociWriter struct {
	http.ResponseWriter
	q     *ociRequest
	r     *http.Request
	wrote bool
}

func (w *ociWriter) WriteHeader(status int) {
	if !w.wrote && status >= http.StatusOK {
		w.wrote = true
		w.finish(status)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *ociWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Flush implements http.Flusher.
func (w *ociWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap returns the underlying ResponseWriter, for
// http.ResponseController.
func (w *ociWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *ociWriter) finish(status int) {
	h, q := w.Header(), w.q
	// Tag names, image names and manifests come from clients: no answer
	// is for a browser to read as anything but its Content-Type.
	h.Set("X-Content-Type-Options", "nosniff")
	// A 401, and the anonymous 200 of GET /v2/ and of the catalog, which
	// carries a challenge for the clients that only authenticate when it
	// does.
	if status == http.StatusUnauthorized || h.Get("WWW-Authenticate") != "" {
		if vals := q.challenges(w.r); vals != nil {
			h["Www-Authenticate"] = vals
		}
	}
	if !q.mapped {
		return
	}
	mount := oci.MountPath(q.repo)
	if loc, ok := strings.CutPrefix(h.Get("Location"), mount); ok {
		h.Set("Location", config.OCIPrefix+loc)
	}
	for i, link := range h.Values("Link") {
		if rest, ok := strings.CutPrefix(link, "<"+mount); ok {
			h["Link"][i] = "<" + config.OCIPrefix + rest
		}
	}
}

// requestedScopes parses the scope parameters of a token request into the
// accesses they ask for. A scope of a type or a name this registry has
// nothing for asks for nothing, as the reference token server treats one;
// more than maxOCIScopes is an error.
func (q *ociRequest) requestedScopes(params []string) ([]auth.RegistryAccess, error) {
	var out []auth.RegistryAccess
	n := 0
	for _, p := range params {
		for _, scope := range strings.Fields(p) {
			if n++; n > maxOCIScopes {
				return nil, errors.New("too many scopes")
			}
			typ, rest, ok := strings.Cut(scope, ":")
			i := strings.LastIndexByte(rest, ':')
			if !ok || i < 0 {
				continue
			}
			name, actions := rest[:i], strings.Split(rest[i+1:], ",")
			has := func(action string) bool {
				for _, a := range actions {
					if a == action || a == "*" {
						return true
					}
				}
				return false
			}
			switch {
			case typ == "registry" && name == "catalog":
				if has("*") {
					out = append(out, auth.RegistryAccess{Catalog: true})
				}
			case typ == "repository":
				acc := auth.RegistryAccess{Repo: q.repo, Name: name, Pull: has(ociPull), Push: has(ociPush), Delete: has(ociDelete)}
				if !q.mapped {
					if acc.Repo, acc.Name, ok = strings.Cut(name, "/"); !ok {
						continue
					}
				}
				if oci.ValidName(acc.Name) && !acc.Empty() {
					out = append(out, acc)
				}
			}
		}
	}
	return out, nil
}

// granted returns what id may do now of what want asks for: each action
// is asked of auth.Authorize as the repository's guard and handler ask
// it. A push or delete through a group is its writable member's to
// allow, and a proxy takes neither.
func (q *ociRequest) granted(id auth.Identity, want []auth.RegistryAccess) []auth.RegistryAccess {
	authn, routes := q.o.s.authn, q.o.s.router.snapshot()
	out := make([]auth.RegistryAccess, 0, len(want))
	for _, acc := range want {
		if acc.Catalog {
			// The catalog lists what its caller may read, and nothing to
			// one who may read nothing.
			out = append(out, acc)
			continue
		}
		route := routes[acc.Repo]
		if route == nil || route.repo.Format != config.FormatOCI {
			continue
		}
		read, writes := acc.Name, ""
		switch route.repo.Type {
		case config.TypeProxy:
			// Path patterns restrict no read of a proxy.
			read = ""
		case config.TypeGroup:
			if g := route.repo.Group; g != nil && g.WritableMember != "" && routes[g.WritableMember] != nil {
				writes = g.WritableMember
			}
		default:
			writes = acc.Repo
		}
		got := auth.RegistryAccess{Repo: acc.Repo, Name: acc.Name}
		got.Pull = acc.Pull && authn.Authorize(id, acc.Repo, auth.ActionRead, read) == nil
		if writes != "" {
			got.Push = acc.Push && authn.Authorize(id, writes, auth.ActionWrite, acc.Name) == nil
			got.Delete = acc.Delete && authn.Authorize(id, writes, auth.ActionDelete, acc.Name) == nil
		}
		if !got.Empty() {
			out = append(out, got)
		}
	}
	return out
}

// tokenResponse is the body of the token endpoint, as the distribution
// token specification names its members. token and access_token are the
// same: older clients read the first, OAuth2 ones the second.
type tokenResponse struct {
	Token       string `json:"token"`
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	IssuedAt    string `json:"issued_at"`
}

// token serves GET /v2/token: a registry token for the scopes the request
// asks for, as far as its credentials, or none, allow them. A token
// without any scope is what `docker login` asks for, to learn whether the
// credentials are good: bad ones are 401 here, with a Basic challenge.
//
// Only GET is served. The OAuth2 form of the endpoint (POST with
// grant_type=password or refresh_token) is not: clients that try it first
// fall back to GET when it is answered 404, which is what the route below
// /v2/ answers a POST here. No refresh token is issued, so a client
// presents its credentials for every token.
func (q *ociRequest) token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	want, err := q.requestedScopes(r.URL.Query()["scope"])
	if err != nil {
		oci.WriteError(w, http.StatusBadRequest, oci.CodeUnsupported, "at most 32 scopes can be asked for at once")
		return
	}
	tok, err := q.o.s.authn.IssueRegistryToken(r, func(id auth.Identity) []auth.RegistryAccess { return q.granted(id, want) })
	var rl *auth.RateLimitedError
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		oci.WriteError(w, http.StatusTooManyRequests, oci.CodeTooManyRequests, rl.Message("too many failed authentication attempts; retry later"))
		return
	case errors.Is(err, auth.ErrInvalidToken):
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		oci.WriteError(w, http.StatusUnauthorized, oci.CodeUnauthorized, "invalid credentials")
		return
	case errors.Is(err, auth.ErrRegistryScopes):
		oci.WriteError(w, http.StatusBadRequest, oci.CodeUnsupported, "the scopes asked for do not fit one token: ask for fewer at once")
		return
	case err != nil:
		q.o.s.log.ErrorContext(r.Context(), "oci: registry token", "err", err)
		oci.WriteError(w, http.StatusInternalServerError, oci.CodeUnknown, "the token could not be issued")
		return
	}
	b, _ := json.Marshal(tokenResponse{Token: tok.Token, AccessToken: tok.Token, //nolint:gosec // The answer is the token.
		ExpiresIn: int(tok.ExpiresAt.Sub(tok.IssuedAt) / time.Second), IssuedAt: tok.IssuedAt.UTC().Format(time.RFC3339)})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(b, '\n'))
}
