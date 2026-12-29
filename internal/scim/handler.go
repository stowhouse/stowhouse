// Package scim serves SCIM 2.0 (RFC 7643 and 7644) to identity providers'
// provisioning clients, at config.SCIMPath: Users and Groups with their
// discovery documents (ADR 0141). It speaks the protocol; what a client
// may do, and every write with its audit event, is internal/admin's.
//
// A request is authenticated by a token whose only scope is scim and that
// a scim.clients entry names. The client then sees the users of its
// identity provider that were provisioned, and the groups it made.
package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

const (
	// maxBodyBytes bounds a request body: a group of meta.MaxSCIMMembers
	// members fits.
	maxBodyBytes = 1 << 20
	// defaultCount and maxCount are the page size of a list without a
	// count parameter and the largest one (filter.maxResults).
	defaultCount = 100
	maxCount     = 200
)

// Service is what the handler asks of internal/admin; *admin.Service is
// one.
type Service interface {
	SCIMGetUser(ctx context.Context, c config.SCIMClient, id int64) (meta.ProvisionedUser, error)
	SCIMListUsers(ctx context.Context, c config.SCIMClient, f meta.SCIMUserFilter) ([]meta.ProvisionedUser, int, error)
	SCIMCreateUser(ctx context.Context, c config.SCIMClient, spec admin.SCIMUserSpec) (meta.ProvisionedUser, error)
	SCIMUpdateUser(ctx context.Context, c config.SCIMClient, id int64, spec admin.SCIMUserSpec) (meta.ProvisionedUser, error)
	SCIMDeleteUser(ctx context.Context, c config.SCIMClient, id int64) error
	SCIMGetGroup(ctx context.Context, c config.SCIMClient, id int64) (meta.UserGroup, error)
	SCIMListGroups(ctx context.Context, c config.SCIMClient, f meta.SCIMGroupFilter) ([]meta.UserGroup, int, error)
	SCIMGroupMembers(ctx context.Context, c config.SCIMClient, id int64) ([]int64, error)
	SCIMCreateGroup(ctx context.Context, c config.SCIMClient, spec admin.SCIMGroupSpec, members []int64) (meta.UserGroup, error)
	SCIMUpdateGroup(ctx context.Context, c config.SCIMClient, id int64, spec *admin.SCIMGroupSpec, members *admin.SCIMMembers) (meta.UserGroup, error)
	SCIMDeleteGroup(ctx context.Context, c config.SCIMClient, id int64) error
}

// Options configure a Handler.
type Options struct {
	Config  *config.Config
	Service Service
	// Auth authenticates every request, with the failure budget and the
	// request limits of every other endpoint that takes a token.
	Auth *auth.Authenticator
	// Note, when set, is told the principal of each authenticated request,
	// for the access log.
	Note func(r *http.Request, principal string)
	// TrustedProxies are the peers whose forwarding headers are believed.
	TrustedProxies []netip.Prefix
	Metrics        *Metrics
	// Logger receives one line per refused or failed request. Nil discards.
	Logger *slog.Logger
}

// Handler serves the SCIM endpoint.
type Handler struct {
	o    Options
	base string
}

// NewHandler returns a Handler.
func NewHandler(o Options) *Handler {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Handler{o: o, base: strings.TrimRight(o.Config.Server.BaseURL, "/") + config.SCIMPath}
}

// call is one request, once it is authenticated.
type call struct {
	h      *Handler
	w      http.ResponseWriter
	r      *http.Request
	client config.SCIMClient
}

// Mount registers the routes through mount (pattern, handler). Everything
// else under config.SCIMPath, /Bulk, /Me and /.search among it, is
// answered 404 in the protocol's shape, and so is a method a resource does
// not have.
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	route := func(pattern, resource, operation string, fn func(c *call) int) {
		mount(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			client, status := h.serve(w, r, fn)
			h.o.Metrics.request(client, resource, operation, status)
		}))
	}
	p := config.SCIMPath
	route("GET "+p+"/ServiceProviderConfig", "discovery", "get", (*call).serviceProviderConfig)
	route("GET "+p+"/ResourceTypes", "discovery", "list", (*call).resourceTypes)
	route("GET "+p+"/ResourceTypes/{id}", "discovery", "get", (*call).resourceType)
	route("GET "+p+"/Schemas", "discovery", "list", (*call).schemas)
	route("GET "+p+"/Schemas/{id}", "discovery", "get", (*call).schema)
	route("GET "+p+"/Users", resourceUsers, "list", (*call).listUsers)
	route("POST "+p+"/Users", resourceUsers, "create", (*call).createUser)
	route("GET "+p+"/Users/{id}", resourceUsers, "get", (*call).getUser)
	route("PUT "+p+"/Users/{id}", resourceUsers, "replace", (*call).replaceUser)
	route("PATCH "+p+"/Users/{id}", resourceUsers, "patch", (*call).patchUser)
	route("DELETE "+p+"/Users/{id}", resourceUsers, "delete", (*call).deleteUser)
	route("GET "+p+"/Groups", resourceGroups, "list", (*call).listGroups)
	route("POST "+p+"/Groups", resourceGroups, "create", (*call).createGroup)
	route("GET "+p+"/Groups/{id}", resourceGroups, "get", (*call).getGroup)
	route("PUT "+p+"/Groups/{id}", resourceGroups, "replace", (*call).replaceGroup)
	route("PATCH "+p+"/Groups/{id}", resourceGroups, "patch", (*call).patchGroup)
	route("DELETE "+p+"/Groups/{id}", resourceGroups, "delete", (*call).deleteGroup)
	route(p+"/", "other", "other", func(c *call) int {
		return c.fail(http.StatusNotFound, "", "there is no such SCIM endpoint, or it does not take this method; bulk operations, /Me and /.search are not supported")
	})
}

// serve authenticates r and runs fn. It returns the client's name, "" for
// a request that named none, and the status answered.
func (h *Handler) serve(w http.ResponseWriter, r *http.Request, fn func(c *call) int) (string, int) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	session.LimitBodyTime(w, r)
	c := &call{h: h, w: w, r: r}
	id, err := h.o.Auth.Authenticate(r)
	var rl *auth.RateLimitedError
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		return "", c.fail(http.StatusTooManyRequests, "", rl.Message("too many failed attempts; retry later"))
	case err != nil:
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+auth.Realm+`"`)
		return "", c.fail(http.StatusUnauthorized, "", "send the provisioning client's token as a bearer token")
	}
	if h.o.Note != nil {
		h.o.Note(r, id.Name())
	}
	client, known := h.o.Config.SCIMClientForToken(id.Name())
	if !id.ProvisionsOnly() || !known {
		// One answer for a token of the wrong kind and one no client names,
		// so that neither tells which token names are clients'.
		h.o.Auth.ObserveForbidden()
		h.o.Logger.LogAttrs(r.Context(), slog.LevelWarn, "scim: refused; the token is not a provisioning client's",
			slog.String("principal", id.Name()), slog.String("client_ip", audit.ClientIP(r, h.o.TrustedProxies)),
			slog.Bool("scim_scope_only", id.ProvisionsOnly()), slog.Bool("named_by_a_client", known))
		return "", c.fail(http.StatusForbidden, "", fmt.Sprintf("this token is not a provisioning client's: its only scope must be %q, and an entry of scim.clients must name it", config.ScopeSCIM))
	}
	c.client = client
	return client.Name, fn(c)
}

// errorBody is the Error message of RFC 7644, section 3.12.
type errorBody struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail"`
}

func (c *call) write(status int, v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"schemas":["`+messageError+`"],"status":"500","detail":"internal error"}`)
	}
	c.w.Header().Set("Content-Type", contentType)
	c.w.Header().Set("Cache-Control", "no-store")
	c.w.WriteHeader(status)
	_, _ = c.w.Write(b)
	return status
}

func (c *call) fail(status int, scimType, detail string) int {
	return c.write(status, errorBody{Schemas: []string{messageError}, Status: strconv.Itoa(status), ScimType: scimType, Detail: detail})
}

// failErr answers with the error of a Service method or of reading a
// request.
func (c *call) failErr(err error) int {
	var (
		fe *config.FieldError
		iv *invalidValue
		pe *patchError
	)
	switch {
	case errors.As(err, &pe):
		return c.fail(http.StatusBadRequest, pe.scimType, pe.msg)
	case errors.As(err, &iv):
		return c.fail(http.StatusBadRequest, "invalidValue", iv.Error())
	case errors.Is(err, errFilter):
		return c.fail(http.StatusBadRequest, "invalidFilter", err.Error())
	case errors.Is(err, admin.ErrSCIMImmutable):
		return c.fail(http.StatusBadRequest, "mutability", fmt.Sprintf("%s identifies the user at sign-in and cannot change; delete the user and create another", c.client.SubjectAttribute))
	case errors.As(err, &fe):
		return c.fail(http.StatusBadRequest, "invalidValue", fieldErrors(err))
	case errors.Is(err, admin.ErrSCIMConflict):
		return c.fail(http.StatusConflict, "uniqueness", "a resource with that userName, displayName or externalId exists already")
	case errors.Is(err, admin.ErrUserNotFound), errors.Is(err, admin.ErrUserGroupNotFound):
		return c.fail(http.StatusNotFound, "", "resource not found")
	case errors.Is(err, admin.ErrLastAdmin):
		return c.fail(http.StatusConflict, "", admin.ErrLastAdmin.Error())
	case errors.Is(err, admin.ErrSCIMDisabled):
		return c.fail(http.StatusServiceUnavailable, "", "provisioning is not available")
	}
	c.h.o.Logger.LogAttrs(c.r.Context(), slog.LevelError, "scim: request failed", slog.String("method", c.r.Method),
		slog.String("path", c.r.URL.Path), slog.String("client", c.client.Name), slog.String("error", err.Error()))
	return c.fail(http.StatusInternalServerError, "", "internal error; the server log has the details")
}

// fieldErrors lists the *config.FieldErrors joined in err.
func fieldErrors(err error) string {
	var out []string
	var walk func(error)
	walk = func(err error) {
		switch e := err.(type) { //nolint:errorlint // Walking the join itself.
		case *config.FieldError:
			out = append(out, e.Path+": "+e.Msg)
		case interface{ Unwrap() []error }:
			for _, x := range e.Unwrap() {
				walk(x)
			}
		}
	}
	walk(err)
	if len(out) == 0 {
		return err.Error()
	}
	return strings.Join(out, "; ")
}

// body reads the request's JSON object, and returns its bytes too. It
// answers and reports false for a body that is none.
func (c *call) body() (object, []byte, bool) {
	if mt, _, err := mime.ParseMediaType(c.r.Header.Get("Content-Type")); err != nil || mt != contentType && mt != "application/json" {
		c.fail(http.StatusUnsupportedMediaType, "", "the body must be application/scim+json or application/json")
		return nil, nil, false
	}
	b, err := io.ReadAll(http.MaxBytesReader(c.w, c.r.Body, maxBodyBytes))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			c.fail(http.StatusRequestEntityTooLarge, "", fmt.Sprintf("the body is larger than %d MiB", maxBodyBytes>>20))
		} else {
			c.fail(http.StatusBadRequest, "invalidSyntax", "the body could not be read")
		}
		return nil, nil, false
	}
	var doc object
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&doc); err != nil || doc == nil || dec.More() {
		c.fail(http.StatusBadRequest, "invalidSyntax", "the body must be one JSON object")
		return nil, nil, false
	}
	return doc, b, true
}

// id returns the resource ID in the path; ok is false for one this server
// never gave, which is then answered 404.
func (c *call) id() (int64, bool) {
	id, ok := parseID(c.r.PathValue("id"))
	if !ok {
		c.fail(http.StatusNotFound, "", "resource not found")
	}
	return id, ok
}

// page is the paging and projection of a list request.
type page struct {
	start, count         int
	attributes, excluded []string
	filter               Filter
}

// query reads the query parameters of a read: startIndex and count (RFC
// 7644, section 3.4.2.4: a startIndex below 1 is 1, a negative count is
// 0), filter, attributes and excludedAttributes. sortBy and sortOrder are
// ignored, as the RFC allows a provider that does not sort.
func (c *call) query() (page, bool) {
	q := c.r.URL.Query()
	p := page{start: 1, count: defaultCount}
	for name, dst := range map[string]*int{"startIndex": &p.start, "count": &p.count} {
		if s := q.Get(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil {
				c.fail(http.StatusBadRequest, "invalidValue", name+" must be a number")
				return p, false
			}
			*dst = n
		}
	}
	p.start, p.count = max(p.start, 1), min(max(p.count, 0), maxCount)
	list := func(name string) []string {
		var out []string
		for a := range strings.SplitSeq(q.Get(name), ",") {
			if a = strings.TrimSpace(a); a != "" {
				out = append(out, a)
			}
		}
		return out
	}
	p.attributes, p.excluded = list("attributes"), list("excludedAttributes")
	if s := q.Get("filter"); s != "" {
		f, err := ParseFilter(s)
		if err != nil {
			c.failErr(err)
			return p, false
		}
		p.filter = f
	}
	return p, true
}

func (c *call) list(p page, total int, resources []object) int {
	out := make([]any, len(resources))
	for i, r := range resources {
		out[i] = project(r, p.attributes, p.excluded)
	}
	return c.write(http.StatusOK, object{"schemas": []string{messageList}, "totalResults": total, "startIndex": p.start,
		"itemsPerPage": len(out), "Resources": out})
}

// unsupportedFilter answers a filter that parses and that this server does
// not evaluate.
func (c *call) unsupportedFilter(attrs string) int {
	return c.fail(http.StatusBadRequest, "invalidFilter", "this server evaluates only filters that compare "+attrs+
		" with eq, alone or joined by and")
}

// stringValue is the string a filter compares with, for an attribute that
// is one.
func stringValue(c *Compare) (string, bool) {
	s, ok := c.Value.(string)
	return s, ok && s != ""
}

func (c *call) listUsers() int {
	p, ok := c.query()
	if !ok {
		return http.StatusBadRequest
	}
	f := meta.SCIMUserFilter{Offset: p.start - 1, Limit: p.count}
	none := false
	if p.filter != nil {
		const supported = "userName, externalId or id"
		eqs, ok := equalities(p.filter)
		if !ok {
			return c.unsupportedFilter(supported)
		}
		var id int64
		for _, e := range eqs {
			v, isString := stringValue(e)
			switch {
			case e.Path.URI != "" && !strings.EqualFold(e.Path.URI, schemaUser):
				return c.unsupportedFilter(supported)
			case !isString:
				none = true // Compared with "" or with no string: nobody.
			case e.Path.Is("userName", ""):
				none = none || f.UserName != "" && !strings.EqualFold(f.UserName, v)
				f.UserName = v
			case e.Path.Is("externalId", ""):
				none = none || f.ExternalID != "" && f.ExternalID != v
				f.ExternalID = v
			case e.Path.Is("id", ""):
				n, valid := parseID(v)
				none = none || !valid || id != 0 && id != n
				id = n
			default:
				return c.unsupportedFilter(supported)
			}
		}
		if id != 0 && !none {
			u, err := c.h.o.Service.SCIMGetUser(c.r.Context(), c.client, id)
			switch {
			case errors.Is(err, admin.ErrUserNotFound):
				none = true
			case err != nil:
				return c.failErr(err)
			case f.UserName != "" && !strings.EqualFold(f.UserName, u.SCIM.UserName), f.ExternalID != "" && f.ExternalID != u.SCIM.ExternalID:
				none = true
			default:
				if p.start > 1 || p.count == 0 {
					return c.list(p, 1, nil)
				}
				return c.list(p, 1, []object{userResource(u, c.h.base)})
			}
		}
	}
	if none {
		return c.list(p, 0, nil)
	}
	us, total, err := c.h.o.Service.SCIMListUsers(c.r.Context(), c.client, f)
	if err != nil {
		return c.failErr(err)
	}
	out := make([]object, len(us))
	for i, u := range us {
		out[i] = userResource(u, c.h.base)
	}
	return c.list(p, total, out)
}

func (c *call) getUser() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	p, ok := c.query()
	if !ok {
		return http.StatusBadRequest
	}
	u, err := c.h.o.Service.SCIMGetUser(c.r.Context(), c.client, id)
	if err != nil {
		return c.failErr(err)
	}
	return c.write(http.StatusOK, project(userResource(u, c.h.base), p.attributes, p.excluded))
}

func (c *call) createUser() int {
	doc, _, ok := c.body()
	if !ok {
		return http.StatusBadRequest
	}
	spec, err := userSpec(doc)
	if err != nil {
		return c.failErr(err)
	}
	u, err := c.h.o.Service.SCIMCreateUser(c.r.Context(), c.client, spec)
	if err != nil {
		return c.failErr(err)
	}
	res := userResource(u, c.h.base)
	c.w.Header().Set("Location", c.h.base+"/Users/"+strconv.FormatInt(u.User.ID, 10))
	return c.write(http.StatusCreated, res)
}

func (c *call) replaceUser() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	doc, _, ok := c.body()
	if !ok {
		return http.StatusBadRequest
	}
	spec, err := userSpec(doc)
	if err != nil {
		return c.failErr(err)
	}
	u, err := c.h.o.Service.SCIMUpdateUser(c.r.Context(), c.client, id, spec)
	if err != nil {
		return c.failErr(err)
	}
	return c.write(http.StatusOK, userResource(u, c.h.base))
}

func (c *call) patchUser() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	doc, raw, ok := c.body()
	if !ok {
		return http.StatusBadRequest
	}
	ops, err := parsePatch(doc, raw)
	if err != nil {
		return c.failErr(err)
	}
	cur, err := c.h.o.Service.SCIMGetUser(c.r.Context(), c.client, id)
	if err != nil {
		return c.failErr(err)
	}
	// The operations are applied to the resource as a client reads it, and
	// what comes of it is read as a PUT of it would be.
	res, err := roundTrip(userResource(cur, c.h.base))
	if err != nil {
		return c.failErr(err)
	}
	if err := patchUser(res, ops); err != nil {
		return c.failErr(err)
	}
	spec, err := userSpec(res)
	if err != nil {
		return c.failErr(err)
	}
	u, err := c.h.o.Service.SCIMUpdateUser(c.r.Context(), c.client, id, spec)
	if err != nil {
		return c.failErr(err)
	}
	return c.write(http.StatusOK, userResource(u, c.h.base))
}

// roundTrip returns res as a client's JSON of it decodes: lists as []any,
// objects as object.
func roundTrip(res object) (object, error) {
	b, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	var out object
	return out, json.Unmarshal(b, &out)
}

func (c *call) deleteUser() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	if err := c.h.o.Service.SCIMDeleteUser(c.r.Context(), c.client, id); err != nil {
		return c.failErr(err)
	}
	c.w.Header().Set("Cache-Control", "no-store")
	c.w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}

// group answers with the Group resource of g, with its members unless the
// request leaves them out.
func (c *call) group(status int, g meta.UserGroup, p page) int {
	res, err := c.groupResource(g, p)
	if err != nil {
		return c.failErr(err)
	}
	return c.write(status, res)
}

func (c *call) groupResource(g meta.UserGroup, p page) (object, error) {
	var members []int64
	if wanted := project(object{"members": true}, p.attributes, p.excluded); len(wanted) > 0 {
		var err error
		if members, err = c.h.o.Service.SCIMGroupMembers(c.r.Context(), c.client, g.ID); err != nil {
			return nil, err
		}
	}
	return project(groupResource(g, members, c.h.base), p.attributes, p.excluded), nil
}

func (c *call) listGroups() int {
	p, ok := c.query()
	if !ok {
		return http.StatusBadRequest
	}
	f := meta.SCIMGroupFilter{Offset: p.start - 1, Limit: p.count}
	none := false
	if p.filter != nil {
		const supported = "displayName, externalId, id or members.value"
		eqs, ok := equalities(p.filter)
		if !ok {
			return c.unsupportedFilter(supported)
		}
		var id int64
		for _, e := range eqs {
			v, isString := stringValue(e)
			switch {
			case e.Path.URI != "" && !strings.EqualFold(e.Path.URI, schemaGroup):
				return c.unsupportedFilter(supported)
			case !isString:
				none = true
			case e.Path.Is("displayName", ""):
				none = none || f.Name != "" && f.Name != v
				f.Name = v
			case e.Path.Is("externalId", ""):
				none = none || f.ExternalID != "" && f.ExternalID != v
				f.ExternalID = v
			case e.Path.Is("members", "value"), e.Path.Is("members", ""):
				n, valid := parseID(v)
				none = none || !valid || f.MemberUserID != 0 && f.MemberUserID != n
				f.MemberUserID = n
			case e.Path.Is("id", ""):
				n, valid := parseID(v)
				none = none || !valid || id != 0 && id != n
				id = n
			default:
				return c.unsupportedFilter(supported)
			}
		}
		if id != 0 && !none {
			// By ID: the one group, if the other comparisons hold for it.
			g, err := c.h.o.Service.SCIMGetGroup(c.r.Context(), c.client, id)
			switch {
			case errors.Is(err, admin.ErrUserGroupNotFound):
				none = true
			case err != nil:
				return c.failErr(err)
			case f.Name != "" && f.Name != g.Name, f.ExternalID != "" && f.ExternalID != g.ExternalID:
				none = true
			default:
				f.Name = g.Name // Names are unique: the same group, with the member filter applied.
			}
		}
	}
	if none {
		return c.list(p, 0, nil)
	}
	gs, total, err := c.h.o.Service.SCIMListGroups(c.r.Context(), c.client, f)
	if err != nil {
		return c.failErr(err)
	}
	out := make([]object, len(gs))
	for i, g := range gs {
		// Projected again by list, which changes nothing.
		if out[i], err = c.groupResource(g, p); err != nil {
			return c.failErr(err)
		}
	}
	return c.list(p, total, out)
}

func (c *call) getGroup() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	p, ok := c.query()
	if !ok {
		return http.StatusBadRequest
	}
	g, err := c.h.o.Service.SCIMGetGroup(c.r.Context(), c.client, id)
	if err != nil {
		return c.failErr(err)
	}
	return c.group(http.StatusOK, g, p)
}

func (c *call) createGroup() int {
	doc, _, ok := c.body()
	if !ok {
		return http.StatusBadRequest
	}
	spec, members, err := groupSpec(doc)
	if err != nil {
		return c.failErr(err)
	}
	g, err := c.h.o.Service.SCIMCreateGroup(c.r.Context(), c.client, spec, members)
	if err != nil {
		return c.failErr(err)
	}
	c.w.Header().Set("Location", c.h.base+"/Groups/"+strconv.FormatInt(g.ID, 10))
	return c.group(http.StatusCreated, g, page{})
}

func (c *call) replaceGroup() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	doc, _, ok := c.body()
	if !ok {
		return http.StatusBadRequest
	}
	spec, members, err := groupSpec(doc)
	if err != nil {
		return c.failErr(err)
	}
	g, err := c.h.o.Service.SCIMUpdateGroup(c.r.Context(), c.client, id, &spec, &admin.SCIMMembers{Replace: true, Add: members})
	if err != nil {
		return c.failErr(err)
	}
	return c.group(http.StatusOK, g, page{})
}

func (c *call) patchGroup() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	p, ok := c.query()
	if !ok {
		return http.StatusBadRequest
	}
	doc, raw, ok := c.body()
	if !ok {
		return http.StatusBadRequest
	}
	ops, err := parsePatch(doc, raw)
	if err != nil {
		return c.failErr(err)
	}
	cur, err := c.h.o.Service.SCIMGetGroup(c.r.Context(), c.client, id)
	if err != nil {
		return c.failErr(err)
	}
	patch, err := patchGroup(cur, ops)
	if err != nil {
		return c.failErr(err)
	}
	g, err := c.h.o.Service.SCIMUpdateGroup(c.r.Context(), c.client, id, &patch.spec, patch.members)
	if err != nil {
		return c.failErr(err)
	}
	if len(p.attributes) == 0 {
		// 204, which RFC 7644 (section 3.5.2) allows and both Okta and
		// Entra ID take: a client that adds one member to a large group is
		// not sent every member back. One that asks for attributes gets
		// them.
		c.w.Header().Set("Cache-Control", "no-store")
		c.w.WriteHeader(http.StatusNoContent)
		return http.StatusNoContent
	}
	return c.group(http.StatusOK, g, p)
}

func (c *call) deleteGroup() int {
	id, ok := c.id()
	if !ok {
		return http.StatusNotFound
	}
	if err := c.h.o.Service.SCIMDeleteGroup(c.r.Context(), c.client, id); err != nil {
		return c.failErr(err)
	}
	c.w.Header().Set("Cache-Control", "no-store")
	c.w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}
