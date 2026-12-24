package composer

// Composer audit, and an update that is not to install a version with a
// known vulnerability, send the names of a project's packages and get their
// security advisories:
//
//	POST api/security-advisories/  packages[0]=vendor/package&...
//	{"advisories": {"vendor/package": [{advisory}, ...]}}
//
// A proxy asks its upstream, at the URL that one's packages.json gives. A
// name that is internal (policy.Engine.InternalNames) or that the upstream
// patterns refuse is not sent, and how many were held back is said in the
// answer's "warning": an audit that skipped packages must not pass for a
// clean one. Composer 2.8 prints that member of a package's metadata and not
// of this answer, so it is logged too. A group asks each of its proxies and merges
// what they say. This is what npm audit does (ADR 0069).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const (
	// maxAuditBody bounds a request, maxAuditNames the names in it, and
	// maxAuditAnswer an upstream's answer.
	maxAuditBody   = 4 << 20
	maxAuditNames  = 50_000
	maxAuditAnswer = 32 << 20

	formType = "application/x-www-form-urlencoded"
)

// IsAudit reports whether r, whose escaped path below a repository's mount
// is rest, asks for security advisories: a POST that only reads, which the
// server's guard must decide as a read.
func IsAudit(r *http.Request, rest string) bool {
	return r.Method == http.MethodPost && parsePath(strings.TrimPrefix(rest, "/")).kind == kindAdvisories
}

// readAudit returns the names that r asks about, in lowercase, answering a
// bad request itself.
func readAudit(w http.ResponseWriter, r *http.Request) (map[string]bool, bool) {
	var form url.Values
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		form = r.URL.Query()
	case http.MethodPost:
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAuditBody))
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the request may have at most %d bytes", maxAuditBody))
			return nil, false
		}
		if err == nil {
			form, err = url.ParseQuery(string(b))
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "the body is not a form")
			return nil, false
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return nil, false
	}
	names := map[string]bool{}
	for k, vs := range form {
		// PHP writes a list as packages[0], packages[1], and so on.
		if !strings.HasPrefix(k, "packages[") || !strings.HasSuffix(k, "]") {
			continue
		}
		for _, v := range vs {
			names[strings.ToLower(v)] = true
		}
	}
	if len(names) == 0 {
		writeError(w, http.StatusBadRequest, "name the packages: packages[]=vendor/package")
		return nil, false
	}
	if len(names) > maxAuditNames {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("a request may ask about at most %d packages", maxAuditNames))
		return nil, false
	}
	return names, true
}

// advisories are security advisories by package name.
type advisories map[string][]json.RawMessage

// parseAdvisories reads an answer. PHP writes an empty object as a list.
func parseAdvisories(b []byte) (advisories, error) {
	var d struct {
		Advisories json.RawMessage `json:"advisories"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	out := advisories{}
	var none []struct{}
	if len(d.Advisories) == 0 || json.Unmarshal(d.Advisories, &none) == nil && len(none) == 0 {
		return out, nil
	}
	var byName map[string]json.RawMessage
	if err := json.Unmarshal(d.Advisories, &byName); err != nil {
		return nil, err
	}
	for name, raw := range byName {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			var keyed map[string]json.RawMessage
			if err := json.Unmarshal(raw, &keyed); err != nil {
				return nil, err
			}
			for _, k := range slices.Sorted(maps.Keys(keyed)) {
				list = append(list, keyed[k])
			}
		}
		if len(list) > 0 {
			out[strings.ToLower(name)] = list
		}
	}
	return out, nil
}

// merge adds b's advisories that a does not have, by their id.
func (a advisories) merge(b advisories) {
	for name, list := range b {
		seen := map[string]bool{}
		for _, x := range a[name] {
			seen[advisoryKey(x)] = true
		}
		for _, x := range list {
			if k := advisoryKey(x); !seen[k] {
				seen[k] = true
				a[name] = append(a[name], x)
			}
		}
	}
}

func advisoryKey(raw json.RawMessage) string {
	var a struct {
		ID string `json:"advisoryId"`
	}
	if json.Unmarshal(raw, &a) != nil || a.ID == "" {
		return string(raw)
	}
	return a.ID
}

func writeAdvisories(w http.ResponseWriter, r *http.Request, a advisories, warning string) {
	b, err := json.Marshal(struct {
		Advisories advisories `json:"advisories"`
		Warning    string     `json:"warning,omitempty"`
	}{a, warning})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, r, append(b, '\n'), func(http.Header) {})
}

// withheldWarning says that n packages were not audited. A client without
// credentials is not told: which names are internal is not theirs to learn
// (ADR 0070).
func withheldWarning(r *http.Request, n int) string {
	switch {
	case n == 0 || auth.IdentityFrom(r.Context()).IsAnonymous():
		return ""
	case n == 1:
		return "1 package was not audited: its name is internal or excluded in stowhouse, and was not sent to the upstream repository"
	}
	return fmt.Sprintf("%d packages were not audited: their names are internal or excluded in stowhouse, and were not sent to the upstream repository", n)
}

// serveAdvisories answers a request for advisories through the proxy.
func (h *Handler) serveAdvisories(w http.ResponseWriter, r *http.Request) {
	names, ok := readAudit(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	held, err := h.withhold(ctx, names)
	if err != nil {
		h.log.ErrorContext(ctx, "composer: audit refused: cannot tell which names are internal", "repo", h.repo, "err", err)
		writeError(w, http.StatusServiceUnavailable, "the audit was not sent: which names are internal cannot be read now")
		return
	}
	if len(held) > 0 {
		h.log.InfoContext(ctx, "composer: names held back from an audit", "repo", h.repo, "count", len(held))
	}
	found, err := h.askAdvisories(ctx, names)
	if errors.Is(err, upstream.ErrNotFound) && !errors.Is(err, upstream.ErrUnavailable) {
		writeError(w, http.StatusNotFound, "the upstream repository offers no security advisories")
		return
	}
	if err != nil {
		h.failed(w, r, coords("", ""), err)
		return
	}
	warning := ""
	if _, ok := auth.ReadAuthorizedBy(ctx, h.repo); ok {
		format.SetList(w.Header(), format.HeaderAuditWithheld, held)
	} else {
		warning = withheldWarning(r, len(held))
	}
	writeAdvisories(w, r, found, warning)
}

// askAdvisories asks the upstream for the advisories of names. What it
// answers about others is dropped.
func (h *Handler) askAdvisories(ctx context.Context, names map[string]bool) (advisories, error) {
	up, err := h.root(ctx)
	if err != nil {
		return nil, err
	}
	if up.advisories == nil || up.advisories.APIURL == "" {
		return nil, upstream.ErrNotFound
	}
	if len(names) == 0 {
		return advisories{}, nil
	}
	if err := h.checkHost(up.advisories.APIURL); err != nil {
		var he *hostError
		if errors.As(err, &he) {
			return nil, malformed("its security advisories are on %s, which is neither its own host nor in upstream.artifact_hosts", he.host)
		}
		return nil, err
	}
	b, err := h.deps.Upstream.PostForm(ctx, up.advisories.APIURL, url.Values{"packages[]": slices.Sorted(maps.Keys(names))}, maxAuditAnswer)
	if err != nil {
		return nil, err
	}
	found, err := parseAdvisories(b)
	if err != nil {
		return nil, malformed("its security advisories: %w", err)
	}
	maps.DeleteFunc(found, func(name string, _ []json.RawMessage) bool { return !names[name] })
	return found, nil
}

// serveAdvisories answers a request for advisories through the group: those
// of every proxy member that offers them.
func (h *GroupHandler) serveAdvisories(w http.ResponseWriter, r *http.Request) {
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	names, ok := readAudit(w, r)
	if !ok {
		return
	}
	var proxies []format.Member
	for _, m := range h.g.Members() {
		switch m.Type {
		case config.TypeProxy:
			proxies = append(proxies, m)
		case config.TypeHosted:
		default:
			// It may be a hosted one, whose names the proxies then do not
			// know to hold back.
			writeError(w, http.StatusServiceUnavailable, "member "+m.Name+" of the group is not available, so nothing was audited")
			return
		}
	}
	excluded := 0
	for name := range names {
		if h.g.Exclusive(name) {
			excluded++
			delete(names, name)
		}
	}
	if len(names) == 0 {
		writeAdvisories(w, r, advisories{}, withheldWarning(r, excluded))
		return
	}
	body := []byte(url.Values{"packages[]": slices.Sorted(maps.Keys(names))}.Encode())
	buf := h.g.Buffers()
	defer buf.Release()
	found, held, answered := advisories{}, map[string]int{}, 0
	for _, m := range proxies {
		resp := h.g.Post(r, buf, m, "/"+advisoriesPath, body, http.Header{"Accept": {"application/json"}, "Content-Type": {formType}})
		switch resp.Result() {
		case group.ResultMiss:
			continue // Its upstream has none.
		case group.ResultHit:
		default:
			h.g.Relay(w, r, resp)
			return
		}
		a, err := parseAdvisories(resp.Body)
		if err != nil {
			writeError(w, http.StatusBadGateway, "member "+m.Name+" answered advisories the group cannot read")
			return
		}
		answered++
		found.merge(a)
		for name := range format.List(resp.Header, format.HeaderAuditWithheld) {
			held[name]++
		}
	}
	if answered == 0 {
		writeError(w, http.StatusNotFound, "no member of this group offers security advisories; it takes a proxy whose upstream does")
		return
	}
	for _, n := range held {
		if n == answered {
			excluded++
		}
	}
	writeAdvisories(w, r, found, withheldWarning(r, excluded))
}
