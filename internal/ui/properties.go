package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// propertyPanel is the data of the template "properties": the custom
// properties (ADR 0098) of a version, or of a generic repository's file.
type propertyPanel struct {
	// ID is the panel's heading, and what a change returns to. Unit names
	// what has the properties, for the labels.
	ID, Unit string
	// Version is the version, "" for a file.
	Version string
	Rows    []propertyRow
	// Action is where the forms post to, "" for who may not change them.
	Action           string
	MaxKey, MaxValue int
}

// propertiesView is a panel with what its forms send for the CSRF check.
type propertiesView struct {
	Panel           *propertyPanel
	CSRFField, CSRF string
}

type propertyRow struct {
	Key, Value string
	// SearchURL finds the files with the same property.
	SearchURL string
}

// propertiesID is the heading of a version's panel, or with "" a file's.
func propertiesID(version string) string { return "properties-" + version }

// newPropertyPanel returns the panel of p; writable is whether the caller may
// change it.
func newPropertyPanel(repo, name, version string, p meta.Properties, writable bool) *propertyPanel {
	out := &propertyPanel{ID: propertiesID(version), Unit: name, Version: version,
		MaxKey: meta.MaxPropertyKeyBytes, MaxValue: meta.MaxPropertyValueBytes}
	if version != "" {
		out.Unit += " " + version
	}
	for _, k := range p.Keys() {
		out.Rows = append(out.Rows, propertyRow{k, p[k], AssetsPath + "?" + url.Values{"property": {k + "=" + p[k]}}.Encode()})
	}
	if writable {
		out.Action = hostedPath(repo, "packages", url.PathEscape(name), "properties")
	}
	return out
}

// canSetProperties reports whether id may change the properties of what
// repo holds: who may publish there, as with a client, and who has a role
// with the action annotate (ADR 0139).
func (h *Handler) canSetProperties(id session.Identity, repo config.Repository) bool {
	return (repo.Hosted == nil || repo.Hosted.Deployment != config.DeployReadOnly) && h.svc.Can(id, api.ActionAnnotate, repo.Name)
}

// changeProperties sets the property of the form's key and value, or
// removes that of its remove, of the form's version or of a generic file.
func (h *Handler) changeProperties(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	repo, name, version := r.PathValue("repo"), r.PathValue("name"), r.PostForm.Get("version")
	var c meta.PropertyChange
	if k := r.PostForm.Get("remove"); k != "" {
		c.Remove = []string{k}
	} else {
		// Spaces around what is typed or pasted are not meant.
		c.Set = meta.Properties{strings.TrimSpace(r.PostForm.Get("key")): strings.TrimSpace(r.PostForm.Get("value"))}
	}
	_, err := h.svc.ChangeHostedProperties(r.Context(), id, audit.ClientIP(r, h.cfg.Server.TrustedProxyPrefixes()), repo, name, version, c)
	refused := func(status int, why string) {
		h.render(w, r, status, "message.html", view{Title: "Not changed", ID: id, Page: message{Title: "Not changed",
			Message: why, Back: packagePath(repo, name), BackText: "Back to " + name}})
	}
	switch {
	case errors.Is(err, meta.ErrInvalid):
		refused(http.StatusBadRequest, "The properties were not changed: "+strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": ")+".")
		return
	case errors.Is(err, admin.ErrContentReadOnly):
		refused(http.StatusConflict, repo+" is read-only (hosted.deployment: "+config.DeployReadOnly+"): its properties cannot be changed.")
		return
	case err != nil:
		h.contentFail(w, r, id, err, strings.TrimSpace(name+" "+version)+" is not in "+repo+". It may have been deleted.")
		return
	}
	http.Redirect(w, r, packagePath(repo, name)+"?done=properties-changed#"+url.PathEscape(propertiesID(version)), http.StatusSeeOther) //nolint:gosec // A path under /ui/hosted/ with escaped segments: never another host.
}
