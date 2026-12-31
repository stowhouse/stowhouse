package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The JSON editor is the second mode of the new and edit pages: one
// textarea holding the whole repository specification in the stored JSON
// form (config.MarshalRepositoryJSON), for the settings the form does not
// show, such as a go repository's checksum database. It goes through the
// same Service calls, CSRF check and version precondition as the form, and
// ParseRepositoryJSON refuses unknown fields, so a typo is an error rather
// than a silently dropped setting.

// specField is the form field the JSON travels in.
const specField = "spec"

// jsonPage is the data of json.html.
type jsonPage struct {
	// Edit is set for an edit, which carries Version and keeps Repo's name
	// and format.
	Edit    bool
	Repo    admin.Repository
	Action  string
	Version string
	// FormLink is the same page in form mode.
	FormLink string
	// Spec is the JSON shown: the stored specification, or the text as the
	// admin submitted it.
	Spec string
	// Errors are the problems with the submitted text, each prefixed by
	// the field path it concerns.
	Errors []string
	// Noun is what a new page creates: "remote", "hosted repository" or
	// "group".
	Noun string
	// Query is the validated "?type=...&format=..." a hosted or group
	// page was opened with, kept on the form's action so that a refused
	// submission still links back to that type's form; "" for a remote.
	Query string
	// Conflict is set when the repository changed since the page was
	// rendered.
	Conflict bool
	// Group is whether the page is for a group; jsonView sets it.
	Group bool
}

// jsonView builds the JSON editor page.
func jsonView(id session.Identity, p jsonPage) view {
	if p.Noun == "" {
		p.Noun = "remote"
	}
	p.Group = p.Noun == "group" || p.Edit && p.Repo.Config.Type == config.TypeGroup
	title := "New " + p.Noun + " (JSON)"
	if p.Edit {
		title = "Edit " + p.Repo.Name + " (JSON)"
		p.Action = repoPath(p.Repo.Name, "edit", "json")
		p.FormLink = repoPath(p.Repo.Name, "edit")
	} else {
		p.Action = NewRemoteJSONPath + p.Query
	}
	return view{Title: title, Nav: "repositories", ID: id, Page: p}
}

// indentJSON returns b indented for editing, or b as it is if it is not
// JSON.
func indentJSON(b []byte) string {
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return string(b)
	}
	return out.String()
}

func (h *Handler) newJSON(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.forbidden(w, r, id) {
		return
	}
	if !h.cfg.RuntimeRepositories.Enabled {
		h.fail(w, r, id, admin.ErrDisabled)
		return
	}
	// The starting text is a blank remote of the chosen format with every
	// upstream default spelled out, so the admin sees the field names.
	start := config.Repository{Format: config.FormatNPM, Type: config.TypeProxy, Upstream: config.DefaultUpstream(), Policy: []string{}}
	if want := r.URL.Query().Get("format"); want != "" {
		for _, o := range formats {
			if o.Value == want {
				start.Format, start.Upstream.URL = o.Value, o.Default
			}
		}
	}
	p := jsonPage{FormLink: NewRemotePath + "?format=" + start.Format}
	// The hosted and group forms link here with their type, for a
	// starting text of that type.
	if typ, format := typedQuery(r.URL.Query()); typ != "" {
		typedJSONPage(&p, typ, format)
		start = config.Repository{Format: format, Type: typ, Policy: []string{}}
		if typ == config.TypeHosted {
			hosted := config.DefaultHosted()
			if format == config.FormatOCI {
				hosted.MaxUploadBytes = config.DefaultOCIMaxUploadBytes
			}
			start.Hosted = &hosted
		} else {
			start.Policy, start.Group = nil, &config.Group{Members: []string{}}
		}
		// The key's name is left to fill in: it is refused as it stands.
		switch format {
		case config.FormatApt:
			a := config.DefaultApt()
			a.Distributions, a.SigningKey = []string{"stable"}, "KEY"
			start.Apt = &a
		case config.FormatRPM:
			s := config.DefaultRPM()
			s.SigningKey = "KEY"
			start.RPM = &s
		case config.FormatAPK:
			s := config.DefaultAPK()
			s.SigningKey = "KEY"
			start.APK = &s
		case config.FormatHex:
			start.Hex = &config.HexSettings{SigningKey: "KEY"}
		}
	}
	b, err := config.MarshalRepositoryJSON(start)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p.Spec = indentJSON(b)
	h.render(w, r, http.StatusOK, "json.html", jsonView(id, p))
}

// typedQuery reads the type and format a hosted or group form's JSON link
// carries. Only a known pair is returned, so nothing from the query is
// used as it came; anything else is ("", ""), a remote.
func typedQuery(q url.Values) (typ, format string) {
	typ, format = q.Get("type"), q.Get("format")
	switch {
	case typ == config.TypeHosted && slices.Contains(hostedFormats, format),
		typ == config.TypeGroup && slices.Contains(groupFormats, format):
		return typ, format
	}
	return "", ""
}

// typedJSONPage makes p the JSON page of a new hosted or group repository
// of format: its heading, the form it links back to, and the query its
// action keeps.
func typedJSONPage(p *jsonPage, typ, format string) {
	p.Noun, p.FormLink = "hosted repository", NewHostedPath+"?format="+format
	if typ == config.TypeGroup {
		p.Noun, p.FormLink = "group", NewGroupPath+"?format="+format
	}
	p.Query = "?" + url.Values{"type": {typ}, "format": {format}}.Encode()
}

func (h *Handler) createJSON(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.forbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	p := jsonPage{Spec: r.PostForm.Get(specField), FormLink: NewRemotePath}
	if typ, format := typedQuery(r.URL.Query()); typ != "" {
		typedJSONPage(&p, typ, format)
	}
	spec, err := config.ParseRepositoryJSON([]byte(p.Spec))
	if err == nil {
		var repo admin.Repository
		if repo, err = h.svc.CreateRepository(r.Context(), id, spec); err == nil {
			http.Redirect(w, r, repoPath(repo.Name)+"?done=created", http.StatusSeeOther)
			return
		}
	}
	h.jsonFailed(w, r, id, p, err)
}

func (h *Handler) editJSON(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, ok := h.runtimeRepository(w, r, id)
	if !ok {
		return
	}
	b, err := config.MarshalRepositoryJSON(repo.Config)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	h.render(w, r, http.StatusOK, "json.html", jsonView(id, jsonPage{Edit: true, Repo: repo,
		Version: strconv.FormatInt(repo.Version, 10), Spec: indentJSON(b)}))
}

func (h *Handler) updateJSON(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, ok := h.runtimeRepository(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	p := jsonPage{Edit: true, Repo: repo, Version: r.PostForm.Get("version"), Spec: r.PostForm.Get(specField)}
	spec, err := config.ParseRepositoryJSON([]byte(p.Spec))
	if err == nil {
		err = fixedIdentity(repo, spec)
	}
	if err == nil {
		_, err = h.svc.UpdateRepository(r.Context(), id, repo.Name, formVersion(r.PostForm), spec)
	}
	if err != nil {
		h.jsonFailed(w, r, id, p, err)
		return
	}
	http.Redirect(w, r, repoPath(repo.Name)+"?done=updated", http.StatusSeeOther)
}

// fixedIdentity refuses an edit that changes the repository's name or
// format, the form's rule: either is a new remote, not an edit. An omitted
// name means the repository's own, as in the API.
func fixedIdentity(repo admin.Repository, spec config.Repository) error {
	var errs []error
	if spec.Name != "" && spec.Name != repo.Name {
		errs = append(errs, &config.FieldError{Path: "name", Msg: fmt.Sprintf("cannot change from %q; create a new remote instead", repo.Name)})
	}
	if spec.Format != repo.Config.Format {
		errs = append(errs, &config.FieldError{Path: "format", Msg: fmt.Sprintf("cannot change from %q; create a new remote instead", repo.Config.Format)})
	}
	return errors.Join(errs...)
}

// jsonFailed shows the editor again after a refused write, with the text
// as submitted: every validation problem above it, a lost version race as
// a conflict. An error that is not about the request gets the error page.
func (h *Handler) jsonFailed(w http.ResponseWriter, r *http.Request, id session.Identity, p jsonPage, err error) {
	status := api.Status(err).Status
	if notAboutRequest(status) {
		h.fail(w, r, id, err)
		return
	}
	p.Conflict, p.Errors = refusedWrite(err)
	h.render(w, r, status, "json.html", jsonView(id, p))
}

// notAboutRequest reports whether a refused write's status gets the error
// page: nothing in the form could be changed to make it succeed.
func notAboutRequest(status int) bool {
	return status == http.StatusInternalServerError || status == http.StatusForbidden || status == http.StatusNotFound
}

// refusedWrite is what a page that shows a refused write again says above
// it: that it lost a version race, or else every problem it has.
func refusedWrite(err error) (conflict bool, problems []string) {
	if errors.Is(err, api.ErrStale) || errors.Is(err, api.ErrPreconditionRequired) {
		return true, nil
	}
	for _, fe := range api.FieldErrors(err) {
		problems = append(problems, fe.Path+": "+fe.Msg)
	}
	if len(problems) == 0 {
		problems = []string{api.Status(err).Message}
	}
	return false, problems
}
