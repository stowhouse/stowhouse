package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// A version page, /ui/{repositories|rules}/<name>/history/<id>, shows one
// change of a runtime repository or rule: what it stored, and the diff
// against the object's previous change. It works for an object that no
// longer exists, so that an admin can restore a deleted one from it: the
// Restore form posts the version the page saw (0 when the object does not
// exist) as the restore's If-Match, and a restore that lost a race shows
// the page again with the current state.

// diffRow is one line of a version page's diff, ready to show.
type diffRow struct {
	// Class is the line's CSS class; Mark its +, - or space.
	Class, Mark, Text string
}

// diffRows formats a change's diff lines.
func diffRows(lines []admin.DiffLine) []diffRow {
	out := make([]diffRow, 0, len(lines))
	for _, l := range lines {
		row := diffRow{Class: "diff-same", Mark: " ", Text: l.Text}
		switch l.Op {
		case admin.DiffAdded:
			row.Class, row.Mark = "diff-add", "+"
		case admin.DiffRemoved:
			row.Class, row.Mark = "diff-del", "-"
		}
		out = append(out, row)
	}
	return out
}

// kindView names a kind of runtime object for the pages.
type kindView struct {
	// Kind is meta.ChangeKindRepository or meta.ChangeKindRule; Label
	// says it in a sentence.
	Kind, Label string
	// ListPath and ListTitle are the list page the object belongs to;
	// Nav is its navigation entry.
	ListPath, ListTitle, Nav string
}

func kindOf(kind string) kindView {
	if kind == meta.ChangeKindRule {
		return kindView{Kind: kind, Label: "rule", ListPath: PoliciesPath, ListTitle: "Policies", Nav: "policies"}
	}
	return kindView{Kind: kind, Label: "repository", ListPath: RepositoriesPath, ListTitle: "Repositories", Nav: "repositories"}
}

// changePage is the data of change.html.
type changePage struct {
	kindView
	Name   string
	Detail admin.ChangeDetail
	Diff   []diffRow
	// ObjectPath is the object's page; PreviousPath the page of the
	// change before, and FromPath that of the change a restore wrote
	// back, or "".
	ObjectPath, PreviousPath, FromPath string
	// Exists is whether the object exists now, as a runtime object at
	// version Current.
	Exists  bool
	Current int64
	// FileOwned is set when the name now belongs to the configuration
	// file, which wins: there is nothing to restore over.
	FileOwned bool
	// Replicated is set when it is taken from another installation.
	Replicated bool
	// Restorable is whether a restore can be offered at all.
	Restorable    bool
	RestoreAction string
	// Errors are the problems of a refused restore; Conflict is set when
	// the object changed since the page was rendered.
	Errors   []string
	Conflict bool
}

// changeID reads the {id} path value: a positive change ID, or 0.
func changeID(r *http.Request) int64 {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n < 1 {
		return 0
	}
	return n
}

// noSuchVersion answers a version page of a change that does not exist.
func (h *Handler) noSuchVersion(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such version."})
}

// changeView reads change changeID of the object of kind named name and
// the object's current state. ok is false when it has answered already.
func (h *Handler) changeView(w http.ResponseWriter, r *http.Request, id session.Identity, kind, name string, changeID int64) (view, bool) {
	ctx := r.Context()
	if changeID == 0 {
		h.noSuchVersion(w, r, id)
		return view{}, false
	}
	d, err := h.svc.ChangeDetail(ctx, id, kind, name, changeID)
	switch {
	case errors.Is(err, admin.ErrNotFound):
		h.noSuchVersion(w, r, id)
		return view{}, false
	case err != nil:
		h.fail(w, r, id, err)
		return view{}, false
	}
	p := changePage{kindView: kindOf(kind), Name: name, Detail: d, Diff: diffRows(d.Diff),
		ObjectPath:    objectPath(kind, name),
		RestoreAction: objectPath(kind, name, "history", strconv.FormatInt(d.ID, 10), "restore")}
	if d.PreviousID != 0 {
		p.PreviousPath = objectPath(kind, name, "history", strconv.FormatInt(d.PreviousID, 10))
	}
	if d.RestoredFrom != 0 {
		p.FromPath = objectPath(kind, name, "history", strconv.FormatInt(d.RestoredFrom, 10))
	}
	var source string
	var version int64
	if kind == meta.ChangeKindRule {
		var rule admin.Rule
		rule, err = h.svc.GetRule(ctx, id, name)
		source, version, p.Replicated = rule.Source, rule.Version, rule.Replicated
	} else {
		var repo admin.Repository
		repo, err = h.svc.GetRepository(ctx, id, name)
		source, version, p.Replicated = repo.Source, repo.Version, repo.Replicated
	}
	switch {
	case errors.Is(err, admin.ErrNotFound):
	case err != nil:
		h.fail(w, r, id, err)
		return view{}, false
	case source == admin.SourceFile:
		p.FileOwned = true
	default:
		p.Exists, p.Current = true, version
	}
	p.Restorable = !p.FileOwned && !p.Replicated && h.cfg.RuntimeRepositories.Enabled
	title := name + " change #" + strconv.FormatInt(d.ID, 10)
	return view{Title: title, Nav: p.Nav, ID: id, Page: p}, true
}

// change serves the version pages of kind.
func (h *Handler) change(kind string) func(w http.ResponseWriter, r *http.Request, id session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		v, ok := h.changeView(w, r, id, kind, r.PathValue("name"), changeID(r))
		if ok {
			h.render(w, r, http.StatusOK, "change.html", v)
		}
	}
}

// restore serves the Restore form of kind's version pages.
func (h *Handler) restore(kind string) func(w http.ResponseWriter, r *http.Request, id session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if h.forbidden(w, r, id) {
			return
		}
		if err := parseForm(w, r); err != nil {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
			return
		}
		name, cid := r.PathValue("name"), changeID(r)
		if cid == 0 {
			h.noSuchVersion(w, r, id)
			return
		}
		version := formVersion(r.PostForm)
		var restored string
		var err error
		if kind == meta.ChangeKindRule {
			var rule admin.Rule
			rule, _, err = h.svc.RestoreRule(r.Context(), id, name, cid, version)
			restored = rule.Name
		} else {
			var repo admin.Repository
			repo, _, err = h.svc.RestoreRepository(r.Context(), id, name, cid, version)
			restored = repo.Name
		}
		if err == nil {
			http.Redirect(w, r, objectPath(kind, restored)+"?done=restored", http.StatusSeeOther)
			return
		}
		prob := api.Status(err)
		if prob.Status == http.StatusInternalServerError || prob.Status == http.StatusForbidden || prob.Status == http.StatusNotFound {
			h.fail(w, r, id, err)
			return
		}
		// Show the version page again, with the object's current state.
		v, ok := h.changeView(w, r, id, kind, name, cid)
		if !ok {
			return
		}
		p := v.Page.(changePage)
		switch {
		case errors.Is(err, api.ErrStale) || errors.Is(err, api.ErrPreconditionRequired):
			p.Conflict = true
		case len(api.FieldErrors(err)) > 0:
			for _, fe := range api.FieldErrors(err) {
				p.Errors = append(p.Errors, fe.Path+": "+fe.Msg)
			}
		default:
			p.Errors = []string{prob.Message}
		}
		v.Page = p
		h.render(w, r, prob.Status, "change.html", v)
	}
}

// changeRow is one entry of the changes log.
type changeRow struct {
	admin.ChangeEntry
	// Label says the change's kind in a sentence.
	Label string
	// Path is the change's version page; FromPath that of the change a
	// restore wrote back, or "".
	Path, FromPath string
}

// kindFilter is one choice of the changes log's kind filter.
type kindFilter struct {
	Kind, Label, Path string
}

type changesPage struct {
	Kind    string
	Kinds   []kindFilter
	Changes []changeRow
	// Paged is whether this is not the first page; NewestPath is the
	// first page and NextURL the next (older) one, or "".
	Paged               bool
	NewestPath, NextURL string
}

func (h *Handler) changes(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	kind := q.Get("kind")
	before, err := api.DecodeChangeCursor(q.Get("before"))
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	page, err := h.svc.Changes(r.Context(), id, api.ChangesQuery{Kind: kind, Before: before, Limit: api.DefaultPageLimit})
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	withKind := func(v url.Values) string {
		if kind != "" {
			v.Set("kind", kind)
		}
		if len(v) == 0 {
			return ChangesPath
		}
		return ChangesPath + "?" + v.Encode()
	}
	p := changesPage{Kind: kind, Paged: q.Get("before") != "", NewestPath: withKind(url.Values{}),
		Kinds: []kindFilter{
			{"", "All", ChangesPath},
			{meta.ChangeKindRepository, "Repositories", ChangesPath + "?kind=" + meta.ChangeKindRepository},
			{meta.ChangeKindRule, "Rules", ChangesPath + "?kind=" + meta.ChangeKindRule},
		}}
	for _, c := range page.Changes {
		row := changeRow{ChangeEntry: c, Label: kindOf(c.Kind).Label,
			Path: objectPath(c.Kind, c.Name, "history", strconv.FormatInt(c.ID, 10))}
		if c.RestoredFrom != 0 {
			row.FromPath = objectPath(c.Kind, c.Name, "history", strconv.FormatInt(c.RestoredFrom, 10))
		}
		p.Changes = append(p.Changes, row)
	}
	if next := api.EncodeChangeCursor(page.Next); next != "" {
		p.NextURL = withKind(url.Values{"before": {next}})
	}
	h.render(w, r, http.StatusOK, "changes.html", view{Title: "Changes", Nav: "changes", ID: id, Page: p})
}
