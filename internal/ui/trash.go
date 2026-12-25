package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// TrashPath lists what deletes left in the trash (ADR 0137). With a repo
// query it is that repository's trash, which its maintainers may see too.
const TrashPath = "/ui/trash"

func (h *Handler) trashRoutes() []route {
	return []route{
		{"GET " + TrashPath, h.trashPage},
		{"POST " + TrashPath + "/{repo}/empty", h.emptyTrash},
		{"POST " + TrashPath + "/{repo}/{id}/restore", h.restoreTrash},
		{"POST " + TrashPath + "/{repo}/{id}/purge", h.purgeTrash},
	}
}

type trashView struct {
	Filter meta.TrashFilter
	// Since and Until are the date filters as typed.
	Since, Until string
	Causes       []string
	Entries      []meta.TrashEntry
	// Enabled and Retention say whether deletes in Filter.Repo go to the
	// trash now; without a repository filter they are the installation's
	// setting.
	Enabled bool
	// Retention is how long, in words.
	Retention string
	Filtered  bool
	// Usage is what each repository holds in the trash, or with a
	// repository filter that one's; Total sums it.
	Usage []meta.TrashUsage
	Total meta.TrashUsage
	// NextURL is the next page, or "".
	NextURL string
}

// trashConfirm is the page that asks before a purge or an empty.
type trashConfirm struct {
	Repo string
	// Entry is the entry to purge, nil for an empty.
	Entry *meta.TrashEntry
	// Entries and Size are what an empty would delete.
	Entries int
	Size    int64
	Action  string
	Back    string
}

var trashDone = map[string]string{
	"restored": "Restored. It is in its repository again, as it was published.",
	"purged":   "Purged. The entry is deleted for good.",
	"emptied":  "The repository's trash is empty.",
}

func trashList(repo string) string {
	if repo == "" {
		return TrashPath
	}
	return TrashPath + "?" + url.Values{"repo": {repo}}.Encode()
}

func (h *Handler) trashPage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	f := meta.TrashFilter{Repo: q.Get("repo"), Name: q.Get("package"), DeletedBy: q.Get("deleted_by"), Cause: q.Get("cause")}
	p := trashView{Since: q.Get("since"), Until: q.Get("until"), Causes: meta.TrashCauses}
	var err error
	if f.Since, err = api.ParseAuditTime("since", p.Since); err == nil {
		f.Until, err = api.ParseAuditTime("until", p.Until)
	}
	if err == nil && q.Get("before") != "" {
		if f.Before, err = strconv.ParseInt(q.Get("before"), 10, 64); err != nil || f.Before < 0 {
			err = &api.InvalidError{Field: "before", Msg: "must be a positive entry id"}
		}
	}
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	f.Limit = api.DefaultPageLimit
	page, err := h.svc.ListTrash(r.Context(), id, f)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	if p.Usage, err = h.svc.TrashUsage(r.Context(), id, f.Repo); err != nil {
		h.fail(w, r, id, err)
		return
	}
	for _, u := range p.Usage {
		p.Total.Entries += u.Entries
		p.Total.Bytes += u.Bytes
	}
	p.Filter, p.Entries = f, page.Entries
	p.Filtered = f.Name != "" || f.DeletedBy != "" || f.Cause != "" || p.Since != "" || p.Until != ""
	if f.Repo != "" {
		keep, on := h.svc.TrashEnabled(id, f.Repo)
		p.Enabled, p.Retention = on, trashKeep(keep)
	} else {
		p.Enabled, p.Retention = h.cfg.Trash.Enabled, trashKeep(h.cfg.Trash.Retention.Std())
	}
	if page.Next != 0 {
		next := r.URL.Query()
		next.Set("before", strconv.FormatInt(page.Next, 10))
		p.NextURL = TrashPath + "?" + next.Encode()
	}
	v := view{Title: "Trash", Nav: "trash", ID: id, Page: p, Notice: trashDone[q.Get("done")]}
	h.render(w, r, http.StatusOK, "trash.html", v)
}

// trashEntryID reads the entry id of r's path, answering 404 for one that
// is none.
func (h *Handler) trashEntryID(w http.ResponseWriter, r *http.Request, id session.Identity) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such trash entry."})
		return 0, false
	}
	return n, true
}

func trashDoneURL(repo, done string) string {
	return TrashPath + "?" + url.Values{"repo": {repo}, "done": {done}}.Encode()
}

func (h *Handler) restoreTrash(w http.ResponseWriter, r *http.Request, id session.Identity) {
	entry, ok := h.trashEntryID(w, r, id)
	if !ok {
		return
	}
	repo := r.PathValue("repo")
	if _, err := h.svc.RestoreTrash(r.Context(), id, repo, entry); err != nil {
		if p := api.Status(err); p.Status == http.StatusConflict {
			h.render(w, r, http.StatusConflict, "message.html", view{Title: "Not restored", Nav: "trash", ID: id, Page: message{Title: "Not restored",
				Message: sentence(p.Message), Back: trashList(repo), BackText: "Trash of " + repo}})
			return
		}
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, trashDoneURL(repo, "restored"), http.StatusSeeOther)
}

// sentence is s as a sentence of a page: starting with a capital and
// ending with a full stop.
func sentence(s string) string {
	if s == "" {
		return s
	}
	if c := s[0]; c >= 'a' && c <= 'z' {
		s = string(c-'a'+'A') + s[1:]
	}
	if last := s[len(s)-1]; last != '.' && last != '?' && last != '!' {
		s += "."
	}
	return s
}

// purgeTrash deletes an entry for good, after asking on a page of its own.
func (h *Handler) purgeTrash(w http.ResponseWriter, r *http.Request, id session.Identity) {
	entry, ok := h.trashEntryID(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	repo := r.PathValue("repo")
	if r.PostForm.Get("confirm") != "yes" {
		e, err := h.svc.TrashEntry(r.Context(), id, repo, entry)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		h.render(w, r, http.StatusOK, "trashconfirm.html", view{Title: "Purge " + e.Name + "?", Nav: "trash", ID: id, Page: trashConfirm{
			Repo: repo, Entry: &e, Action: TrashPath + "/" + url.PathEscape(repo) + "/" + strconv.FormatInt(entry, 10) + "/purge", Back: trashList(repo)}})
		return
	}
	if _, err := h.svc.PurgeTrash(r.Context(), id, repo, entry); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, trashDoneURL(repo, "purged"), http.StatusSeeOther)
}

// emptyTrash deletes every entry of a repository for good, after asking.
func (h *Handler) emptyTrash(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	repo := r.PathValue("repo")
	if !h.mayDelete(w, r, id) {
		return
	}
	if r.PostForm.Get("confirm") != "yes" {
		usage, err := h.svc.TrashUsage(r.Context(), id, repo)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		c := trashConfirm{Repo: repo, Action: TrashPath + "/" + url.PathEscape(repo) + "/empty", Back: trashList(repo)}
		for _, u := range usage {
			c.Entries, c.Size = int(u.Entries), u.Bytes
		}
		h.render(w, r, http.StatusOK, "trashconfirm.html", view{Title: "Empty the trash of " + repo + "?", Nav: "trash", ID: id, Page: c})
		return
	}
	if _, _, err := h.svc.EmptyTrash(r.Context(), id, repo); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, trashDoneURL(repo, "emptied"), http.StatusSeeOther)
}

// trashNote says what a delete in the hosted repository repo leaves
// behind, for the page that asks before it: "" when the delete is final.
func (h *Handler) trashNote(id session.Identity, repo string) string {
	keep, on := h.svc.TrashEnabled(id, repo)
	if !on {
		return ""
	}
	return " It goes to the trash of " + repo + " and can be restored from there for " + trashKeep(keep) + "."
}

// trashKeep is a trash retention in words: whole days where it is that.
func trashKeep(d time.Duration) string {
	const day = 24 * time.Hour
	switch {
	case d == day:
		return "1 day"
	case d > 0 && d%day == 0:
		return strconv.FormatInt(int64(d/day), 10) + " days"
	}
	return shortDuration(d)
}
