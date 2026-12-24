package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/session"
)

// RefusedPath lists the versions clients were refused (ADR 0105), and
// RefusedPath/<audit event id> is one of them, with the approvals that would
// let it through.
const RefusedPath = "/ui/refused"

type refusedPage struct {
	api.RefusedPage
	Query api.RefusedQuery
	// Since is the filter as typed.
	Since    string
	Repos    []string
	Filtered bool
	ClearURL string
	FirstURL string
	// NextURL is the link to the next page, or "".
	NextURL string
}

type refusalPage struct {
	api.Refusal
	// Actions are the proposals, for whoever may add an approval.
	Actions []refusalAction
	// AuditURL is the version's audit log, HeldURL the held names queue, or
	// "" for who may not read it.
	AuditURL, HeldURL string
}

// refusalAction is a link to the approval form, filled in.
type refusalAction struct {
	api.Proposal
	URL string
}

func (h *Handler) refusedRoutes() []route {
	return []route{
		{"GET " + RefusedPath, h.refused},
		{"GET " + RefusedPath + "/{id}", h.refusal},
	}
}

func (h *Handler) refused(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	since := strings.TrimSpace(q.Get("since"))
	rq := api.RefusedQuery{Repo: strings.TrimSpace(q.Get("repo")), Package: strings.TrimSpace(q.Get("package")),
		Rule: strings.TrimSpace(q.Get("rule")), Listings: q.Get("listings") == "true", After: q.Get("after")}
	var err error
	if rq.Since, err = api.ParseAuditTime("since", since); err != nil {
		h.fail(w, r, id, err)
		return
	}
	page, err := h.svc.RefusedVersions(r.Context(), id, rq)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	repos, err := h.svc.ListRepositories(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	filters := url.Values{}
	for k, v := range map[string]string{"repo": rq.Repo, "package": rq.Package, "rule": rq.Rule, "since": since} {
		if v != "" {
			filters.Set(k, v)
		}
	}
	if rq.Listings {
		filters.Set("listings", "true")
	}
	p := refusedPage{RefusedPage: page, Query: rq, Since: since, Filtered: len(filters) > 0, ClearURL: RefusedPath}
	if api.Limited(id) {
		p.Filtered = len(filters) > 1
		p.ClearURL += "?" + url.Values{"repo": {rq.Repo}}.Encode()
	}
	for _, x := range repos {
		if h.svc.Can(id, api.ActionAudit, x.Name) {
			p.Repos = append(p.Repos, x.Name)
		}
	}
	p.FirstURL = RefusedPath + "?" + filters.Encode()
	if page.Next != "" {
		filters.Set("after", page.Next)
		p.NextURL = RefusedPath + "?" + filters.Encode()
	}
	h.render(w, r, http.StatusOK, "refused.html", view{Title: "Refused versions", Nav: "refused", ID: id, Page: p})
}

func (h *Handler) refusal(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, _ := strconv.ParseInt(r.PathValue("id"), 10, 64) // 0 is no event's.
	x, err := h.svc.Refusal(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	c := x.Event.Coordinates
	p := refusalPage{Refusal: x, AuditURL: AuditPath + "?" + url.Values{"repo": {x.Event.Repo}, "package": {c.Name}, "version": {c.Version}}.Encode()}
	if x.HeldName && !api.Limited(id) {
		p.HeldURL = HeldNamesPath + "?" + url.Values{"state": {api.HeldStateAll}}.Encode()
	}
	if api.Authorize(id, api.ActionApprovals) == nil {
		for _, pr := range x.Proposals {
			a := pr.Approval
			v := url.Values{"repository": {a.Repository}, "ecosystem": {a.Ecosystem}, "package": {a.Package}, "version": {strings.Join(a.Versions, " ")}}
			if a.Advisory != "" {
				v.Set("advisory", a.Advisory)
			} else {
				v.Set("rule", strings.Join(a.Rules, " "))
			}
			p.Actions = append(p.Actions, refusalAction{pr, NewApprovalPath + "?" + v.Encode()})
		}
	}
	h.render(w, r, http.StatusOK, "refusal.html", view{Title: "Refused: " + c.Name + " " + c.Version, Nav: "refused", ID: id, Page: p})
}
