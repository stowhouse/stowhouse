package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// HeldNamesPath lists the names dependency-confusion rules held as
// possible typosquats (ADR 0032, as amended); a held name's decision forms
// post to HeldNamesPath/<id>/approve and .../refuse.
const HeldNamesPath = "/ui/held-names"

// heldStates are the state filters the page offers, in order.
var heldStates = []string{api.HeldStatePending, api.HeldStateApproved, api.HeldStateRefused, api.HeldStateAll}

type heldRow struct {
	meta.HeldName
	State string
}

type heldNamesPage struct {
	Names  []heldRow
	State  string
	States []string
	Rule   string
	// Next is the link to the next page, or "".
	Next string
	// Poll is how soon every replica follows a decision.
	Poll time.Duration
}

func (h *Handler) heldNameRoutes() []route {
	return []route{
		{"GET " + HeldNamesPath, h.heldNames},
		{"POST " + HeldNamesPath + "/{id}/approve", h.decideHeldName(meta.HeldApproved)},
		{"POST " + HeldNamesPath + "/{id}/refuse", h.decideHeldName(meta.HeldRefused)},
	}
}

// heldPoll is the interval every replica polls decisions at.
func (h *Handler) heldPoll() time.Duration {
	if d := h.cfg.RuntimeRepositories.PollInterval.Std(); d > 0 {
		return d
	}
	return auth.DefaultRobotPollInterval
}

func (h *Handler) heldNames(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = api.HeldStatePending
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	rule := strings.TrimSpace(q.Get("rule"))
	page, err := h.svc.HeldNames(r.Context(), id, api.HeldNameQuery{State: state, Rule: rule, Before: max(before, 0)})
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := heldNamesPage{State: state, States: heldStates, Rule: rule, Poll: h.heldPoll()}
	for _, n := range page.Names {
		p.Names = append(p.Names, heldRow{n, api.HeldState(n.Decision)})
	}
	if page.Next != 0 {
		p.Next = HeldNamesPath + "?" + url.Values{"state": {state}, "rule": {rule}, "before": {strconv.FormatInt(page.Next, 10)}}.Encode()
	}
	v := view{Title: "Held names", Nav: "held-names", ID: id, Page: p}
	switch q.Get("done") {
	case api.HeldStateApproved, api.HeldStateRefused:
		v.Notice = "Decision saved. This replica applies it now; every other replica within " + shortDuration(p.Poll) + "."
	}
	h.render(w, r, http.StatusOK, "heldnames.html", v)
}

func (h *Handler) decideHeldName(decision string) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || n <= 0 {
			h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such held name."})
			return
		}
		if err := parseForm(w, r); err != nil {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
			return
		}
		if _, err := h.svc.DecideHeldName(r.Context(), id, n, decision, strings.TrimSpace(r.PostForm.Get("note"))); err != nil {
			h.fail(w, r, id, err)
			return
		}
		http.Redirect(w, r, HeldNamesPath+"?"+url.Values{"done": {api.HeldState(decision)}}.Encode(), http.StatusSeeOther)
	}
}
