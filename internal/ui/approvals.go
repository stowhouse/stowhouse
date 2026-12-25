package ui

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// ApprovalsPath lists the policy approvals (ADR 0052), beside the held
// names queue; NewApprovalPath is the form that adds one. An approval's
// edit form is at ApprovalsPath/<id>/edit, and its revoke form posts to
// ApprovalsPath/<id>/revoke.
const (
	ApprovalsPath   = "/ui/approvals"
	NewApprovalPath = "/ui/approvals/new"
)

// approvalStates are the state filters the page offers, in order.
var approvalStates = []string{api.ApprovalStateActive, api.ApprovalStateExpired, api.ApprovalStateRevoked, api.ApprovalStateAll}

// approvalPollCap is the longest a replica waits before it looks for
// approvals written through another one (server.maxApprovalPollInterval).
const approvalPollCap = 30 * time.Second

type approvalRow struct {
	meta.PolicyApproval
	State string
}

// fileApprovalRow is an approval of the configuration file.
type fileApprovalRow struct {
	config.Approval
	State string
}

type approvalsPage struct {
	Approvals []approvalRow
	File      []fileApprovalRow
	State     string
	States    []string
	// Next is the link to the next page, or "".
	Next string
	// Poll is how soon every replica follows a write.
	Poll time.Duration
}

func (h *Handler) approvalRoutes() []route {
	return []route{
		{"GET " + ApprovalsPath, h.approvals},
		{"GET " + NewApprovalPath, h.newApprovalForm},
		{"POST " + NewApprovalPath, h.createApproval},
		{"GET " + ApprovalsPath + "/{id}/edit", h.editApprovalForm},
		{"POST " + ApprovalsPath + "/{id}/edit", h.updateApproval},
		{"POST " + ApprovalsPath + "/{id}/revoke", h.revokeApproval},
	}
}

// approvalPoll is how soon every replica follows an approval write.
func (h *Handler) approvalPoll() time.Duration { return min(h.heldPoll(), approvalPollCap) }

func (h *Handler) approvalForbidden(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if err := api.Authorize(id, api.ActionApprovals); err != nil {
		h.fail(w, r, id, err)
		return true
	}
	return false
}

func (h *Handler) approvals(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = api.ApprovalStateActive
	}
	page, err := h.svc.Approvals(r.Context(), id, api.ApprovalQuery{State: state, After: q.Get("after")})
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	file, err := h.svc.FileApprovals(id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := approvalsPage{State: state, States: approvalStates, Poll: h.approvalPoll()}
	for _, a := range page.Approvals {
		p.Approvals = append(p.Approvals, approvalRow{a, a.State(page.Now)})
	}
	for _, a := range file {
		st := api.ApprovalStateActive
		if !a.Expires.After(page.Now) {
			st = api.ApprovalStateExpired
		}
		// The file's approvals are few and have no state of their own to
		// page by: show those the filter selects.
		if state == api.ApprovalStateAll || state == st {
			p.File = append(p.File, fileApprovalRow{a, st})
		}
	}
	if page.Next != "" {
		p.Next = ApprovalsPath + "?" + url.Values{"state": {state}, "after": {page.Next}}.Encode()
	}
	v := view{Title: "Policy approvals", Nav: "held-names", ID: id, Page: p}
	follow := " This replica applies it now; every other replica within " + shortDuration(p.Poll) + "."
	switch q.Get("done") {
	case "added":
		v.Notice = "Approval added." + follow
	case "changed":
		v.Notice = "Approval saved." + follow
	case "revoked":
		v.Notice = "Approval revoked." + follow
	}
	h.render(w, r, http.StatusOK, "approvals.html", v)
}

// approvalForm is the approval form as submitted, every value as typed.
type approvalForm struct {
	ID         string
	Repository string
	Ecosystem  string
	Package    string
	// Versions and Rules are lists separated by commas, spaces or line
	// breaks.
	Versions, Rules string
	// Advisory makes it a waiver, which has no rules.
	Advisory       string
	KnownExploited bool
	Reason         string
	// Expires is a duration from now ("14d") or a time: a date (midnight
	// UTC) or RFC 3339.
	Expires string
}

func readApprovalForm(v url.Values) approvalForm {
	return approvalForm{
		ID: strings.TrimSpace(v.Get("id")), Repository: strings.TrimSpace(v.Get("repository")), Ecosystem: v.Get("ecosystem"),
		Package: strings.TrimSpace(v.Get("package")), Versions: v.Get("versions"), Rules: v.Get("rules"),
		Advisory: strings.TrimSpace(v.Get("advisory")), KnownExploited: v.Get("known_exploited") == "true",
		Reason: strings.TrimSpace(v.Get("reason")), Expires: strings.TrimSpace(v.Get("expires")),
	}
}

// approvalFields are the form's fields, by the paths validation reports.
var approvalFields = []string{"id", "repository", "ecosystem", "package", "versions", "rules", "advisory", "known_exploited", "reason", "expires"}

// approvalEcosystems are the ecosystem choices; "" is any.
var approvalEcosystems = []string{"", config.FormatNPM, config.FormatPyPI, config.FormatGo, config.FormatCargo, config.FormatMaven,
	config.FormatApt, config.FormatRPM, config.FormatGeneric, config.FormatOCI, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatAPK, config.FormatHuggingFace, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex}

// spec builds the approval the form describes. An expiry that does not
// parse is a field error; everything else is left to the service, which
// validates the approval as the file's are validated.
func (f approvalForm) spec(now time.Time) (config.Approval, map[string]string) {
	errs := map[string]string{}
	s := config.Approval{ID: f.ID, Repository: f.Repository, Ecosystem: f.Ecosystem, Package: f.Package,
		Versions: splitList(f.Versions, ", \t"), Rules: splitList(f.Rules, ", \t"),
		Advisory: f.Advisory, KnownExploited: f.KnownExploited, Reason: f.Reason}
	if f.Expires == "" {
		errs["expires"] = "is required: an approval always ends"
		return s, errs
	}
	if d, err := config.ParseDuration(f.Expires); err == nil {
		if d <= 0 {
			errs["expires"] = "must be a positive duration"
		}
		s.Expires = now.Add(d.Std())
		return s, errs
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, f.Expires); err == nil {
			s.Expires = t
			return s, errs
		}
	}
	errs["expires"] = "must be a duration such as 14d or 72h, a date such as 2027-01-31, or an RFC 3339 time"
	return s, errs
}

// approvalFormErrors spreads a write's error over the approval form: each
// validation problem next to its field, a taken id next to the id, the
// rest in general.
func approvalFormErrors(err error) (fields map[string]string, general []string) {
	fields = map[string]string{}
	add := func(k, msg string) {
		if fields[k] != "" {
			fields[k] += "; " + msg
			return
		}
		fields[k] = msg
	}
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		p := api.Status(err)
		if slices.Contains(approvalFields, p.Field) {
			add(p.Field, p.Message)
			return fields, nil
		}
		return fields, []string{p.Message}
	}
	for _, fe := range fes {
		k := indexSuffix.ReplaceAllString(fe.Path, "")
		if !slices.Contains(approvalFields, k) {
			general = append(general, fe.Path+": "+fe.Msg)
			continue
		}
		add(k, fe.Msg)
	}
	return fields, general
}

// approvalFormPage is the data of approvalform.html.
type approvalFormPage struct {
	Form approvalForm
	// Edit is the id of the approval being changed, or "" for a new one.
	Edit       string
	Action     string
	Ecosystems []string
	Errors     map[string]string
	General    []string
}

func approvalFormView(id session.Identity, edit string, f approvalForm, errs map[string]string, general []string) view {
	p := approvalFormPage{Form: f, Edit: edit, Action: NewApprovalPath, Ecosystems: approvalEcosystems, Errors: errs, General: general}
	title := "New approval"
	if edit != "" {
		p.Action, title = ApprovalsPath+"/"+url.PathEscape(edit)+"/edit", "Edit approval "+edit
	}
	return view{Title: title, Nav: "held-names", ID: id, Page: p}
}

func (h *Handler) newApprovalForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.approvalForbidden(w, r, id) {
		return
	}
	// A link from a refusal or a finding can prefill what it is about.
	q := r.URL.Query()
	f := approvalForm{Repository: q.Get("repository"), Ecosystem: q.Get("ecosystem"), Package: q.Get("package"),
		Versions: q.Get("version"), Rules: q.Get("rule"), Advisory: q.Get("advisory"), Expires: "14d"}
	if !slices.Contains(approvalEcosystems, f.Ecosystem) {
		f.Ecosystem = ""
	}
	h.render(w, r, http.StatusOK, "approvalform.html", approvalFormView(id, "", f, map[string]string{}, nil))
}

func (h *Handler) editApprovalForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.approvalForbidden(w, r, id) {
		return
	}
	a, err := h.svc.Approval(r.Context(), id, r.PathValue("id"))
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	f := approvalForm{ID: a.ID, Repository: a.Repo, Ecosystem: a.Ecosystem, Package: a.Package,
		Versions: strings.Join(a.Versions, " "), Rules: strings.Join(a.Rules, " "),
		Advisory: a.Advisory, KnownExploited: a.KnownExploited, Reason: a.Reason,
		Expires: a.Expires.UTC().Format(time.RFC3339Nano)}
	v := approvalFormView(id, a.ID, f, map[string]string{}, nil)
	if !a.RevokedAt.IsZero() {
		v.Page = message{Title: "Approval " + a.ID + " is revoked", Back: ApprovalsPath + "?state=revoked", BackText: "Revoked approvals",
			Message: "A revoked approval cannot be changed, and its id is not used again. Add a new approval under another id."}
		h.render(w, r, http.StatusConflict, "message.html", v)
		return
	}
	h.render(w, r, http.StatusOK, "approvalform.html", v)
}

func (h *Handler) createApproval(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.saveApproval(w, r, id, "")
}

func (h *Handler) updateApproval(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.saveApproval(w, r, id, r.PathValue("id"))
}

// saveApproval adds the approval of the posted form, or with edit
// replaces the content of that approval.
func (h *Handler) saveApproval(w http.ResponseWriter, r *http.Request, id session.Identity, edit string) {
	if h.approvalForbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := readApprovalForm(r.PostForm)
	if edit != "" {
		f.ID = edit
	}
	spec, errs := f.spec(h.now())
	if len(errs) > 0 {
		h.render(w, r, http.StatusBadRequest, "approvalform.html", approvalFormView(id, edit, f, errs, nil))
		return
	}
	var err error
	done := "added"
	if edit == "" {
		_, err = h.svc.CreateApproval(r.Context(), id, spec)
	} else {
		done = "changed"
		_, err = h.svc.UpdateApproval(r.Context(), id, edit, spec)
	}
	if err != nil {
		p := api.Status(err)
		if p.Status == http.StatusInternalServerError || p.Status == http.StatusForbidden || p.Status == http.StatusNotFound {
			h.fail(w, r, id, err)
			return
		}
		fields, general := approvalFormErrors(err)
		h.render(w, r, p.Status, "approvalform.html", approvalFormView(id, edit, f, fields, general))
		return
	}
	http.Redirect(w, r, ApprovalsPath+"?"+url.Values{"done": {done}}.Encode(), http.StatusSeeOther)
}

func (h *Handler) revokeApproval(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.approvalForbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	if _, err := h.svc.RevokeApproval(r.Context(), id, r.PathValue("id"), strings.TrimSpace(r.PostForm.Get("note"))); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, ApprovalsPath+"?"+url.Values{"done": {"revoked"}}.Encode(), http.StatusSeeOther)
}
