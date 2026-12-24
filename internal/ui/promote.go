package ui

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/session"
)

// promotable reports whether a format has a promote form: by version, or for
// generic files by path.
func promotable(format string) bool {
	return promote.Supported(format) || format == config.FormatGeneric
}

// promoteTargets returns the repositories id may promote content of repo
// into, for repo's page: the other hosted repositories of its format, by
// name, when the server promotes and the format takes promotions. Someone
// with no such repository, or a repository promotion does not serve, gets
// none and so no form.
func (h *Handler) promoteTargets(ctx context.Context, id session.Identity, repo admin.Repository) ([]string, error) {
	if h.promote == nil || repo.Config.Type != config.TypeHosted || !promotable(repo.Config.Format) || !api.MayPromote(id) {
		return nil, nil
	}
	all, err := h.svc.ListRepositories(ctx, id)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range all {
		if r.Name != repo.Name && r.Config.Type == config.TypeHosted && r.Config.Format == repo.Config.Format &&
			h.svc.Can(id, api.ActionPromote, r.Name) {
			out = append(out, r.Name)
		}
	}
	return out, nil
}

// promoteVersion answers the promote form of a hosted repository's page
// (admins, and publishers of some repository): it promotes the version
// from this repository and shows the outcome. The promotion is authorized
// by the caller's roles on the two repositories, judged and audited by the
// promotion service, as one through the API would be.
func (h *Handler) promoteVersion(w http.ResponseWriter, r *http.Request, id session.Identity) {
	caller, ok := promote.SessionCaller(id, audit.ClientIP(r, h.cfg.Server.TrustedProxyPrefixes()))
	if !ok || !api.MayPromote(id) {
		h.fail(w, r, id, fmt.Errorf("ui: promote: %w", api.ErrForbidden))
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	from := r.PathValue("name")
	if r.PostForm.Has("path") {
		h.promoteFiles(w, r, id, caller, promote.FilesRequest{From: from, To: r.PostForm.Get("to"), Path: strings.TrimSpace(r.PostForm.Get("path")),
			ToPath: strings.TrimSpace(r.PostForm.Get("to_path")), Move: r.PostForm.Get("move") == "on"})
		return
	}
	req := promote.Request{From: from, To: r.PostForm.Get("to"), Package: strings.TrimSpace(r.PostForm.Get("package")),
		Version: strings.TrimSpace(r.PostForm.Get("version")), Move: r.PostForm.Get("move") == "on"}
	res, err := h.promote.Promote(r.Context(), caller, req)
	back := RepositoriesPath + "/" + from
	if err != nil {
		status, msg := promote.Status(err)
		if status == http.StatusInternalServerError {
			h.fail(w, r, id, err)
			return
		}
		h.render(w, r, status, "message.html", view{Title: "Not promoted", ID: id,
			Page: message{Title: "Not promoted", Message: msg, Back: back, BackText: "Back to " + from}})
		return
	}
	verb := "Promoted"
	if res.Promotion.Move {
		verb = "Moved"
	}
	text := verb + " " + res.Coordinates.String() + " from " + res.Promotion.From + " to " + res.Promotion.To + "."
	if len(res.DryRunFindings) > 0 {
		text += " Dry-run rules would have refused it: " + strings.Join(res.DryRunFindings, ", ") + " (" + res.PolicyReason + ")."
	}
	h.render(w, r, http.StatusOK, "message.html", view{Title: verb, ID: id,
		Page: message{Title: verb, Message: text, Back: RepositoriesPath + "/" + res.Promotion.To, BackText: "Go to " + res.Promotion.To}})
}

// maxFilesShown is how many files' failures the outcome of a folder names.
const maxFilesShown = 20

// promoteFiles is promoteVersion for a generic repository's file or folder
// (ADR 0119).
func (h *Handler) promoteFiles(w http.ResponseWriter, r *http.Request, id session.Identity, caller promote.Caller, req promote.FilesRequest) {
	answer := promote.LongRequest(w)
	fs, err := h.promote.PromoteFiles(r.Context(), caller, req)
	answer()
	if err != nil {
		status, _ := promote.Status(err)
		if status == http.StatusInternalServerError {
			if len(fs) == 0 {
				h.fail(w, r, id, err)
				return
			}
			h.log.ErrorContext(r.Context(), "ui: promote files", "error", err)
		}
		m := message{Title: "Not promoted", Message: promote.FilesError(fs, err), Back: folderPath(req.From, ""), BackText: "Back to " + req.From}
		failed := 0
		for _, f := range fs {
			if f.Err == nil || len(fs) == 1 {
				continue
			}
			if failed++; failed <= maxFilesShown {
				_, why := promote.Status(f.Err)
				m.Items = append(m.Items, f.Path+": "+why)
			}
		}
		if failed > maxFilesShown {
			m.Items = append(m.Items, fmt.Sprintf("%d more", failed-maxFilesShown))
		}
		switch {
		case slices.ContainsFunc(fs, func(f promote.FileOutcome) bool { return f.Status == promote.BuildPromoted }):
			m.Title = "Promoted in part"
		case failed > 0:
			m.Message = "Nothing was promoted, because of these files:"
		}
		m.Message = strings.ToUpper(m.Message[:1]) + m.Message[1:]
		h.render(w, r, status, "message.html", view{Title: m.Title, ID: id, Page: m})
		return
	}
	verb := "Promoted"
	if req.Move {
		verb = "Moved"
	}
	done := 0
	var findings []string
	for _, f := range fs {
		if f.Status == promote.BuildPromoted {
			done++
		}
		for _, x := range f.Result.DryRunFindings {
			if !slices.Contains(findings, x) {
				findings = append(findings, x)
			}
		}
	}
	text := fmt.Sprintf("%s %d files below %s from %s to %s.", verb, done, req.Path, req.From, req.To)
	if len(fs) == 1 {
		text = fmt.Sprintf("%s %s from %s to %s in %s.", verb, fs[0].Path, req.From, fs[0].ToPath, req.To)
	}
	if kept := len(fs) - done; kept > 0 {
		text = fmt.Sprintf("%s holds the same bytes already: nothing was promoted.", req.To)
		if done > 0 {
			text = fmt.Sprintf("%s %d files below %s from %s to %s, which held %d more already.", verb, done, req.Path, req.From, req.To, kept)
		}
	}
	if len(findings) > 0 {
		text += " Dry-run rules would have refused it: " + strings.Join(findings, ", ") + "."
	}
	dir := ""
	if len(fs) > 0 {
		dir = fs[0].ToPath[:strings.LastIndexByte(fs[0].ToPath, '/')+1]
	}
	h.render(w, r, http.StatusOK, "message.html", view{Title: verb, ID: id,
		Page: message{Title: verb, Message: text, Back: folderPath(req.To, dir), BackText: "Go to " + req.To}})
}
