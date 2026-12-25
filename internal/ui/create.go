package ui

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The chooser and the hosted and group forms create runtime repositories
// of every type from the UI. Like the remote form they build a
// config.Repository and hand it to Service.CreateRepository, so the
// admin role, the merged validation and the audit and change records are
// the API's; the session middleware checks CSRF before any POST handler
// here runs. Their paths are under /ui/new, not /ui/repositories/ or
// /ui/hosted/, where they would shadow a repository's name.

// hostedFormats are the formats a runtime hosted repository can have,
// groupFormats those of a group (config's validation is the authority;
// these only fill the pickers and the JSON editor's starting texts). apt,
// rpm and apk ones sign their indexes, so they need a key of the
// configuration's signing_keys (ADR 0111).
var (
	hostedFormats = []string{config.FormatNPM, config.FormatPyPI, config.FormatGo, config.FormatCargo, config.FormatMaven, config.FormatGeneric, config.FormatOCI, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatHuggingFace, config.FormatGitLFS, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex}
	groupFormats  = []string{config.FormatNPM, config.FormatPyPI, config.FormatGo, config.FormatCargo, config.FormatMaven, config.FormatGeneric, config.FormatOCI, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatHuggingFace, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex}
)

// deployments are the hosted deployment policies, in the order shown.
var deployments = []struct{ Value, Label string }{
	{config.DeployDisableRedeploy, "Disable redeploy: a version or file is published once and never overwritten (default)"},
	{config.DeployAllowRedeploy, "Allow redeploy: a publish may overwrite an existing version or file"},
	{config.DeployReadOnly, "Read only: nothing can be published or deleted"},
}

// createForm is the hosted or group form as submitted, every value as
// typed.
type createForm struct {
	Name, Format string
	// Hosted.
	Deployment, MaxUploadBytes string
	Policy                     []string
	DryRun                     string
	// AnonymousRead is of both forms.
	AnonymousRead string
	// SigningKey is an apt, rpm or apk repository's key of signing_keys, and
	// Distributions and Architectures an apt one's, the latter hosted
	// only. Of both forms.
	SigningKey, Distributions, Architectures string
	// Group: Members as typed, one per line in the order they are asked.
	Members, WritableMember string
}

func readCreateForm(v url.Values) createForm {
	get := func(k string) string { return strings.TrimSpace(v.Get(k)) }
	return createForm{Name: get("name"), Format: get("format"), Deployment: get("deployment"),
		MaxUploadBytes: get("max_upload_bytes"), Policy: v["policy"], DryRun: get("dry_run"), AnonymousRead: get("anonymous_read"),
		SigningKey: get("signing_key"), Distributions: get("distributions"), Architectures: get("architectures"),
		Members: v.Get("members"), WritableMember: get("writable_member")}
}

// createFields are the two forms' field names and the keys of their
// errors.
var createFields = []string{"name", "format", "deployment", "max_upload_bytes", "policy", "dry_run", "anonymous_read", "members", "writable_member",
	"signing_key", "distributions", "architectures"}

// createFieldKey maps a validation path relative to the repository
// ("hosted.max_upload_bytes", "group.members[1]") to the field showing
// it, or "" for a setting the forms do not show. A refused type is a
// format that has no such repository, so it is shown at the format.
func createFieldKey(path string) string {
	p := indexSuffix.ReplaceAllString(path, "")
	for _, block := range []string{"hosted.", "group.", "apt.", "rpm.", "apk."} {
		p = strings.TrimPrefix(p, block)
	}
	switch p {
	case "type":
		return "format"
	case "signing_key_env": // Where a missing key is reported.
		return "signing_key"
	}
	if slices.Contains(createFields, p) {
		return p
	}
	return ""
}

// spec builds the repository the form describes. A blank deployment or
// upload limit takes the default an omitted key in the file would. Values
// that do not parse are returned as field errors; everything else is left
// to the service's validation.
func (f createForm) spec(typ string, rules []admin.Rule) (config.Repository, map[string]string) {
	errs := map[string]string{}
	r := config.Repository{Name: f.Name, Format: f.Format, Type: typ, Policy: []string{}}
	r.AnonymousRead = anonymousChoice(f.AnonymousRead, nil, errs)
	f.signing(&r, errs)
	if typ == config.TypeGroup {
		g := config.Group{Members: hostList(f.Members), WritableMember: f.WritableMember}
		if g.Members == nil {
			g.Members = []string{}
		}
		r.Group = &g
		return r, errs
	}
	h := config.DefaultHosted()
	if f.Format == config.FormatOCI {
		h.MaxUploadBytes = config.DefaultOCIMaxUploadBytes
	}
	if f.Deployment != "" {
		h.Deployment = f.Deployment
	}
	if f.MaxUploadBytes != "" {
		n, err := strconv.ParseInt(f.MaxUploadBytes, 10, 64)
		if err != nil {
			errs["max_upload_bytes"] = "must be a whole number of bytes"
		}
		h.MaxUploadBytes = n
	}
	r.Hosted = &h
	// The rule picker and policy mode are the remote form's.
	pr, perrs := remoteForm{Policy: f.Policy, DryRun: f.DryRun}.spec(rules, nil)
	r.Policy, r.DryRun = pr.Policy, pr.DryRun
	for _, k := range []string{"policy", "dry_run"} {
		if perrs[k] != "" {
			errs[k] = perrs[k]
		}
	}
	return r, errs
}

// signing fills in what an apt, rpm or apk repository signs with, and for which
// distributions. A value another format has no use for is an error, not
// dropped.
func (f createForm) signing(r *config.Repository, errs map[string]string) {
	signs, apt := slices.Contains([]string{config.FormatApt, config.FormatRPM, config.FormatAPK, config.FormatHex}, f.Format), f.Format == config.FormatApt
	switch {
	case signs && f.SigningKey == "":
		errs["signing_key"] = "required: an " + f.Format + " repository signs its indexes"
	case !signs && f.SigningKey != "":
		errs["signing_key"] = "only an apt, rpm or apk repository, or a hex one, signs its indexes"
	}
	if !apt && f.Distributions != "" {
		errs["distributions"] = "only an apt repository has distributions"
	}
	if f.Architectures != "" && (!apt || r.Type != config.TypeHosted) {
		errs["architectures"] = "only a hosted apt repository lists architectures"
	}
	switch f.Format {
	case config.FormatApt:
		a := config.DefaultApt()
		a.SigningKey, a.Distributions = f.SigningKey, hostList(f.Distributions)
		if l := hostList(f.Architectures); len(l) > 0 {
			a.Architectures = l
		}
		r.Apt = &a
	case config.FormatRPM:
		s := config.DefaultRPM()
		s.SigningKey = f.SigningKey
		r.RPM = &s
	case config.FormatAPK:
		s := config.DefaultAPK()
		s.SigningKey = f.SigningKey
		r.APK = &s
	case config.FormatHex:
		r.Hex = &config.HexSettings{SigningKey: f.SigningKey}
	}
}

// createPage is the data of hostedform.html and groupform.html.
type createPage struct {
	Type        string
	Action      string
	JSONLink    string
	Form        createForm
	Formats     []string
	Deployments []struct{ Value, Label string }
	Rules       []ruleOption
	// Candidates are the repositories a group could name: proxies and
	// hosted repositories, by name.
	Candidates []admin.Repository
	// SigningKeys are the keys an apt, rpm or apk repository can sign with.
	SigningKeys  []admin.SigningKeyInfo
	Errors       map[string]string
	General      []string
	PolicyDryRun bool
	// AnonymousRead is auth.anonymous_read.
	AnonymousRead bool
}

type choosePage struct {
	RemotePath, HostedPath, GroupPath string
}

func (h *Handler) chooseType(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.creationRefused(w, r, id) {
		return
	}
	h.render(w, r, http.StatusOK, "choose.html", view{Title: "Create repository", Nav: "repositories", ID: id,
		Page: choosePage{RemotePath: NewRemotePath, HostedPath: NewHostedPath, GroupPath: NewGroupPath}})
}

// creationRefused answers a caller who may not create repositories, or a
// server with runtime repositories off.
func (h *Handler) creationRefused(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if h.forbidden(w, r, id) {
		return true
	}
	if !h.cfg.RuntimeRepositories.Enabled {
		h.fail(w, r, id, admin.ErrDisabled)
		return true
	}
	return false
}

// createView builds the hosted or group form page for f.
func (h *Handler) createView(r *http.Request, id session.Identity, typ string, f createForm, errs map[string]string, general []string) (view, error) {
	p := createPage{Type: typ, Form: f, Errors: errs, General: general, PolicyDryRun: h.cfg.Policy.DryRun, AnonymousRead: h.cfg.Auth.AnonymousRead}
	q := "?" + url.Values{"type": {typ}, "format": {f.Format}}.Encode()
	p.JSONLink = NewRemoteJSONPath + q
	title := "New hosted repository"
	var err error
	if p.SigningKeys, err = h.svc.SigningKeys(id); err != nil {
		return view{}, err
	}
	if typ == config.TypeGroup {
		title = "New group"
		p.Action, p.Formats = NewGroupPath, groupFormats
		repos, err := h.svc.ListRepositories(r.Context(), id)
		if err != nil {
			return view{}, err
		}
		for _, repo := range repos {
			if repo.Config.Type != config.TypeGroup {
				p.Candidates = append(p.Candidates, repo)
			}
		}
	} else {
		p.Action, p.Formats, p.Deployments = NewHostedPath, hostedFormats, deployments
		rules, err := h.svc.ListRules(r.Context(), id)
		if err != nil {
			return view{}, err
		}
		for _, rule := range rules {
			p.Rules = append(p.Rules, ruleOption{Rule: rule.Config, Source: rule.Source, Problem: rule.Problem,
				Checked: slices.Contains(f.Policy, rule.Name)})
		}
	}
	return view{Title: title, Nav: "repositories", ID: id, Page: p}, nil
}

func createTemplate(typ string) string {
	if typ == config.TypeGroup {
		return "groupform.html"
	}
	return "hostedform.html"
}

// newTyped serves the empty hosted or group form.
func (h *Handler) newTyped(typ string) func(w http.ResponseWriter, r *http.Request, id session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if h.creationRefused(w, r, id) {
			return
		}
		f := createForm{Format: config.FormatNPM, Deployment: config.DeployDisableRedeploy, DryRun: dryInherit, AnonymousRead: dryInherit}
		if want := r.URL.Query().Get("format"); want != "" {
			f.Format = want
		}
		v, err := h.createView(r, id, typ, f, map[string]string{}, nil)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		h.render(w, r, http.StatusOK, createTemplate(typ), v)
	}
}

// createTyped creates the hosted or group repository the form describes.
func (h *Handler) createTyped(typ string) func(w http.ResponseWriter, r *http.Request, id session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if h.forbidden(w, r, id) {
			return
		}
		if err := parseForm(w, r); err != nil {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
			return
		}
		f := readCreateForm(r.PostForm)
		var rules []admin.Rule
		if typ == config.TypeHosted {
			var err error
			if rules, err = h.svc.ListRules(r.Context(), id); err != nil {
				h.fail(w, r, id, err)
				return
			}
		}
		spec, errs := f.spec(typ, rules)
		status := http.StatusBadRequest
		var general []string
		if len(errs) == 0 {
			repo, err := h.svc.CreateRepository(r.Context(), id, spec)
			if err == nil {
				http.Redirect(w, r, repoPath(repo.Name)+"?done=created", http.StatusSeeOther)
				return
			}
			p := api.Status(err)
			if p.Status == http.StatusInternalServerError || p.Status == http.StatusForbidden || p.Status == http.StatusNotFound {
				h.fail(w, r, id, err)
				return
			}
			status = p.Status
			errs, general = createErrors(err)
		}
		v, err := h.createView(r, id, typ, f, errs, general)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		h.render(w, r, status, createTemplate(typ), v)
	}
}

// createErrors spreads a refused create over the form, as formErrors does
// for the remote form.
func createErrors(err error) (fields map[string]string, general []string) {
	fields = map[string]string{}
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		return fields, []string{api.Status(err).Message}
	}
	for _, fe := range fes {
		k := createFieldKey(fe.Path)
		switch {
		case k == "":
			general = append(general, fe.Path+": "+fe.Msg)
		case fields[k] != "":
			fields[k] += "; " + fe.Msg
		default:
			fields[k] = fe.Msg
		}
	}
	return fields, general
}
