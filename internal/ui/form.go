package ui

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Dry-run choices of the form: inherit policy.dry_run, or set the
// repository's own dry_run. The anonymous read choice has the same values.
const (
	dryInherit = "inherit"
	dryOn      = "on"
	dryOff     = "off"
)

// remoteForm is the new/edit remote form as submitted: every value as
// typed, so that a refused form is shown again exactly as the admin left
// it. Blank timing fields mean the default.
type remoteForm struct {
	Name, Format, URL string
	// Policy is the checked rule names.
	Policy []string
	DryRun string
	// AnonymousRead is the anonymous read choice.
	AnonymousRead string
	// Offline is "on" for upstream.offline and "off" for a remote that
	// contacts its upstream.
	Offline string
	// Advanced settings.
	Timeout, MetadataTTL, MaxStale, NegativeTTL string
	FailureThreshold, OpenFor                   string
	MaxMetadataBytes, MaxArtifactBytes          string
	ArtifactHosts                               string
	// TokenRealmHosts are the hosts an oci upstream's bearer realm may be
	// on (auth.docker.io for Docker Hub).
	TokenRealmHosts string
	// Credential is the credential of upstream_credentials.dir (ADR 0088)
	// the upstream gets, "" for none, and CredentialSent whether the form
	// had the field: it has none for a repository whose credentials come
	// from the environment, or on a server without the directory.
	Credential     string
	CredentialSent bool
	// Version is the version an edit form was rendered from.
	Version string
}

// formFields are the form's field names, which are also the keys of its
// errors. A validation error's path maps to one of them through
// fieldKey.
var formFields = []string{"name", "format", "url", "policy", "dry_run", "anonymous_read", "offline", "timeout", "metadata_ttl", "max_stale",
	"negative_ttl", "failure_threshold", "open_for", "max_metadata_bytes", "max_artifact_bytes", "artifact_hosts", "token_realm_hosts", "credential"}

// advancedFields are the fields inside the form's "Advanced" section, which
// is shown open when one of them has an error.
var advancedFields = []string{"timeout", "metadata_ttl", "max_stale", "negative_ttl", "failure_threshold", "open_for",
	"max_metadata_bytes", "max_artifact_bytes", "artifact_hosts", "token_realm_hosts"}

var indexSuffix = regexp.MustCompile(`\[\d+\]$`)

// fieldKey maps a validation path relative to the repository
// ("upstream.breaker.open_for", "policy[1]") to the form field showing it,
// or "" for a path the form has no field for (such as go.sumdb.url, which
// an edit carries over unchanged).
func fieldKey(path string) string {
	p := indexSuffix.ReplaceAllString(path, "")
	p = strings.TrimPrefix(p, "upstream.")
	p = strings.TrimPrefix(p, "breaker.")
	switch p {
	case "If-Match":
		return ""
	case "credentials.name":
		return "credential"
	}
	if slices.Contains(formFields, p) {
		return p
	}
	return ""
}

// readRemoteForm reads the submitted form.
func readRemoteForm(v url.Values) remoteForm {
	get := func(k string) string { return strings.TrimSpace(v.Get(k)) }
	return remoteForm{
		Name: get("name"), Format: get("format"), URL: get("url"),
		Policy: v["policy"], DryRun: get("dry_run"), AnonymousRead: get("anonymous_read"),
		Offline: get("offline"),
		Timeout: get("timeout"), MetadataTTL: get("metadata_ttl"), MaxStale: get("max_stale"), NegativeTTL: get("negative_ttl"),
		FailureThreshold: get("failure_threshold"), OpenFor: get("open_for"),
		MaxMetadataBytes: get("max_metadata_bytes"), MaxArtifactBytes: get("max_artifact_bytes"),
		ArtifactHosts: v.Get("artifact_hosts"), TokenRealmHosts: v.Get("token_realm_hosts"), Version: get("version"),
		Credential: get("credential"), CredentialSent: v.Has("credential"),
	}
}

// formFromRepository fills the edit form with a repository's effective
// configuration.
func formFromRepository(r admin.Repository) remoteForm {
	c := r.Config
	u := c.Upstream
	f := remoteForm{
		Name: r.Name, Format: c.Format, URL: u.URL, Policy: slices.Clone(c.Policy), DryRun: dryInherit, AnonymousRead: dryInherit,
		Offline: dryOff,
		Timeout: shortDuration(u.Timeout.Std()), MetadataTTL: shortDuration(u.MetadataTTL.Std()),
		MaxStale: shortDuration(u.MaxStale.Std()), NegativeTTL: shortDuration(u.NegativeTTL.Std()),
		FailureThreshold: strconv.Itoa(u.Breaker.FailureThreshold), OpenFor: shortDuration(u.Breaker.OpenFor.Std()),
		ArtifactHosts: strings.Join(u.ArtifactHosts, "\n"), TokenRealmHosts: strings.Join(u.TokenRealmHosts, "\n"),
		Version: strconv.FormatInt(r.Version, 10), Credential: u.CredentialName(),
	}
	if u.Offline {
		f.Offline = dryOn
	}
	if u.MaxMetadataBytes != 0 {
		f.MaxMetadataBytes = strconv.FormatInt(u.MaxMetadataBytes, 10)
	}
	if u.MaxArtifactBytes != 0 {
		f.MaxArtifactBytes = strconv.FormatInt(u.MaxArtifactBytes, 10)
	}
	if c.DryRun != nil {
		f.DryRun = dryOff
		if *c.DryRun {
			f.DryRun = dryOn
		}
	}
	if c.AnonymousRead != nil {
		f.AnonymousRead = dryOff
		if *c.AnonymousRead {
			f.AnonymousRead = dryOn
		}
	}
	return f
}

// spec builds the repository the form describes, starting the upstream
// block from config.DefaultUpstream as the file's decoder does, so a blank
// field takes the same default an omitted YAML key would. base is the
// repository being edited (nil for a new one): its name and format cannot
// change here, and every setting the form does not show is kept. rules are
// the rules a repository may name (the file's, then the runtime ones). An edit keeps
// the existing evaluation order of rules that stay checked and appends
// newly checked rules in the order of rules.
//
// Values that do not even parse (a duration such as "5 minutes", a size
// that is not a number) are returned as field errors; everything else is
// left to the merged validation of the service layer.
func (f remoteForm) spec(rules []admin.Rule, base *admin.Repository) (config.Repository, map[string]string) {
	errs := map[string]string{}
	r := config.Repository{Name: f.Name, Format: f.Format, Type: config.TypeProxy, Upstream: config.DefaultUpstream()}
	var order []string
	if base != nil {
		// An edit changes what the form shows and nothing else, so it
		// starts from the stored configuration rather than listing what to
		// keep: a setting left off such a list would be dropped by an edit
		// of something else, and some of them protect the clients (the keys
		// of an apt or rpm repository, include and exclude patterns, a
		// generic repository's pins, a cache's retention).
		r = base.Config.Clone()
		r.Name, r.Type, r.DryRun, r.AnonymousRead = base.Name, config.TypeProxy, nil, nil
		shown := config.DefaultUpstream()
		// The fields the form shows start from their defaults, as for a new
		// repository: a blank one is not the stored value.
		r.Upstream.Timeout, r.Upstream.MetadataTTL = shown.Timeout, shown.MetadataTTL
		r.Upstream.MaxStale, r.Upstream.NegativeTTL = shown.MaxStale, shown.NegativeTTL
		r.Upstream.Breaker = shown.Breaker
		r.Upstream.MaxMetadataBytes, r.Upstream.MaxArtifactBytes = 0, 0
		r.Upstream.ArtifactHosts, r.Upstream.TokenRealmHosts = nil, nil
		order = base.Config.Policy
	}
	u := &r.Upstream
	fromEnv := u.Credentials != nil && u.Credentials.Name == ""
	switch {
	case !f.CredentialSent:
	case fromEnv && f.Credential != "":
		errs["credential"] = "this repository has upstream credentials from the environment; replace them in the JSON editor"
	case fromEnv:
	case f.Credential == "":
		u.Credentials = nil
	default:
		u.Credentials = &config.UpstreamCredentials{Name: f.Credential}
	}
	u.URL = f.URL
	switch f.Offline {
	case "":
		// Sent without the field, by a page loaded before an upgrade: an
		// edit of something else must not reconnect an offline remote.
		u.Offline = base != nil && base.Config.Upstream.Offline
	case dryOn, dryOff:
		u.Offline = f.Offline == dryOn
	default:
		errs["offline"] = "choose online or offline"
	}
	durations := []struct {
		key, val string
		dst      *config.Duration
	}{
		{"timeout", f.Timeout, &u.Timeout}, {"metadata_ttl", f.MetadataTTL, &u.MetadataTTL},
		{"max_stale", f.MaxStale, &u.MaxStale}, {"negative_ttl", f.NegativeTTL, &u.NegativeTTL},
		{"open_for", f.OpenFor, &u.Breaker.OpenFor},
	}
	for _, d := range durations {
		if d.val == "" {
			continue
		}
		v, err := config.ParseDuration(d.val)
		if err != nil {
			errs[d.key] = "must be a duration such as 30s, 5m, 1h or 7d"
			continue
		}
		*d.dst = v
	}
	if f.FailureThreshold != "" {
		n, err := strconv.Atoi(f.FailureThreshold)
		if err != nil {
			errs["failure_threshold"] = "must be a whole number"
		}
		u.Breaker.FailureThreshold = n
	}
	sizes := []struct {
		key, val string
		dst      *int64
	}{{"max_metadata_bytes", f.MaxMetadataBytes, &u.MaxMetadataBytes}, {"max_artifact_bytes", f.MaxArtifactBytes, &u.MaxArtifactBytes}}
	for _, s := range sizes {
		if s.val == "" {
			continue
		}
		n, err := strconv.ParseInt(s.val, 10, 64)
		if err != nil {
			errs[s.key] = "must be a whole number of bytes (0 for no limit)"
		}
		*s.dst = n
	}
	if hosts := hostList(f.ArtifactHosts); len(hosts) > 0 {
		u.ArtifactHosts = hosts
	}
	if hosts := hostList(f.TokenRealmHosts); len(hosts) > 0 {
		u.TokenRealmHosts = hosts
	}

	r.Policy = []string{}
	for _, name := range order {
		if slices.Contains(f.Policy, name) {
			r.Policy = append(r.Policy, name)
		}
	}
	for _, rule := range rules {
		if slices.Contains(f.Policy, rule.Name) && !slices.Contains(r.Policy, rule.Name) {
			r.Policy = append(r.Policy, rule.Name)
		}
	}
	for _, name := range f.Policy {
		if !slices.ContainsFunc(rules, func(x admin.Rule) bool { return x.Name == name }) {
			errs["policy"] = fmt.Sprintf("%q is not a rule of this server", name)
		}
	}

	if base != nil && fromEnv {
		// The credentials the edit keeps are not on the form. (A named
		// one is, and is bound to the hosts its file lists.) Changing
		// where they are sent (the upstream's URL, or the hosts a bearer
		// token is fetched from with the username and password) is
		// therefore refused here: the JSON editor shows the block.
		const msg = "this repository has upstream credentials, which this form does not show; " +
			"change where they are sent in the JSON editor, where the credentials block is visible"
		// Compared as stored, with defaults applied: a blank URL is the
		// format's default (go, cargo, maven), which is no change for a
		// repository already on it and a change for any other.
		eff := r.WithDefaults().Upstream
		if eff.URL != base.Config.Upstream.URL {
			errs["url"] = msg
		}
		if !slices.Equal(eff.TokenRealmHosts, base.Config.Upstream.TokenRealmHosts) {
			errs["token_realm_hosts"] = msg
		}
	}

	switch f.DryRun {
	case "", dryInherit:
	case dryOn, dryOff:
		v := f.DryRun == dryOn
		r.DryRun = &v
	default:
		errs["dry_run"] = "choose inherit, on or off"
	}
	var old *bool
	if base != nil {
		old = base.Config.AnonymousRead
	}
	r.AnonymousRead = anonymousChoice(f.AnonymousRead, old, errs)
	return r, errs
}

// anonymousChoice is the anonymous_read a form's choice sets. A form sent
// without the field (a page loaded before an upgrade) keeps old, the
// repository's present setting, so it never opens a closed repository.
func anonymousChoice(choice string, old *bool, errs map[string]string) *bool {
	switch choice {
	case "":
		return old
	case dryInherit:
		return nil
	case dryOn, dryOff:
		v := choice == dryOn
		return &v
	}
	errs["anonymous_read"] = "choose inherit, on or off"
	return nil
}

// hostList splits a host list as typed: one host per line, or separated
// by commas or spaces.
func hostList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// formErrors spreads a write's error over the form: each validation
// problem next to its field, the rest (and problems on settings the form
// does not show) in general.
func formErrors(err error) (fields map[string]string, general []string) {
	return spreadErrors(err, fieldKey)
}

// spreadErrors spreads a refused write over a form: each validation problem
// at the field key names for its path, and the rest, for which key returns
// "", in general.
func spreadErrors(err error, key func(path string) string) (fields map[string]string, general []string) {
	fields = map[string]string{}
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		return fields, []string{api.Status(err).Message}
	}
	for _, fe := range fes {
		k := key(fe.Path)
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

// shortDuration formats d as the file would be written by hand: 24h, 5m,
// 1h30m, 90s, 0.
func shortDuration(d time.Duration) string {
	if d == 0 {
		return "0"
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// ruleForm is the new/edit rule form as submitted, every value as typed.
type ruleForm struct {
	Name, Type, MinAge, OnError string
	DryRun                      bool
	// Stages are the ticked stages, none for every one; Packages the
	// package patterns, one on a line, empty for every package.
	Stages   []string
	Packages string
	// Params is the type's parameter block as JSON (config.RuleType.Block),
	// edited as text as the JSON repository form is.
	Params string
	// Version is the version an edit form was rendered from.
	Version string
}

// ruleFields are the rule form's field names, which are also the paths of
// a rule's validation errors (config.MergeRuntimeRule). An error inside a
// parameter block (its path starts with the block's key) belongs to the
// params field.
var ruleFields = []string{"name", "type", "min_age", "on_error", "dry_run", "stages", "packages", "params"}

// ruleTypes are the types a runtime rule may have: the registered ones,
// less those only the configuration file may use (config.RuleType.FileOnly).
func ruleTypes() []string { return config.RuntimeRuleTypes() }

// ruleBlocks are the parameter block keys of the rule types the form
// offers, in their order; empty when no type has a block, and the form
// then shows no parameters field.
func ruleBlocks() []string { return ruleBlocksOf(ruleTypes()) }

// ruleBlocksOf are the parameter block keys of types, in their order.
func ruleBlocksOf(types []string) []string {
	var blocks []string
	for _, name := range types {
		if t, _ := config.LookupRuleType(name); t.Block != "" {
			blocks = append(blocks, t.Block)
		}
	}
	return blocks
}

// onErrorChoices are the values of a rule's on_error.
var onErrorChoices = []string{config.FailClosed, config.FailOpen}

// readRuleForm reads the submitted rule form.
func readRuleForm(v url.Values) ruleForm {
	get := func(k string) string { return strings.TrimSpace(v.Get(k)) }
	return ruleForm{Name: get("name"), Type: get("type"), MinAge: get("min_age"), OnError: get("on_error"),
		DryRun: get("dry_run") == dryOn, Stages: v["stages"], Packages: get("packages"), Params: get("params"), Version: get("version")}
}

// formFromRule fills the edit form with a rule's effective configuration.
func formFromRule(r admin.Rule) ruleForm {
	f := ruleForm{Name: r.Name, Type: r.Config.Type, OnError: r.Config.OnError, DryRun: r.Config.DryRun,
		Stages: r.Config.Stages, Packages: strings.Join(r.Config.Packages, "\n"), Version: strconv.FormatInt(r.Version, 10)}
	if r.Config.MinAge != 0 {
		f.MinAge = shortDuration(r.Config.MinAge.Std())
	}
	// A stored rule's block encodes; an error leaves the field empty and
	// the service's validation says what is missing on save.
	f.Params, _ = config.MarshalRuleParamsJSON(r.Config)
	return f
}

// spec builds the rule the form describes. A minimum age that does not
// parse and a parameter block that does not decode are field errors;
// everything else is left to the service's validation, which uses the
// file's rules.
func (f ruleForm) spec() (config.Rule, map[string]string) {
	errs := map[string]string{}
	r := config.Rule{Name: f.Name, Type: f.Type, OnError: f.OnError, DryRun: f.DryRun}
	// Nothing ticked and nothing typed is not narrowed: a form has no way
	// to send an empty list, which the configuration refuses.
	if len(f.Stages) > 0 {
		r.Stages = f.Stages
	}
	if ps := strings.Fields(f.Packages); len(ps) > 0 {
		r.Packages = ps
	}
	if f.MinAge != "" {
		d, err := config.ParseDuration(f.MinAge)
		if err != nil {
			errs["min_age"] = "must be a duration such as 72h or 7d"
		}
		r.MinAge = d
	}
	p, err := config.ParseRuleParams(f.Type, []byte(f.Params))
	if err != nil {
		errs["params"] = strings.TrimPrefix(err.Error(), config.ErrInvalid.Error()+": ")
	}
	r.Params = p
	return r, errs
}

// ruleFormErrors spreads a rule write's error over the rule form, as
// formErrors does for the remote form.
func ruleFormErrors(err error) (fields map[string]string, general []string) {
	fields = map[string]string{}
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		return fields, []string{api.Status(err).Message}
	}
	// Every type's block: a file rule's edit may use a file-only type.
	blocks := ruleBlocksOf(config.RuleTypes())
	for _, fe := range fes {
		k := fe.Path
		msg := fe.Msg
		if head, _, _ := strings.Cut(k, "."); slices.Contains(blocks, head) {
			k, msg = "params", fe.Path+": "+fe.Msg
		} else if head, _, list := strings.Cut(k, "["); list && (head == "stages" || head == "packages") {
			k = head
		}
		switch {
		case !slices.Contains(ruleFields, k):
			general = append(general, fe.Path+": "+fe.Msg)
		case fields[k] != "":
			fields[k] += "; " + msg
		default:
			fields[k] = msg
		}
	}
	return fields, general
}
