package config

import (
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Webhook defaults and bounds (ADR 0068).
const (
	defaultWebhookRetention     = 168 * time.Hour
	defaultWebhookRefusalWindow = time.Hour
	defaultWebhookTimeout       = 10 * time.Second
	defaultWebhookMaxAttempts   = 12
	defaultWebhookMaxPending    = 10000
	defaultWebhookMinSeverity   = "high"

	// MaxWebhookEndpoints bounds webhooks.endpoints: every change of
	// content writes one row for each that wants it.
	MaxWebhookEndpoints = 20
	// MaxWebhookTimeout bounds an endpoint's timeout.
	MaxWebhookTimeout = time.Minute
	// MaxWebhookAttempts bounds an endpoint's max_attempts.
	MaxWebhookAttempts = 30
	// MaxWebhookPending bounds an endpoint's max_pending, which every
	// change that causes an event counts up to.
	MaxWebhookPending = 100000

	minWebhookRetention     = time.Hour
	minWebhookRefusalWindow = time.Minute
	maxWebhookRefusalWindow = 24 * time.Hour
	minWebhookTimeout       = time.Second
)

// WebhookEvents are the event types a webhook may subscribe to.
var WebhookEvents = []string{"package.published", "package.deleted", "package.promoted", "release.promoted", "package.refused", "finding.detected",
	// ADR 0146.
	"repository.created", "repository.changed", "repository.deleted", "policy.rule_changed",
	"approval.granted", "approval.revoked", "approval.expired", "package.properties_changed",
	"trash.moved", "trash.restored", "trash.purged", "build.recorded", "release.created",
	"token.created", "token.rotated", "token.revoked", "token.expiring",
	"user.created", "user.disabled", "user.enabled", "user.deleted", "user.locked_out",
	"group.members_changed", "role_binding.changed", "retention.finished", "inspection.finished",
	"upstream.breaker_opened", "upstream.breaker_closed", "quota.threshold_crossed"}

// MaxWebhookTemplate bounds a webhook's body_template.
const MaxWebhookTemplate = 4 << 10

// MaxRuntimeWebhooks bounds the webhooks made at runtime (ADR 0146).
const MaxRuntimeWebhooks = 50

// WebhookSeverities are the values of min_severity, least severe first.
var WebhookSeverities = []string{"unknown", "negligible", "low", "medium", "high", "critical"}

// Webhooks configures signed HTTP deliveries of events (ADR 0068). It is
// read from the file only and applied on restart: a webhook sends data to
// a host of its author's choice and names a server secret.
type Webhooks struct {
	// Retention is how long a finished delivery is kept, and can be
	// redelivered; at least 1h and at least RefusalWindow. YAML key retention. Default 168h.
	Retention Duration `yaml:"retention"`
	// RefusalWindow is the time in which refusals of one package by one
	// rule in one repository are one package.refused event; 1m to 24h.
	// YAML key refusal_window. Default 1h.
	RefusalWindow Duration `yaml:"refusal_window"`
	// Endpoints are the webhooks; none, the default, sends and stores
	// nothing. At most MaxWebhookEndpoints. YAML key endpoints.
	Endpoints []Webhook `yaml:"endpoints"`
	// Runtime lets admins make webhooks through the admin API and the UI
	// (ADR 0146). YAML key runtime.
	Runtime WebhooksRuntime `yaml:"runtime"`
}

// WebhooksRuntime configures webhooks made at runtime (ADR 0146), which
// are kept in the database beside those of Endpoints. Their signing
// secrets are sealed with a key the database does not hold.
type WebhooksRuntime struct {
	// Enabled turns them on. Default false.
	Enabled bool `yaml:"enabled"`
	// KeyEnvs names one or two environment variables, each holding the
	// base64 of 32 random bytes. The first seals the signing secrets;
	// both open them, so that a key can be replaced. Required with
	// Enabled. YAML key key_envs.
	KeyEnvs []string `yaml:"key_envs,omitempty"`
}

// Webhook is one receiver of events.
type Webhook struct {
	// Name identifies the webhook in the API, the UI, metrics and the
	// outbox; a repository name's syntax, unique. Required.
	Name string `yaml:"name"`
	// URL receives the POST requests: https, or http with
	// AllowPrivateAddresses. Its path and query may hold a token, so they
	// are never shown; user info is refused. Required.
	URL string `yaml:"url"`
	// Events are the event types sent, from WebhookEvents. Required.
	Events []string `yaml:"events"`
	// Repositories limits the events to those repositories; an entry may
	// be a pattern with "*" and "?" (ADR 0146). An event about no
	// repository, a user's or a token's, is then not sent. Default
	// (empty): every repository, those created at runtime included.
	Repositories []string `yaml:"repositories,omitempty"`
	// MinSeverity is the least severity a finding.detected event is sent
	// for, from WebhookSeverities. Default high.
	MinSeverity string `yaml:"min_severity"`
	// SecretEnv names the environment variable, and SecretFile the file,
	// holding the secret deliveries are signed with. The file is read for
	// every delivery. Exactly one is required.
	SecretEnv  string `yaml:"secret_env,omitempty"`
	SecretFile string `yaml:"secret_file,omitempty"`
	// AllowPrivateAddresses lets the webhook connect to loopback, private
	// and link-local addresses, and use http. Default false.
	AllowPrivateAddresses bool `yaml:"allow_private_addresses,omitempty"`
	// Timeout bounds one attempt; 1s to MaxWebhookTimeout. Default 10s.
	Timeout Duration `yaml:"timeout"`
	// MaxAttempts is how many attempts a delivery gets before it is dead;
	// 1 to MaxWebhookAttempts. Default 12, about half a day.
	MaxAttempts int `yaml:"max_attempts"`
	// BodyTemplate, when set, is a Go text/template that makes the body
	// from the event, for receivers that want their own shape (a chat's
	// incoming webhook). Its output must be JSON. At most
	// MaxWebhookTemplate bytes. YAML key body_template. Default: the
	// event as documented.
	BodyTemplate string `yaml:"body_template,omitempty"`
	// MaxPending bounds the deliveries waiting for the webhook; events
	// beyond it are dropped and counted. 100 to MaxWebhookPending.
	// Default 10000.
	MaxPending int `yaml:"max_pending"`
}

func defaultWebhooks() Webhooks {
	return Webhooks{Retention: Duration(defaultWebhookRetention), RefusalWindow: Duration(defaultWebhookRefusalWindow)}
}

// webhookFields has Webhook's fields without its UnmarshalYAML method.
type webhookFields Webhook

// UnmarshalYAML implements yaml.Unmarshaler, filling the defaults before
// decoding so an explicit zero is refused by Validate.
func (w *Webhook) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[webhookFields]()); err != nil {
		return err
	}
	v := webhookFields{MinSeverity: defaultWebhookMinSeverity, Timeout: Duration(defaultWebhookTimeout),
		MaxAttempts: defaultWebhookMaxAttempts, MaxPending: defaultWebhookMaxPending}
	if err := n.Decode(&v); err != nil {
		return err
	}
	*w = Webhook(v)
	return nil
}

// webhooks validates the webhooks block.
func (v *validator) webhooks(w *Webhooks) {
	retentionOK := v.gcAtLeast("webhooks.retention", w.Retention, minWebhookRetention)
	switch d := w.RefusalWindow.Std(); {
	case d < minWebhookRefusalWindow || d > maxWebhookRefusalWindow:
		v.add("webhooks.refusal_window", "must be from %s to %s, got %s", minWebhookRefusalWindow, maxWebhookRefusalWindow, w.RefusalWindow)
	case retentionOK && w.RefusalWindow > w.Retention:
		v.add("webhooks.refusal_window", "must be at most retention (%s), got %s", w.Retention, w.RefusalWindow)
	}
	if len(w.Endpoints) > MaxWebhookEndpoints {
		v.add("webhooks.endpoints", "lists %d webhooks, at most %d", len(w.Endpoints), MaxWebhookEndpoints)
	}
	seen := map[string]bool{}
	for i := range w.Endpoints {
		e := &w.Endpoints[i]
		path := fmt.Sprintf("webhooks.endpoints[%d]", i)
		if msg := checkName(e.Name); msg != "" {
			v.add(path+".name", "%s", msg)
		} else if seen[e.Name] {
			v.add(path+".name", "%q is used twice", e.Name)
		}
		seen[e.Name] = true
		v.webhook(path, e)
		v.webhookSecret(path, e)
	}
	rt := &w.Runtime
	switch {
	case !rt.Enabled && len(rt.KeyEnvs) > 0:
		v.add("webhooks.runtime.key_envs", "is set but webhooks.runtime.enabled is false")
	case rt.Enabled && (len(rt.KeyEnvs) < 1 || len(rt.KeyEnvs) > 2):
		v.add("webhooks.runtime.key_envs", "name one or two environment variables, each holding the base64 of 32 random bytes: "+
			"the signing secrets of webhooks made at runtime are sealed with the first")
	}
	for i, env := range rt.KeyEnvs {
		switch p := fmt.Sprintf("webhooks.runtime.key_envs[%d]", i); {
		case !isEnvName(env):
			v.add(p, "%q is not an environment variable name", env)
		case slices.Contains(rt.KeyEnvs[:i], env):
			v.add(p, "%q is listed twice", env)
		}
	}
}

// ValidateRuntimeWebhook checks a webhook made at runtime (ADR 0146) and
// returns what is wrong with it, by field. Such a webhook has no secret
// reference, its secret being stored, and may not allow private addresses.
func ValidateRuntimeWebhook(e *Webhook) []string {
	v := &validator{}
	if msg := checkName(e.Name); msg != "" {
		v.add("name", "%s", msg)
	}
	if e.SecretEnv != "" || e.SecretFile != "" {
		v.add("secret", "a webhook made at runtime names no environment variable or file")
	}
	if e.AllowPrivateAddresses {
		v.add("allow_private_addresses", "only a webhook of the configuration file may allow private addresses")
	}
	v.webhook("", e)
	out := make([]string, len(v.errs))
	for i, err := range v.errs {
		out[i] = strings.TrimPrefix(err.Error(), ".")
	}
	return out
}

// DefaultWebhook returns a webhook with the defaults of an endpoint.
func DefaultWebhook() Webhook {
	return Webhook{MinSeverity: defaultWebhookMinSeverity, Timeout: Duration(defaultWebhookTimeout),
		MaxAttempts: defaultWebhookMaxAttempts, MaxPending: defaultWebhookMaxPending}
}

// checkRepositoryPattern returns what is wrong with s as a repository's
// name or a pattern of one with "*" and "?", or "".
func checkRepositoryPattern(s string) string {
	if !strings.ContainsAny(s, "*?") {
		return checkName(s)
	}
	if strings.ContainsAny(s, `[]\`) {
		return "a pattern has only * and ? as wildcards"
	}
	if strings.Trim(s, "*?") == "" {
		return "a pattern of only wildcards selects every repository: leave repositories empty for that"
	}
	return checkName(strings.NewReplacer("*", "a", "?", "a").Replace(s))
}

func (v *validator) webhook(path string, e *Webhook) {
	if msg := checkWebhookURL(e.URL, e.AllowPrivateAddresses); msg != "" {
		v.add(path+".url", "%s", msg)
	}
	if len(e.Events) == 0 {
		v.add(path+".events", "required: list the event types to send")
	}
	for i, ev := range e.Events {
		switch p := fmt.Sprintf("%s.events[%d]", path, i); {
		case !slices.Contains(WebhookEvents, ev):
			v.add(p, "%q is not an event type; the types are %q", ev, WebhookEvents)
		case slices.Contains(e.Events[:i], ev):
			v.add(p, "%q is listed twice", ev)
		}
	}
	for i, r := range e.Repositories {
		p := fmt.Sprintf("%s.repositories[%d]", path, i)
		if msg := checkRepositoryPattern(r); msg != "" {
			v.add(p, "%s", msg)
		} else if slices.Contains(e.Repositories[:i], r) {
			v.add(p, "%q is listed twice", r)
		}
	}
	if !slices.Contains(WebhookSeverities, e.MinSeverity) {
		v.add(path+".min_severity", "must be one of %q, got %q", WebhookSeverities, e.MinSeverity)
	}
	if e.BodyTemplate != "" {
		if _, err := ParseWebhookTemplate(e.BodyTemplate); err != nil {
			v.add(path+".body_template", "%v", err)
		}
	}
	if d := e.Timeout.Std(); d < minWebhookTimeout || d > MaxWebhookTimeout {
		v.add(path+".timeout", "must be from %s to %s, got %s", minWebhookTimeout, MaxWebhookTimeout, e.Timeout)
	}
	if e.MaxAttempts < 1 || e.MaxAttempts > MaxWebhookAttempts {
		v.add(path+".max_attempts", "must be from 1 to %d, got %d", MaxWebhookAttempts, e.MaxAttempts)
	}
	if e.MaxPending < 100 || e.MaxPending > MaxWebhookPending {
		v.add(path+".max_pending", "must be from 100 to %d, got %d", MaxWebhookPending, e.MaxPending)
	}
}

// webhookSecret checks the secret reference of a webhook of the file.
func (v *validator) webhookSecret(path string, e *Webhook) {
	switch {
	case (e.SecretEnv == "") == (e.SecretFile == ""):
		v.add(path, "set exactly one of secret_env and secret_file: every delivery is signed")
	case e.SecretEnv != "" && !isEnvName(e.SecretEnv):
		v.add(path+".secret_env", "%q is not an environment variable name", e.SecretEnv)
	case e.SecretFile != "" && !isToken(e.SecretFile):
		v.add(path+".secret_file", "%q must be a path with no whitespace or control characters", e.SecretFile)
	}
}

// checkWebhookURL is checkURL for a webhook, whose query may be needed.
// Its messages do not repeat the URL, which may hold a token.
func checkWebhookURL(s string, private bool) string {
	if s == "" {
		return "required"
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || !isToken(s):
		return "is not a valid URL"
	case u.Scheme != "http" && u.Scheme != "https":
		return "must be an https URL"
	case u.Hostname() == "" || u.Opaque != "":
		return "has no host"
	case u.User != nil:
		return "must not contain user info; the receiver authenticates a delivery by its signature"
	case u.Fragment != "":
		return "must not contain a fragment"
	case u.Scheme == "http" && !private:
		return "must be https (http only with allow_private_addresses, for a receiver on your own network)"
	}
	return ""
}
