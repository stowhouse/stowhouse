package config

import (
	"fmt"
	"net/mail"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Notification defaults and bounds (ADR 0146).
const (
	defaultSMTPPort              = 587
	defaultSMTPTimeout           = 30 * time.Second
	defaultNotificationRateLimit = 30

	// MaxNotificationRules bounds notifications.rules: like a webhook, a
	// rule costs a row for every event it wants.
	MaxNotificationRules = 20
	// MaxNotificationRecipients bounds a rule's to, and the recipients one
	// mail goes to.
	MaxNotificationRecipients = 50

	minNotificationDigest = time.Minute
	maxNotificationDigest = 24 * time.Hour
)

// SMTP TLS modes.
const (
	SMTPTLSStartTLS = "starttls"
	SMTPTLSImplicit = "implicit"
	SMTPTLSNone     = "none"
)

// NotificationRoles are the repository roles a rule may name.
var NotificationRoles = []string{"reader", "publisher", "maintainer"}

// Notifications sends mail about events (ADR 0146): the events of
// webhooks, through the same outbox with the same retries. File only,
// applied on restart: a rule sends data to addresses of its author's
// choice. It needs a metadata store with an outbox (Postgres).
type Notifications struct {
	// SMTP is the mail server. Required with Rules.
	SMTP SMTP `yaml:"smtp"`
	// RateLimit is how many mails one address gets in an hour from one
	// replica; what is over it is not sent to that address, and counted.
	// 1 to 1000. YAML key rate_limit. Default 30.
	RateLimit int `yaml:"rate_limit"`
	// Rules say which events go to whom. None, the default, sends nothing.
	// At most MaxNotificationRules.
	Rules []NotificationRule `yaml:"rules"`
}

// SMTP is the mail server notifications are sent through.
type SMTP struct {
	// Host is the server's name, Port its port. Default port 587.
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	// TLS is "starttls" (the default: the connection is upgraded, and the
	// mail is not sent when the server does not offer it), "implicit" (TLS
	// from the first byte, usually port 465) or "none" (no encryption; a
	// password is then refused unless the host is a loopback address).
	TLS string `yaml:"tls"`
	// Username signs in with AUTH PLAIN, or LOGIN where the server offers
	// only that. Empty: no authentication.
	Username string `yaml:"username"`
	// PasswordEnv names the environment variable, and PasswordFile the
	// file (read for each connection), holding the password. Exactly one
	// with Username.
	PasswordEnv  string `yaml:"password_env,omitempty"`
	PasswordFile string `yaml:"password_file,omitempty"`
	// From is the sender's address, as in "stowhouse <noreply@example.com>".
	// Required.
	From string `yaml:"from"`
	// Timeout bounds one mail; 5s to 5m. Default 30s.
	Timeout Duration `yaml:"timeout"`
}

// NotificationRule sends the events it selects to its recipients.
type NotificationRule struct {
	// Name identifies the rule in the UI, metrics and the outbox, where
	// its deliveries are those of "mail:<name>"; a repository name's
	// syntax, unique. Required.
	Name string `yaml:"name"`
	// Events, Repositories and MinSeverity select events as a webhook's do.
	Events       []string `yaml:"events"`
	Repositories []string `yaml:"repositories,omitempty"`
	MinSeverity  string   `yaml:"min_severity"`
	// To are fixed addresses.
	To []string `yaml:"to,omitempty"`
	// Roles sends to the users who hold one of these roles on a
	// repository of the event through a role binding of their own (ADR
	// 0063), and have an address. From NotificationRoles.
	Roles []string `yaml:"roles,omitempty"`
	// Actor sends to the user who caused the event, the publisher of a
	// package.published, when they are a user with an address.
	Actor bool `yaml:"actor,omitempty"`
	// Digest, when set, gathers the rule's events and sends one mail for
	// them every so often, aligned to the clock; 1m to 24h. Default 0: a
	// mail for each event.
	Digest Duration `yaml:"digest,omitempty"`
	// MaxAttempts and MaxPending are a webhook's. Defaults 12 and 10000.
	MaxAttempts int `yaml:"max_attempts"`
	MaxPending  int `yaml:"max_pending"`
}

func defaultNotifications() Notifications {
	return Notifications{RateLimit: defaultNotificationRateLimit,
		SMTP: SMTP{Port: defaultSMTPPort, TLS: SMTPTLSStartTLS, Timeout: Duration(defaultSMTPTimeout)}}
}

type notificationRuleFields NotificationRule

// UnmarshalYAML implements yaml.Unmarshaler, filling the defaults first.
func (r *NotificationRule) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[notificationRuleFields]()); err != nil {
		return err
	}
	v := notificationRuleFields{MinSeverity: defaultWebhookMinSeverity, MaxAttempts: defaultWebhookMaxAttempts, MaxPending: defaultWebhookMaxPending}
	if err := n.Decode(&v); err != nil {
		return err
	}
	*r = NotificationRule(v)
	return nil
}

// Webhook returns the rule as the webhook its deliveries are stored as.
func (r NotificationRule) Webhook() Webhook {
	return Webhook{Name: NotificationPrefix + r.Name, Events: r.Events, Repositories: r.Repositories, MinSeverity: r.MinSeverity,
		Timeout: Duration(defaultWebhookTimeout), MaxAttempts: r.MaxAttempts, MaxPending: r.MaxPending}
}

// NotificationPrefix begins the outbox name of a rule's deliveries. No
// webhook's name has a colon.
const NotificationPrefix = "mail:"

func (v *validator) notifications(n *Notifications, baseURL string) {
	if len(n.Rules) == 0 && n.SMTP.Host == "" {
		return
	}
	s := &n.SMTP
	if s.Host == "" || !isToken(s.Host) || strings.ContainsAny(s.Host, "/:@") && !strings.Contains(s.Host, "::") {
		v.add("notifications.smtp.host", "required with notifications.rules: the mail server's name, without a port")
	}
	if s.Port < 1 || s.Port > 65535 {
		v.add("notifications.smtp.port", "must be from 1 to 65535, got %d", s.Port)
	}
	if s.TLS != SMTPTLSStartTLS && s.TLS != SMTPTLSImplicit && s.TLS != SMTPTLSNone {
		v.add("notifications.smtp.tls", "must be starttls, implicit or none, got %q", s.TLS)
	}
	switch {
	case s.Username == "" && (s.PasswordEnv != "" || s.PasswordFile != ""):
		v.add("notifications.smtp.username", "required with a password")
	case s.Username != "" && (s.PasswordEnv == "") == (s.PasswordFile == ""):
		v.add("notifications.smtp", "set exactly one of password_env and password_file with username")
	case s.PasswordEnv != "" && !isEnvName(s.PasswordEnv):
		v.add("notifications.smtp.password_env", "%q is not an environment variable name", s.PasswordEnv)
	case s.PasswordFile != "" && !isToken(s.PasswordFile):
		v.add("notifications.smtp.password_file", "%q must be a path with no whitespace or control characters", s.PasswordFile)
	case s.Username != "" && s.TLS == SMTPTLSNone && s.Host != "localhost" && s.Host != "127.0.0.1" && s.Host != "::1":
		v.add("notifications.smtp.tls", "none would send the password in the clear; it is allowed only to a loopback host")
	}
	if !isToken(strings.ReplaceAll(s.Username, " ", "")) && s.Username != "" {
		v.add("notifications.smtp.username", "must have no control characters")
	}
	if a, err := mail.ParseAddress(s.From); err != nil || !mailAddress(a.Address) || strings.ContainsAny(s.From, "\r\n") {
		v.add("notifications.smtp.from", "required: the sender's address, as in \"stowhouse <noreply@example.com>\"")
	}
	if d := s.Timeout.Std(); d < 5*time.Second || d > 5*time.Minute {
		v.add("notifications.smtp.timeout", "must be from 5s to 5m, got %s", s.Timeout)
	}
	if n.RateLimit < 1 || n.RateLimit > 1000 {
		v.add("notifications.rate_limit", "must be from 1 to 1000, got %d", n.RateLimit)
	}
	if len(n.Rules) > MaxNotificationRules {
		v.add("notifications.rules", "lists %d rules, at most %d", len(n.Rules), MaxNotificationRules)
	}
	if len(n.Rules) > 0 && baseURL == "" {
		v.add("notifications.rules", "need server.base_url: a mail links to the UI")
	}
	seen := map[string]bool{}
	for i := range n.Rules {
		r := &n.Rules[i]
		path := fmt.Sprintf("notifications.rules[%d]", i)
		if msg := checkName(r.Name); msg != "" {
			v.add(path+".name", "%s", msg)
		} else if seen[r.Name] {
			v.add(path+".name", "%q is used twice", r.Name)
		}
		seen[r.Name] = true
		w := r.Webhook()
		w.URL = "https://mail.invalid/"
		v.webhook(path, &w)
		if len(r.To) == 0 && len(r.Roles) == 0 && !r.Actor {
			v.add(path, "has no recipient: set to, roles or actor")
		}
		if len(r.To) > MaxNotificationRecipients {
			v.add(path+".to", "lists %d addresses, at most %d", len(r.To), MaxNotificationRecipients)
		}
		for j, a := range r.To {
			switch p := fmt.Sprintf("%s.to[%d]", path, j); {
			case !mailAddress(a):
				v.add(p, "%q is not a mail address (only the address, no name)", a)
			case slices.Contains(r.To[:j], a):
				v.add(p, "%q is listed twice", a)
			}
		}
		for j, role := range r.Roles {
			switch p := fmt.Sprintf("%s.roles[%d]", path, j); {
			case !slices.Contains(NotificationRoles, role):
				v.add(p, "must be one of %q, got %q", NotificationRoles, role)
			case slices.Contains(r.Roles[:j], role):
				v.add(p, "%q is listed twice", role)
			}
		}
		if d := r.Digest.Std(); d != 0 && (d < minNotificationDigest || d > maxNotificationDigest) {
			v.add(path+".digest", "must be from %s to %s, or unset, got %s", minNotificationDigest, maxNotificationDigest, r.Digest)
		}
	}
}

// mailAddress reports whether s is a bare mail address that is safe as an
// SMTP recipient: one line, no angle brackets, a local part and a domain.
func mailAddress(s string) bool {
	if len(s) > 254 || strings.ContainsAny(s, " \t\r\n<>,;\"()") || !isToken(s) {
		return false
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	return at > 0 && at < len(s)-1
}

// MailAddress reports whether s is an address a notification may go to.
func MailAddress(s string) bool { return mailAddress(s) }
