// Package webhook sends signed HTTP deliveries of events: publishes,
// deletions, promotions, refusals and findings (ADR 0068).
//
// The Service has two halves. As the metadata store's meta.WebhookSource it
// turns a change of content into the deliveries it causes, which the store
// writes in the change's own transaction. Run then sends what the outbox
// holds, on every replica, until each delivery is accepted or dead.
//
// A receiver may get an event more than once, and events in any order. A
// body holds no credential, and a secret appears in no log line, error,
// API answer or metric.
package webhook

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/mfa"
	"github.com/stowhouse/stowhouse/internal/netguard"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Errors of the admin operations.
var (
	// ErrUnknown is wrapped by errors for a webhook that is not in the
	// configuration.
	ErrUnknown = errors.New("no such webhook")
	// ErrFull is returned for a test event the full outbox has no room for.
	ErrFull = errors.New("the webhook has as many deliveries waiting as max_pending allows")
)

// Options configure a Service.
type Options struct {
	// Outbox and Config are required.
	Outbox meta.WebhookOutbox
	Config config.Webhooks
	// Ecosystem returns a repository's ecosystem, or "" when it has none.
	// It must not use the store.
	Ecosystem func(repo string) string
	// Audit records test events and redeliveries. Nil records nothing.
	Audit   *audit.Recorder
	Metrics *Metrics
	Logger  *slog.Logger
	// Jobs records each prune (ADR 0116). Nil records none.
	Jobs *jobs.Recorder
	// Transport is the base of the HTTP transport. Nil means a clone of
	// http.DefaultTransport.
	Transport *http.Transport

	// Runtime stores the webhooks made at runtime and Keys seals their
	// signing secrets (ADR 0146); nil for none. Reload is how often they
	// are read again; zero means 5s.
	Runtime meta.RuntimeWebhooks
	Keys    *mfa.Keyring
	Reload  time.Duration
	// Notifications are the mail rules, BaseURL the server's own address
	// for the link in a mail, and Recipients finds the addresses of a
	// rule's roles and actor; nil finds none.
	Notifications config.Notifications
	BaseURL       string
	Recipients    func(ctx context.Context, q RecipientQuery) ([]string, error)
	// MailDial replaces the dialer of the SMTP connection in tests.
	MailDial func(ctx context.Context, network, addr string) (net.Conn, error)

	// Now, Getenv and ReadFile replace time.Now, os.Getenv and os.ReadFile
	// in tests; Poll and Backoff the time between looks at the outbox and
	// before attempt n+1; Resolver the one the address check uses.
	Now      func() time.Time
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
	Poll     time.Duration
	Backoff  func(attempts int) time.Duration
	Resolver netguard.Resolver
}

// hook is a webhook with its client, or a notification rule (ADR 0146),
// whose deliveries are mails.
type hook struct {
	c           config.Webhook
	client      *http.Client
	minSeverity int
	// runtime is set for a webhook made at runtime, whose signing key is
	// key and whose definition has version.
	runtime bool
	key     []byte
	version int64
	// tmpl makes the body, when the webhook has a body_template.
	tmpl *template.Template
	// mail is set for a notification rule.
	mail *config.NotificationRule
}

func (h *hook) wants(event string) bool { return slices.Contains(h.c.Events, event) }

func (h *hook) covers(repo string) bool {
	if len(h.c.Repositories) == 0 {
		return true
	}
	for _, p := range h.c.Repositories {
		if p == repo {
			return true
		}
		if strings.ContainsAny(p, "*?") {
			if ok, _ := path.Match(p, repo); ok {
				return true
			}
		}
	}
	return false
}

// Service implements webhooks. It is safe for concurrent use.
type Service struct {
	o Options
	// fixed are the webhooks of the configuration file and the
	// notification rules; all is those and the ones made at runtime, as
	// last read.
	fixed    []*hook
	all      atomic.Pointer[[]*hook]
	refusals refusals
	// busy has the names of the hooks a drain is running for.
	busy sync.Map
	// runtimeMu serialises reloads; runtimeGen is the generation all has.
	runtimeMu   sync.Mutex
	runtimeGen  int64
	runtimeRead bool
	mailer      *mailer
	mailLimit   mailLimit
}

// hooks returns the webhooks and rules as last read.
func (s *Service) hooks() []*hook { return *s.all.Load() }

var _ meta.WebhookSource = (*Service)(nil)

// New returns a Service. It fails when a webhook's secret cannot be read,
// so a missing secret stops the start and not the deliveries.
func New(o Options) (*Service, error) {
	if o.Outbox == nil {
		return nil, errors.New("webhook: Options.Outbox is required")
	}
	if o.Ecosystem == nil {
		o.Ecosystem = func(string) string { return "" }
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.ReadFile == nil {
		o.ReadFile = os.ReadFile
	}
	if o.Poll <= 0 {
		o.Poll = time.Second
	}
	if o.Reload <= 0 {
		o.Reload = 5 * time.Second
	}
	if o.Backoff == nil {
		o.Backoff = backoff
	}
	s := &Service{o: o, refusals: refusals{pending: map[refusalKey]*refusal{}, seen: map[refusalKey]time.Time{}}}
	for _, c := range o.Config.Endpoints {
		if _, err := s.secret(c); err != nil {
			return nil, fmt.Errorf("webhook %s: %w", c.Name, err)
		}
		h, err := s.newHook(c)
		if err != nil {
			return nil, fmt.Errorf("webhook %s: %w", c.Name, err)
		}
		s.fixed = append(s.fixed, h)
	}
	if err := s.setupMail(); err != nil {
		return nil, err
	}
	s.all.Store(&s.fixed)
	return s, nil
}

func (s *Service) newHook(c config.Webhook) (*hook, error) {
	h := &hook{c: c, client: newClient(s.o.Transport, c), minSeverity: meta.SeverityRank(c.MinSeverity)}
	if c.BodyTemplate != "" {
		t, err := config.ParseWebhookTemplate(c.BodyTemplate)
		if err != nil {
			return nil, fmt.Errorf("body_template %w", err)
		}
		h.tmpl = t
	}
	return h, nil
}

// WantsEvent implements meta.WebhookSource.
func (s *Service) WantsEvent(t string) bool {
	return slices.ContainsFunc(s.hooks(), func(h *hook) bool { return h.wants(t) })
}

// PlanEvent implements meta.WebhookSource.
func (s *Service) PlanEvent(ctx context.Context, e meta.StoreEvent) []meta.WebhookEnqueue {
	p := Payload{Version: PayloadVersion, ID: e.ID, Type: e.Type, Time: s.o.Now().UTC(), Actor: actor(ctx, e.Actor)}
	if p.ID == "" {
		p.ID = newID()
	}
	var out []meta.WebhookEnqueue
	for _, h := range s.hooks() {
		if !h.wants(e.Type) {
			continue
		}
		p.Repositories = nil
		for _, r := range e.Repos {
			if h.covers(r) {
				p.Repositories = append(p.Repositories, r)
			}
		}
		// An event about no repository goes to the webhooks for all.
		if len(p.Repositories) == 0 && (len(e.Repos) > 0 || len(h.c.Repositories) > 0) {
			continue
		}
		switch e.Type {
		case meta.EventFinding:
			d := findingData(e, h.minSeverity)
			if len(d.Findings) == 0 {
				continue
			}
			p.Data, p.Repositories = d, first(p.Repositories, maxRepos)
		case meta.EventReleasePromoted:
			// Of a release's repositories only those the webhook is for.
			p.Data, p.Repositories = ReleaseData{Name: e.Name, Version: e.Version}, first(p.Repositories, maxRepos)
		case meta.EventPublished, meta.EventDeleted, meta.EventPromoted:
			p.Repositories = e.Repos
			p.Data = packageData(e, s.o.Ecosystem(e.Repos[0]))
		default:
			if e.Data == nil {
				continue
			}
			p.Data, p.Repositories = e.Data, first(p.Repositories, maxRepos)
		}
		out = s.plan(out, h, p, h.c.MaxPending)
	}
	return out
}

// Emit writes the event e, which belongs to no transaction of the store:
// something a replica noticed. With e.ID set, replicas that notice the
// same thing write one delivery.
func (s *Service) Emit(ctx context.Context, e meta.StoreEvent) error {
	if !s.WantsEvent(e.Type) {
		return nil
	}
	ds := s.PlanEvent(ctx, e)
	if len(ds) == 0 {
		return nil
	}
	out, err := s.o.Outbox.EnqueueWebhooks(ctx, ds)
	if err != nil {
		return err
	}
	for i, d := range ds {
		s.Enqueued(d, out[i])
	}
	return nil
}

// plan appends the delivery of p to h, or counts it as dropped when it
// cannot be made to fit.
func (s *Service) plan(out []meta.WebhookEnqueue, h *hook, p Payload, maxPending int) []meta.WebhookEnqueue {
	body := render(p)
	if body != nil && h.tmpl != nil {
		var err error
		if body, err = renderTemplate(h.tmpl, body); err != nil {
			s.o.Metrics.drop(h.c.Name, "template")
			s.o.Logger.Warn("webhook: event dropped: its body_template failed", "webhook", h.c.Name, "event", p.Type, "err", err)
			return out
		}
	}
	if body == nil {
		s.o.Metrics.drop(h.c.Name, "too_large")
		s.o.Logger.Warn("webhook: event dropped: its body is too large", "webhook", h.c.Name, "event", p.Type)
		return out
	}
	return append(out, meta.WebhookEnqueue{Webhook: h.c.Name, EventID: p.ID, Event: p.Type, Body: body, MaxPending: maxPending})
}

// Enqueued implements meta.WebhookSource.
func (s *Service) Enqueued(d meta.WebhookEnqueue, o meta.EnqueueOutcome) {
	switch o {
	case meta.EnqueueStored:
		s.o.Metrics.event(d.Webhook, d.Event)
	case meta.EnqueueFull:
		s.o.Metrics.drop(d.Webhook, "outbox_full")
		s.o.Logger.Warn("webhook: event dropped: the outbox is full", "webhook", d.Webhook, "event", d.Event)
	case meta.EnqueueDuplicate:
	}
}

// actor says who is acting: named by the store's caller, or the caller of
// the admin API or UI, or of a registry endpoint. Nobody anonymous changes
// content, so a context that names no one is a background job's.
func actor(ctx context.Context, named string) string {
	if named != "" {
		return named
	}
	if id, ok := session.IdentityFrom(ctx); ok && id.Principal != "" {
		return id.Principal
	}
	if p := auth.Principal(ctx); p != auth.Anonymous {
		return p
	}
	return meta.AuditPrincipalSystem
}

func newID() string { return "evt_" + rand.Text() }

// Info describes a configured webhook.
type Info struct {
	Name string
	// Target is the URL's scheme and host: its path and query may hold a
	// token.
	Target                string
	Events, Repositories  []string
	MinSeverity           string
	AllowPrivateAddresses bool
	// Source is "file" for a webhook of the configuration file, "runtime"
	// for one made through the admin API (Version is then its
	// definition's) and "notification" for a notification rule, which
	// sends mail. Template reports a body_template.
	Source   string
	Version  int64
	Template bool
	meta.WebhookStats
}

// Sources of a webhook.
const (
	SourceFile         = "file"
	SourceRuntime      = "runtime"
	SourceNotification = "notification"
)

func (h *hook) info(st meta.WebhookStats) Info {
	i := Info{Name: h.c.Name, Target: target(h.c.URL), Events: h.c.Events, Repositories: h.c.Repositories,
		MinSeverity: h.c.MinSeverity, AllowPrivateAddresses: h.c.AllowPrivateAddresses, Source: SourceFile,
		Version: h.version, Template: h.tmpl != nil, WebhookStats: st}
	switch {
	case h.mail != nil:
		i.Source, i.Target = SourceNotification, "mail"
	case h.runtime:
		i.Source = SourceRuntime
	}
	return i
}

// Webhooks returns the configured webhooks with their counts, in the order
// of the configuration.
func (s *Service) Webhooks(ctx context.Context) ([]Info, error) {
	st, err := s.stats(ctx)
	if err != nil {
		return nil, err
	}
	hooks := s.hooks()
	out := make([]Info, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, h.info(st[h.c.Name]))
	}
	return out, nil
}

func (s *Service) stats(ctx context.Context) (map[string]meta.WebhookStats, error) {
	hooks := s.hooks()
	names := make([]string, len(hooks))
	for i, h := range hooks {
		names[i] = h.c.Name
	}
	return s.o.Outbox.WebhookStats(ctx, names)
}

func target(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (s *Service) hook(name string) (*hook, error) {
	for _, h := range s.hooks() {
		if h.c.Name == name {
			return h, nil
		}
	}
	return nil, fmt.Errorf("webhook %q: %w", name, ErrUnknown)
}

// Deliveries returns deliveries without their bodies, newest first,
// including those of webhooks no longer configured.
func (s *Service) Deliveries(ctx context.Context, f meta.WebhookFilter) ([]meta.WebhookDelivery, error) {
	return s.o.Outbox.ListWebhookDeliveries(ctx, f)
}

// Delivery returns one delivery with its body.
func (s *Service) Delivery(ctx context.Context, id int64) (meta.WebhookDelivery, error) {
	return s.o.Outbox.GetWebhookDelivery(ctx, id)
}

// Redeliver sends a finished delivery again for principal: the same event with the same
// ID. It wraps meta.ErrConflict for one still pending and ErrUnknown for
// one whose webhook is gone.
func (s *Service) Redeliver(ctx context.Context, principal string, id int64) (meta.WebhookDelivery, error) {
	d, err := s.o.Outbox.GetWebhookDelivery(ctx, id)
	if err != nil {
		return meta.WebhookDelivery{}, err
	}
	if _, err := s.hook(d.Webhook); err != nil {
		return meta.WebhookDelivery{}, err
	}
	if d, err = s.o.Outbox.RedeliverWebhook(ctx, id); err != nil {
		return meta.WebhookDelivery{}, err
	}
	s.record(ctx, principal, meta.ActionWebhookRedeliver, d.Webhook, fmt.Sprintf("delivery %d, event %s", d.ID, d.EventID))
	return d, nil
}

func (s *Service) record(ctx context.Context, principal, action, name, reason string) {
	if s.o.Audit == nil {
		return
	}
	if err := s.o.Audit.Activity(ctx, audit.Request{Principal: principal}, audit.Activity{Action: action,
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemWebhook, Name: name}, Reason: reason}); err != nil {
		s.o.Logger.Warn("webhook: audit failed", "err", err)
	}
}

// Test queues a webhook.test event for the webhook, for principal, and
// returns its ID.
func (s *Service) Test(ctx context.Context, principal, name string) (string, error) {
	h, err := s.hook(name)
	if err != nil {
		return "", err
	}
	p := Payload{Version: PayloadVersion, ID: newID(), Type: meta.EventTest, Time: s.o.Now().UTC(), Repositories: []string{},
		Actor: principal, Data: TestData{Webhook: name, Message: "This is a test event. Nothing happened."}}
	ds := s.plan(nil, h, p, h.c.MaxPending)
	if len(ds) == 0 {
		return "", fmt.Errorf("webhook %q: test payload could not be rendered", name)
	}
	out, err := s.o.Outbox.EnqueueWebhooks(ctx, ds)
	if err != nil {
		return "", err
	}
	if len(out) == 0 {
		return "", fmt.Errorf("webhook %q: enqueue returned no outcome", name)
	}
	s.Enqueued(ds[0], out[0])
	if out[0] == meta.EnqueueFull {
		return "", fmt.Errorf("webhook %q: %w", name, ErrFull)
	}
	s.record(ctx, principal, meta.ActionWebhookTest, name, "event "+p.ID)
	return p.ID, nil
}
