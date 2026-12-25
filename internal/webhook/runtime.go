package webhook

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

// Webhooks made at runtime (ADR 0146). They live in the database beside
// those of the configuration file, which they cannot shadow. A replica
// reads them again when their generation changes. A runtime webhook never
// reaches a private address and always uses https; its signing secret is
// sealed with a key of webhooks.runtime.key_envs and is never returned.

// Errors of the runtime operations.
var (
	// ErrRuntimeDisabled: webhooks.runtime.enabled is false.
	ErrRuntimeDisabled = errors.New("webhooks made at runtime are not enabled (webhooks.runtime.enabled)")
	// ErrFileDefined: the webhook is one of the configuration file.
	ErrFileDefined = errors.New("the webhook is defined in the configuration file and changes only there")
)

// InvalidError says what is wrong with a definition, by field.
type InvalidError struct{ Problems []string }

func (e *InvalidError) Error() string {
	return "the webhook is not valid: " + strings.Join(e.Problems, "; ")
}

// Definition is a runtime webhook as an admin writes it.
type Definition struct {
	Name string `json:"-"`
	// URL is write-only: it is never returned, as its path and query may
	// hold a token. Empty on an update keeps the stored one.
	URL          string   `json:"url"`
	Events       []string `json:"events"`
	Repositories []string `json:"repositories,omitempty"`
	MinSeverity  string   `json:"min_severity,omitempty"`
	BodyTemplate string   `json:"body_template,omitempty"`
	// Timeout is in seconds; zero means the default, as for MaxAttempts
	// and MaxPending.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	MaxAttempts    int `json:"max_attempts,omitempty"`
	MaxPending     int `json:"max_pending,omitempty"`
}

func (d Definition) webhook() config.Webhook {
	c := config.DefaultWebhook()
	c.Name, c.URL, c.Events, c.Repositories, c.BodyTemplate = d.Name, d.URL, d.Events, d.Repositories, d.BodyTemplate
	if d.MinSeverity != "" {
		c.MinSeverity = d.MinSeverity
	}
	if d.TimeoutSeconds != 0 {
		c.Timeout = config.Duration(time.Duration(d.TimeoutSeconds) * time.Second)
	}
	if d.MaxAttempts != 0 {
		c.MaxAttempts = d.MaxAttempts
	}
	if d.MaxPending != 0 {
		c.MaxPending = d.MaxPending
	}
	return c
}

func definitionOf(c config.Webhook) Definition {
	// A timeout is at most a minute; anything else is not shown as one.
	timeout := 0
	if secs := int64(c.Timeout.Std() / time.Second); secs > 0 && secs <= 3600 {
		timeout = int(secs)
	}
	return Definition{Name: c.Name, URL: c.URL, Events: c.Events, Repositories: c.Repositories, MinSeverity: c.MinSeverity,
		BodyTemplate: c.BodyTemplate, TimeoutSeconds: timeout, MaxAttempts: c.MaxAttempts, MaxPending: c.MaxPending}
}

// RuntimeEnabled reports whether webhooks can be made at runtime.
func (s *Service) RuntimeEnabled() bool { return s.o.Runtime != nil && s.o.Keys != nil }

// GetDefinition returns the definition of a runtime webhook without its
// URL, and its version.
func (s *Service) GetDefinition(name string) (Definition, int64, error) {
	h, err := s.hook(name)
	switch {
	case err != nil:
		return Definition{}, 0, err
	case !h.runtime:
		return Definition{}, 0, fmt.Errorf("webhook %q: %w", name, ErrFileDefined)
	}
	d := definitionOf(h.c)
	d.URL = ""
	return d, h.version, nil
}

// check validates d and resolves its URL's host: a runtime webhook is
// refused when saved, not only when sent, if it names an internal address.
func (s *Service) check(ctx context.Context, d Definition) (config.Webhook, error) {
	c := d.webhook()
	if problems := config.ValidateRuntimeWebhook(&c); len(problems) > 0 {
		return c, &InvalidError{Problems: problems}
	}
	if slices.ContainsFunc(s.fixed, func(h *hook) bool { return h.c.Name == c.Name }) {
		return c, fmt.Errorf("webhook %q: %w", c.Name, ErrFileDefined)
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := netguard.CheckURL(cctx, s.o.Resolver, c.URL); err != nil {
		if errors.Is(err, netguard.ErrBlocked) {
			return c, &InvalidError{Problems: []string{"url: the host is a loopback, private or otherwise internal address; " +
				"only a webhook of the configuration file may reach one"}}
		}
		return c, &InvalidError{Problems: []string{"url: the host does not resolve"}}
	}
	return c, nil
}

// sealSecret returns the sealed form of secret, or of a new random one
// when secret is "", and that new one, which the caller shows once.
func (s *Service) sealSecret(name, secret string) (sealed []byte, generated string, err error) {
	if secret == "" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, "", err
		}
		generated = secretPrefix + base64.StdEncoding.EncodeToString(raw)
		secret = generated
	}
	if len(secret) > maxSecretBytes {
		return nil, "", &InvalidError{Problems: []string{fmt.Sprintf("secret: is longer than %d bytes", maxSecretBytes)}}
	}
	if _, err := parseSecret(secret); err != nil {
		return nil, "", &InvalidError{Problems: []string{"secret: " + err.Error()}}
	}
	if sealed, err = s.o.Keys.SealWebhookSecret(name, []byte(secret)); err != nil {
		return nil, "", err
	}
	return sealed, generated, nil
}

// Create makes a runtime webhook for principal. With secret "" it makes
// the signing secret and returns it: the only time it is shown.
func (s *Service) Create(ctx context.Context, principal string, d Definition, secret string) (Info, string, error) {
	if !s.RuntimeEnabled() {
		return Info{}, "", ErrRuntimeDisabled
	}
	c, err := s.check(ctx, d)
	if err != nil {
		return Info{}, "", err
	}
	sealed, generated, err := s.sealSecret(c.Name, secret)
	if err != nil {
		return Info{}, "", err
	}
	spec, err := json.Marshal(definitionOf(c))
	if err != nil {
		return Info{}, "", err
	}
	w, err := s.o.Runtime.CreateRuntimeWebhook(ctx, meta.RuntimeWebhook{Name: c.Name, Spec: spec, Secret: sealed,
		UpdatedBy: principal, UpdatedAt: s.o.Now()}, config.MaxRuntimeWebhooks)
	if err != nil {
		return Info{}, "", err
	}
	s.record(ctx, principal, meta.ActionWebhookCreate, c.Name, describe(c))
	return s.reloaded(ctx, w.Name, w.Version), generated, nil
}

// Update replaces the definition of the runtime webhook d.Name at version
// for principal. An empty d.URL keeps the URL. The secret is kept unless
// rotate is set: then secret replaces it, or a new one that is returned.
func (s *Service) Update(ctx context.Context, principal string, d Definition, version int64, rotate bool, secret string) (Info, string, error) {
	if !s.RuntimeEnabled() {
		return Info{}, "", ErrRuntimeDisabled
	}
	h, err := s.hook(d.Name)
	if err != nil {
		// Perhaps made on another replica a moment ago.
		if rerr := s.Reload(ctx); rerr != nil {
			return Info{}, "", rerr
		}
		if h, err = s.hook(d.Name); err != nil {
			return Info{}, "", err
		}
	}
	if !h.runtime {
		return Info{}, "", fmt.Errorf("webhook %q: %w", d.Name, ErrFileDefined)
	}
	if d.URL == "" {
		d.URL = h.c.URL
	}
	c, err := s.check(ctx, d)
	if err != nil {
		return Info{}, "", err
	}
	w := meta.RuntimeWebhook{Name: c.Name, Version: version, UpdatedBy: principal, UpdatedAt: s.o.Now()}
	var generated string
	if rotate {
		if w.Secret, generated, err = s.sealSecret(c.Name, secret); err != nil {
			return Info{}, "", err
		}
	}
	if w.Spec, err = json.Marshal(definitionOf(c)); err != nil {
		return Info{}, "", err
	}
	if w, err = s.o.Runtime.UpdateRuntimeWebhook(ctx, w); err != nil {
		return Info{}, "", err
	}
	reason := describe(c)
	if rotate {
		reason += "; the signing secret was replaced"
	}
	s.record(ctx, principal, meta.ActionWebhookUpdate, c.Name, reason)
	return s.reloaded(ctx, w.Name, w.Version), generated, nil
}

// Delete deletes the runtime webhook name at version for principal. What
// waits for it is not sent, and is pruned.
func (s *Service) Delete(ctx context.Context, principal, name string, version int64) error {
	if !s.RuntimeEnabled() {
		return ErrRuntimeDisabled
	}
	if slices.ContainsFunc(s.fixed, func(h *hook) bool { return h.c.Name == name }) {
		return fmt.Errorf("webhook %q: %w", name, ErrFileDefined)
	}
	if err := s.o.Runtime.DeleteRuntimeWebhook(ctx, name, version); err != nil {
		return err
	}
	s.record(ctx, principal, meta.ActionWebhookDelete, name, "")
	if err := s.Reload(ctx); err != nil {
		s.o.Logger.Warn("webhook: read the webhooks made at runtime", "err", err)
	}
	return nil
}

// describe says what a webhook is for an audit entry, without its URL's
// path or query.
func describe(c config.Webhook) string {
	return clip(fmt.Sprintf("to %s; events %s; repositories %s", target(c.URL), strings.Join(c.Events, ","),
		strings.Join(c.Repositories, ",")))
}

// reloaded reads the webhooks again and returns the one just written.
func (s *Service) reloaded(ctx context.Context, name string, version int64) Info {
	if err := s.Reload(ctx); err != nil {
		s.o.Logger.Warn("webhook: read the webhooks made at runtime", "err", err)
	}
	if h, err := s.hook(name); err == nil {
		return h.info(meta.WebhookStats{})
	}
	return Info{Name: name, Source: SourceRuntime, Version: version}
}

// Reload reads the runtime webhooks if they changed since the last time.
// A webhook that cannot be used (its secret does not open with the keys
// here, its definition is not valid any more) is left out and logged: the
// others still send.
func (s *Service) Reload(ctx context.Context) error {
	if !s.RuntimeEnabled() {
		return nil
	}
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	gen, err := s.o.Runtime.RuntimeWebhookGeneration(ctx)
	if err != nil {
		return err
	}
	if gen == s.runtimeGen && s.runtimeRead {
		return nil
	}
	ws, gen, err := s.o.Runtime.ListRuntimeWebhooks(ctx)
	if err != nil {
		return err
	}
	old := map[string]*hook{}
	for _, h := range s.hooks() {
		if h.runtime {
			old[h.c.Name] = h
		}
	}
	all := slices.Clone(s.fixed)
	for _, w := range ws {
		if prev := old[w.Name]; prev != nil && prev.version == w.Version {
			all = append(all, prev)
			delete(old, w.Name)
			continue
		}
		h, err := s.runtimeHook(w)
		if err != nil {
			s.o.Logger.Error("webhook: a webhook made at runtime cannot be used and sends nothing", "webhook", w.Name, "err", err)
			continue
		}
		all = append(all, h)
	}
	for _, h := range old {
		h.client.CloseIdleConnections()
	}
	s.all.Store(&all)
	s.runtimeGen, s.runtimeRead = gen, true
	return nil
}

func (s *Service) runtimeHook(w meta.RuntimeWebhook) (*hook, error) {
	var d Definition
	if err := json.Unmarshal(w.Spec, &d); err != nil {
		return nil, errors.New("its stored definition is not JSON")
	}
	d.Name = w.Name
	c := d.webhook()
	if problems := config.ValidateRuntimeWebhook(&c); len(problems) > 0 {
		return nil, &InvalidError{Problems: problems}
	}
	if slices.ContainsFunc(s.fixed, func(h *hook) bool { return h.c.Name == c.Name }) {
		return nil, errors.New("the configuration file now has a webhook of this name")
	}
	secret, err := s.o.Keys.OpenWebhookSecret(w.Name, w.Secret)
	if err != nil {
		return nil, errors.New("its signing secret does not open with the keys of webhooks.runtime.key_envs")
	}
	key, err := parseSecret(string(secret))
	if err != nil {
		return nil, fmt.Errorf("its signing secret %w", err)
	}
	h, err := s.newHook(c)
	if err != nil {
		return nil, err
	}
	h.runtime, h.key, h.version = true, key, w.Version
	return h, nil
}
