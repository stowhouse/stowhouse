package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Mail notifications (ADR 0146). A notification rule is a hook whose
// deliveries are mails: the store writes them to the outbox as it writes
// a webhook's, and they are retried, die and are pruned the same way.
// Who gets a mail is decided when it is sent, not when the event is
// written, so that a change of roles applies to what still waits.

const (
	// digestBatch is how many deliveries one claim of a digest takes, and
	// digestBatches how many claims one digest mail holds.
	digestBatch   = 100
	digestBatches = 10
	// digestListed is how many events a digest lists; the rest are counted.
	digestListed = 50
	digestCheck  = 15 * time.Second
	maxSubject   = 150
	// maxLimited bounds the addresses the rate limit remembers.
	maxLimited = 10000
)

// RecipientQuery asks who gets the mail of an event for a rule.
type RecipientQuery struct {
	Rule config.NotificationRule
	// Repositories and Actor are the event's.
	Repositories []string
	Actor        string
}

// setupMail makes the hooks of the notification rules.
func (s *Service) setupMail() error {
	n := s.o.Notifications
	if len(n.Rules) == 0 {
		return nil
	}
	m, err := newMailer(n.SMTP, s.o.Getenv, s.o.ReadFile)
	if err != nil {
		return fmt.Errorf("notifications: %w", err)
	}
	m.dial = s.o.MailDial
	s.mailer = m
	for i := range n.Rules {
		r := n.Rules[i]
		c := r.Webhook()
		c.Timeout = n.SMTP.Timeout
		s.fixed = append(s.fixed, &hook{c: c, minSeverity: meta.SeverityRank(c.MinSeverity), mail: &r})
	}
	return nil
}

// mailEvent is a delivery's body as a mail needs it.
type mailEvent struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Time         time.Time      `json:"time"`
	Repositories []string       `json:"repositories"`
	Actor        string         `json:"actor"`
	Data         map[string]any `json:"data"`
}

func parseMailEvent(body []byte) (mailEvent, error) {
	var e mailEvent
	if err := json.Unmarshal(body, &e); err != nil {
		return mailEvent{}, errors.New("the delivery's body is not an event")
	}
	return e, nil
}

// sendMail sends one mail for ds, the deliveries of the rule h: one event,
// or a digest of several. It returns nil also when nobody is left to send
// to: a rule whose recipients are gone must not retry for half a day.
func (s *Service) sendMail(ctx context.Context, h *hook, ds []meta.WebhookDelivery) error {
	events := make([]mailEvent, 0, len(ds))
	for _, d := range ds {
		e, err := parseMailEvent(d.Body)
		if err != nil {
			return err
		}
		events = append(events, e)
	}
	rcpts, err := s.recipients(ctx, h, events)
	if err != nil {
		return fmt.Errorf("find the recipients: %w", err)
	}
	rcpts = s.limit(h, rcpts)
	if len(rcpts) == 0 {
		s.o.Metrics.mail(h.c.Name, "no_recipient", 1)
		return nil
	}
	subject, text := mailText(events, s.o.BaseURL, h.mail.Name)
	id := events[0].ID
	if len(events) > 1 {
		id = fmt.Sprintf("digest-%d-%s", len(events), id)
	}
	msg := buildMessage(s.o.Notifications.SMTP.From, s.mailer.from, subject, text, id, s.o.Now())
	accepted, err := s.mailer.send(ctx, rcpts, msg)
	if err != nil {
		return err
	}
	s.o.Metrics.mail(h.c.Name, "sent", accepted)
	s.o.Metrics.mail(h.c.Name, "refused", len(rcpts)-accepted)
	return nil
}

// recipients are the addresses the mail of events goes to: the rule's
// own, and those the server finds for its roles and the events' actors.
func (s *Service) recipients(ctx context.Context, h *hook, events []mailEvent) ([]string, error) {
	out := slices.Clone(h.mail.To)
	if (len(h.mail.Roles) > 0 || h.mail.Actor) && s.o.Recipients != nil {
		seen := map[string]bool{}
		for _, e := range events {
			key := e.Actor + "\x00" + strings.Join(e.Repositories, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			more, err := s.o.Recipients(ctx, RecipientQuery{Rule: *h.mail, Repositories: e.Repositories, Actor: e.Actor})
			if err != nil {
				return nil, err
			}
			out = append(out, more...)
		}
	}
	var clean []string
	for _, a := range out {
		// An address from the user table is not one the configuration
		// checked: one that is not plainly an address is left out.
		if config.MailAddress(a) && !slices.Contains(clean, a) {
			clean = append(clean, a)
		}
	}
	if len(clean) > config.MaxNotificationRecipients {
		s.o.Metrics.mail(h.c.Name, "over_recipient_bound", len(clean)-config.MaxNotificationRecipients)
		clean = clean[:config.MaxNotificationRecipients]
	}
	return clean, nil
}

// mailLimit counts the mails each address got in the current hour, on
// this replica.
type mailLimit struct {
	mu   sync.Mutex
	hour int64
	n    map[string]int
}

// limit returns the addresses of rcpts that have not had rate_limit mails
// this hour, and counts this one for them.
func (s *Service) limit(h *hook, rcpts []string) []string {
	l := &s.mailLimit
	l.mu.Lock()
	defer l.mu.Unlock()
	if hour := s.o.Now().Unix() / 3600; hour != l.hour || l.n == nil || len(l.n) > maxLimited {
		l.hour, l.n = hour, map[string]int{}
	}
	out := rcpts[:0:0]
	for _, a := range rcpts {
		key := strings.ToLower(a)
		if l.n[key] >= s.o.Notifications.RateLimit {
			s.o.Metrics.mail(h.c.Name, "rate_limited", 1)
			continue
		}
		l.n[key]++
		out = append(out, a)
	}
	return out
}

// mailText returns the subject and the plain text of the mail about
// events. It holds what the events hold, which is no secret, and a link
// to the UI.
func mailText(events []mailEvent, baseURL, rule string) (subject, text string) {
	var b strings.Builder
	link := strings.TrimRight(baseURL, "/") + "/ui/webhooks"
	if len(events) == 1 {
		e := events[0]
		subject = "[stowhouse] " + e.Type + summary(e)
		writeEvent(&b, e)
	} else {
		byType := map[string]int{}
		for _, e := range events {
			byType[e.Type]++
		}
		types := make([]string, 0, len(byType))
		for t := range byType {
			types = append(types, t)
		}
		sort.Strings(types)
		subject = fmt.Sprintf("[stowhouse] %d events", len(events))
		if len(types) == 1 {
			subject = fmt.Sprintf("[stowhouse] %d %s events", len(events), types[0])
		}
		fmt.Fprintf(&b, "%d events since the last digest:\n", len(events))
		for _, t := range types {
			fmt.Fprintf(&b, "  %-28s %d\n", t, byType[t])
		}
		for i, e := range events {
			if i == digestListed {
				fmt.Fprintf(&b, "\n... and %d more.\n", len(events)-digestListed)
				break
			}
			b.WriteString("\n----\n")
			writeEvent(&b, e)
		}
	}
	fmt.Fprintf(&b, "\n-- \nSent by stowhouse for the notification rule %q.\nDeliveries: %s\n", rule, link)
	return subject, b.String()
}

// summary is what an event is about, for a subject.
func summary(e mailEvent) string {
	var parts []string
	for _, k := range []string{"name", "repository", "id", "username"} {
		if v, ok := e.Data[k].(string); ok && v != "" {
			parts = append(parts, v)
			break
		}
	}
	if v, ok := e.Data["version"].(string); ok && v != "" {
		parts = append(parts, v)
	}
	if len(parts) == 0 {
		return ""
	}
	out := ": " + strings.Join(parts, " ")
	if len(e.Repositories) == 1 && !strings.Contains(out, e.Repositories[0]) {
		out += " in " + e.Repositories[0]
	}
	return out
}

func writeEvent(b *strings.Builder, e mailEvent) {
	fmt.Fprintf(b, "Event:        %s\nTime:         %s\nActor:        %s\n", e.Type, e.Time.UTC().Format(time.RFC3339), e.Actor)
	if len(e.Repositories) > 0 {
		fmt.Fprintf(b, "Repositories: %s\n", strings.Join(first(e.Repositories, 10), ", "))
	}
	fmt.Fprintf(b, "Event id:     %s\n\n", e.ID)
	writeValue(b, "", e.Data, 0)
}

// writeValue writes v as indented "key: value" lines, lists cut at 20.
func writeValue(b *strings.Builder, key string, v any, depth int) {
	indent := strings.Repeat("  ", depth)
	switch v := v.(type) {
	case map[string]any:
		if key != "" {
			fmt.Fprintf(b, "%s%s:\n", indent, key)
			depth++
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeValue(b, k, v[k], depth)
		}
	case []any:
		scalar := true
		for _, x := range v {
			switch x.(type) {
			case map[string]any, []any:
				scalar = false
			}
		}
		if scalar {
			parts := make([]string, 0, len(v))
			for _, x := range first(v, 20) {
				parts = append(parts, fmt.Sprint(x))
			}
			if len(v) > 20 {
				parts = append(parts, fmt.Sprintf("... (%d in all)", len(v)))
			}
			fmt.Fprintf(b, "%s%s: %s\n", indent, key, strings.Join(parts, ", "))
			return
		}
		fmt.Fprintf(b, "%s%s:\n", indent, key)
		for i, x := range v {
			if i == 20 {
				fmt.Fprintf(b, "%s  ... (%d in all)\n", indent, len(v))
				break
			}
			fmt.Fprintf(b, "%s  -\n", indent)
			writeValue(b, "", x, depth+2)
		}
	case nil:
	default:
		fmt.Fprintf(b, "%s%s: %v\n", indent, key, oneLine(fmt.Sprint(v)))
	}
}

func oneLine(s string) string {
	return clip(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, s))
}

// buildMessage returns the message: headers and a quoted-printable plain
// text. The recipients are in the envelope only, so no recipient learns
// of another. Nothing an event holds reaches a header but the subject,
// which is made one line and encoded.
func buildMessage(from, fromAddr, subject, text, id string, now time.Time) []byte {
	subject = oneLine(subject)
	if len(subject) > maxSubject {
		subject = strings.ToValidUTF8(subject[:maxSubject], "") + "..."
	}
	domain := "localhost"
	if at := strings.LastIndexByte(fromAddr, '@'); at >= 0 {
		domain = fromAddr[at+1:]
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", oneLine(from))
	b.WriteString("To: undisclosed-recipients:;\r\n")
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s.%d@%s>\r\n", headerToken(id), now.UnixNano(), headerToken(domain))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\nX-Auto-Response-Suppress: All\r\n\r\n")
	q := quotedprintable.NewWriter(&b)
	_, _ = q.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")))
	_ = q.Close()
	return b.Bytes()
}

// headerToken keeps the letters, digits, dots and dashes of s.
func headerToken(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return -1
	}, s)
}

// runDigests sends the digest of every rule that has one when its
// interval ends, until ctx ends. The intervals are aligned to the clock,
// so replicas send at the same moment and each sends what it claimed.
func (s *Service) runDigests(ctx context.Context) {
	last := map[string]time.Time{}
	s.every(ctx, digestCheck, func() {
		for _, h := range s.hooks() {
			if h.mail == nil || h.mail.Digest == 0 {
				continue
			}
			window := s.o.Now().UTC().Truncate(h.mail.Digest.Std())
			if prev, ok := last[h.c.Name]; !ok {
				// The first digest is at the end of the interval the
				// replica started in.
				last[h.c.Name] = window
				continue
			} else if !window.After(prev) {
				continue
			}
			last[h.c.Name] = window
			s.digest(ctx, h)
		}
	})
}

// digest sends one mail for the deliveries of h that are due.
func (s *Service) digest(ctx context.Context, h *hook) {
	var ds []meta.WebhookDelivery
	for i := 0; i < digestBatches && ctx.Err() == nil; i++ {
		more, err := s.o.Outbox.ClaimWebhookDeliveries(ctx, h.c.Name, digestBatch, h.c.MaxAttempts, lease(h.c))
		if err != nil {
			s.o.Logger.Warn("webhook: claim deliveries", "webhook", h.c.Name, "err", err)
			break
		}
		ds = append(ds, more...)
		if len(more) < digestBatch {
			break
		}
	}
	if len(ds) == 0 {
		return
	}
	start := time.Now()
	err := s.sendMail(ctx, h, ds)
	took := time.Since(start)
	for _, d := range ds {
		s.finish(ctx, h, d, 0, err, took)
	}
}

// Subscription is a notification rule that sends to someone.
type Subscription struct {
	Rule         string
	Events       []string
	Repositories []string
	MinSeverity  string
	Digest       time.Duration
	// Why says how the rule reaches them: "address", "role" or "actor".
	Why []string
}

// Subscriptions returns the notification rules that can send mail to the
// user with the address email who holds roles (repository roles, by
// name) on some repository: what a user sees as their subscriptions.
func (s *Service) Subscriptions(email string, roles []string) []Subscription {
	var out []Subscription
	for _, r := range s.o.Notifications.Rules {
		var why []string
		if email != "" && slices.ContainsFunc(r.To, func(a string) bool { return strings.EqualFold(a, email) }) {
			why = append(why, "address")
		}
		if email != "" && slices.ContainsFunc(r.Roles, func(role string) bool { return slices.Contains(roles, role) }) {
			why = append(why, "role")
		}
		if email != "" && r.Actor {
			why = append(why, "actor")
		}
		if len(why) > 0 {
			out = append(out, Subscription{Rule: r.Name, Events: r.Events, Repositories: r.Repositories, MinSeverity: r.MinSeverity,
				Digest: r.Digest.Std(), Why: why})
		}
	}
	return out
}
