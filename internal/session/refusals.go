package session

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Anyone who reaches the sign-in form can have a sign-in refused, so refusals
// are not audited one by one (ADR 0085). Within refusalWindow a replica
// records the first refusal of each kind at once and, at the end, one event
// with the number of the others. Of each refusalGroup it tells refusalRows
// kinds apart; what is beyond them is one number.
const (
	refusalWindow = 10 * time.Minute
	refusalRows   = 50
	// refusalClients bounds how many addresses one count tells apart.
	refusalClients = 100
)

// refusalGroup is a share of the refusals with rows of its own, so that a
// flood of made-up usernames does not hide guesses at a real account, nor
// either of them a lockout.
type refusalGroup int

const (
	refusedUnnamed refusalGroup = iota // no user of this server is concerned
	refusedUser                        // a user is
	refusedLockout                     // a user is locked out
	refusalGroups
)

// unknownUser is the Coordinates.Name of an event about nobody this server
// has a user for. What was typed as the username is never recorded, nor a
// hash of it: it may be a password.
const unknownUser = "unknown"

// maxAuditSubject bounds a subject in an audit event, in bytes: what OpenID
// Connect allows a sub claim.
const maxAuditSubject = 255

// userEvent is an audit event about a user signing in or out.
type userEvent struct {
	action string
	// principal is who proved to be somebody: auth.Anonymous for a refused
	// password, whoever's account it was tried on.
	principal string
	// name is the user concerned: userName or unknownUser.
	name     string
	clientIP string
	reason   string
}

// userName is a user's Coordinates.Name: a local user's principal, and the ID
// of an SSO user, whose subject may be no valid name.
func userName(u meta.User) string {
	switch {
	case u.ID == 0:
		return unknownUser
	case u.Kind == meta.UserLocal:
		return LocalPrincipal(u.Username)
	}
	return strconv.FormatInt(u.ID, 10)
}

// auditSubject is a subject as audit events have it: as it is, unless it is
// longer than OpenID Connect allows or has characters that do not print.
func auditSubject(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
	if len(s) > maxAuditSubject {
		s = strings.ToValidUTF8(s[:maxAuditSubject], "")
	}
	return s
}

// auditUser records e, logging a failure to: like every audit write it does
// not change the answer.
func (m *Manager) auditUser(ctx context.Context, e userEvent, attrs ...slog.Attr) {
	if m.audit == nil {
		return
	}
	if err := m.audit.Activity(ctx, audit.Request{ClientIP: e.clientIP, Principal: e.principal}, audit.Activity{
		Action: e.action, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemUser, Name: e.name}, Reason: e.reason, Attrs: attrs,
	}); err != nil {
		m.log.LogAttrs(ctx, slog.LevelError, "session: audit user event", slog.String("action", e.action), slog.String("error", err.Error()))
	}
}

// refuse records a refused single sign-on or directory sign-in. subject is
// empty while nobody has proved to be somebody; u is the zero User for a
// person without one.
func (m *Manager) refuse(r *http.Request, p provider, subject string, u meta.User, why string) {
	e := userEvent{action: meta.ActionUserSignInRefuse, principal: auth.Anonymous, name: userName(u),
		clientIP: audit.ClientIP(r, m.trusted), reason: p.via + ": " + why}
	if subject != "" {
		e.principal = p.principal(subject)
	}
	group := refusedUnnamed
	if u.ID != 0 {
		group = refusedUser
	}
	m.refused.note(r.Context(), group, e, "")
}

// ssoErrors are the error codes RFC 6749 (4.1.2.1) and OpenID Connect Core
// (3.1.2.6) let a provider answer with. The code is in the callback's query,
// which the browser can change, so no other is recorded.
var ssoErrors = map[string]bool{
	"invalid_request": true, "unauthorized_client": true, "access_denied": true, "unsupported_response_type": true,
	"invalid_scope": true, "server_error": true, "temporarily_unavailable": true, "interaction_required": true,
	"login_required": true, "account_selection_required": true, "consent_required": true, "invalid_request_uri": true,
	"invalid_request_object": true, "request_not_supported": true, "request_uri_not_supported": true,
	"registration_not_supported": true,
}

func ssoError(code string) string {
	if ssoErrors[code] {
		return code
	}
	return "another error"
}

// refusals records refused sign-ins and lockouts within the bounds above. It
// is per replica and in memory: what a crash loses is the numbers of the
// window, not the first of each kind.
type refusals struct {
	record func(ctx context.Context, e userEvent, attrs ...slog.Attr)
	now    func() time.Time
	window time.Duration
	rows   int

	// writing is held while a window's numbers are recorded, so that Close
	// waits for a flush the timer began.
	writing sync.Mutex

	mu     sync.Mutex
	start  time.Time   // of the window
	timer  *time.Timer // ends it; nil while there is none
	counts map[userEvent]*refusalCount
	order  []*refusalCount // the values of counts, oldest first
	rest   [refusalGroups]*refusalCount
	listed [refusalGroups]int
}

// refusalCount counts the refusals of one kind that got no event of their
// own.
type refusalCount struct {
	e       userEvent
	n       int
	clients map[string]bool
}

func (c *refusalCount) add(ip string) {
	c.n++
	if c.clients == nil {
		c.clients = make(map[string]bool)
	}
	if len(c.clients) < refusalClients {
		c.clients[ip] = true
	}
}

func newRefusals(record func(context.Context, userEvent, ...slog.Attr), now func() time.Time) *refusals {
	return &refusals{record: record, now: now, window: refusalWindow, rows: refusalRows, counts: make(map[userEvent]*refusalCount)}
}

// note records e at once or counts it. Refusals of a user are one kind
// whatever address they come from; those of no user are one per subject or,
// without one, per address.
// detail replaces e.reason in an event recorded at once, for what differs
// between refusals of a kind.
func (l *refusals) note(ctx context.Context, g refusalGroup, e userEvent, detail string) {
	key := e
	if g != refusedUnnamed || e.principal != auth.Anonymous {
		key.clientIP = ""
	}
	if !l.count(g, key, e.clientIP) {
		return
	}
	if detail != "" {
		e.reason = detail
	}
	l.record(ctx, e, slog.Int("attempts", 1))
}

// count counts a refusal and reports whether it is the first of its kind,
// which is recorded instead.
func (l *refusals) count(g refusalGroup, key userEvent, ip string) (first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.timer == nil {
		l.start, l.timer = l.now(), time.AfterFunc(l.window, l.flush)
	}
	if c := l.counts[key]; c != nil {
		c.add(ip)
		return false
	}
	if l.listed[g] < l.rows {
		l.listed[g]++
		c := &refusalCount{e: key}
		l.counts[key], l.order = c, append(l.order, c)
		return true
	}
	if l.rest[g] == nil {
		l.rest[g] = &refusalCount{e: userEvent{action: key.action, principal: auth.Anonymous, name: unknownUser,
			reason: "others, not listed one by one"}}
	}
	l.rest[g].add(ip)
	return false
}

// flush ends the window and records its numbers.
func (l *refusals) flush() {
	l.writing.Lock()
	defer l.writing.Unlock()
	l.mu.Lock()
	start, counts := l.start, l.order
	for _, c := range l.rest {
		if c != nil {
			counts = append(counts, c)
		}
	}
	if l.timer != nil {
		l.timer.Stop()
	}
	l.timer, l.order, l.counts = nil, nil, make(map[userEvent]*refusalCount)
	l.rest, l.listed = [refusalGroups]*refusalCount{}, [refusalGroups]int{}
	l.mu.Unlock()
	for _, c := range counts {
		if c.n == 0 {
			continue
		}
		e, from := c.e, "1 address"
		switch n := len(c.clients); {
		case n == 1:
			for ip := range c.clients {
				e.clientIP = ip
			}
		case n >= refusalClients:
			from = fmt.Sprintf("%d or more addresses", refusalClients)
		default:
			from = fmt.Sprintf("%d addresses", n)
		}
		e.reason = fmt.Sprintf("%s: %d more since %s, from %s", e.reason, c.n, start.UTC().Format(time.RFC3339), from)
		l.record(context.Background(), e, slog.Int("attempts", c.n))
	}
}

// Close records the refused sign-ins that were only counted so far. Call it
// before the audit recorder closes, once no request is served any more.
func (m *Manager) Close() { m.refused.flush() }
