package webhook

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/quotedprintable"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/mfa"
)

// TestPlanGlobAndGlobalEvents checks the repository patterns and that an
// event about no repository goes only to webhooks for all of them.
func TestPlanGlobAndGlobalEvents(t *testing.T) {
	scoped := endpoint("scoped", "https://a.example/", meta.EventTokenCreated, meta.EventTrashPurged)
	scoped.Repositories = []string{"team-*", "libs"}
	all := endpoint("all", "https://b.example/", meta.EventTokenCreated, meta.EventTrashPurged)
	s := newService(t, Options{}, scoped, all)
	names := func(e meta.StoreEvent) []string {
		var out []string
		for _, d := range s.PlanEvent(context.Background(), e) {
			out = append(out, d.Webhook)
		}
		return out
	}
	if got := names(meta.StoreEvent{Type: meta.EventTokenCreated, Data: meta.TokenEventData{Name: "ci"}}); strings.Join(got, ",") != "all" {
		t.Errorf("an event about no repository went to %v, want all", got)
	}
	for repo, want := range map[string]string{"team-a": "scoped,all", "libs": "scoped,all", "other": "all", "xteam-a": "all"} {
		got := names(meta.StoreEvent{Type: meta.EventTrashPurged, Repos: []string{repo}, Data: meta.TrashEventData{Name: "p"}})
		if strings.Join(got, ",") != want {
			t.Errorf("%s went to %v, want %s", repo, got, want)
		}
	}
	// An event with an id is planned with it, so that two replicas write
	// one delivery.
	ds := s.PlanEvent(context.Background(), meta.StoreEvent{Type: meta.EventTokenCreated, ID: "evt_fixed", Data: meta.TokenEventData{Name: "ci"}})
	if len(ds) != 1 || ds[0].EventID != "evt_fixed" {
		t.Errorf("deliveries = %+v, want one with the event's own id", ds)
	}
}

// TestBodyTemplate checks a body made by a template, and that one whose
// output is not JSON, or too large, sends nothing.
func TestBodyTemplate(t *testing.T) {
	plan := func(tmpl string) []meta.WebhookEnqueue {
		h := endpoint("chat", "https://chat.example/hook", meta.EventTokenRevoked)
		h.BodyTemplate = tmpl
		s := newService(t, Options{}, h)
		return s.PlanEvent(context.Background(), meta.StoreEvent{Type: meta.EventTokenRevoked, Actor: "alice",
			Data: meta.TokenEventData{Name: `ci "quoted"`, Repositories: []string{}, Scopes: []string{}}})
	}
	ds := plan(`{"text": {{json (printf "%s: %s by %s" .type .data.name .actor)}}}`)
	if len(ds) != 1 {
		t.Fatalf("deliveries = %d, want 1", len(ds))
	}
	var got struct{ Text string }
	if err := json.Unmarshal(ds[0].Body, &got); err != nil || got.Text != `token.revoked: ci "quoted" by alice` {
		t.Errorf("body = %s (%v)", ds[0].Body, err)
	}
	if ds := plan(`{"text": "{{.data.name}}"}`); len(ds) != 0 {
		t.Errorf("a template whose output is not JSON sent %s", ds[0].Body)
	}
	if ds := plan(`{"text": "{{range .data.scopes}}x{{end}}` + strings.Repeat("a", 100) + `{{printf "%70000s" "x"}}"}`); len(ds) != 0 {
		t.Error("a template whose output is too large sent a body")
	}
	for _, bad := range []string{`{{define "x"}}{{template "x"}}{{end}}{{template "x"}}`, `{{template "body"}}`, `{{.x`, strings.Repeat("a", config.MaxWebhookTemplate+1)} {
		if _, err := config.ParseWebhookTemplate(bad); err == nil {
			t.Errorf("template %.30q was accepted", bad)
		}
	}
}

type fixedResolver map[string]string

func (r fixedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ip, ok := r[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(ip)}, nil
}

func testKeyring(t *testing.T, seed byte) *mfa.Keyring {
	t.Helper()
	k, err := mfa.NewKeyring(base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune('a'+seed)), 32))))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestRuntimeWebhookLifecycle makes, changes and deletes a webhook at
// runtime on one replica and reads it on another.
func TestRuntimeWebhookLifecycle(t *testing.T) {
	dsn, schema := newSchema(t)
	st := openStore(t, dsn, schema)
	ctx := context.Background()
	resolver := fixedResolver{"hooks.example": "93.184.216.34", "inside.example": "10.0.0.7"}
	opts := func(keys *mfa.Keyring) Options {
		o := fastOptions(st)
		o.Runtime, o.Keys, o.Resolver = st, keys, resolver
		return o
	}
	a := newService(t, opts(testKeyring(t, 0)), endpoint("fromfile", "https://f.example/", meta.EventPublished))
	b := newService(t, opts(testKeyring(t, 0)))
	def := Definition{Name: "ci", URL: "https://hooks.example/in/tok123", Events: []string{meta.EventPublished, meta.EventTokenCreated}}

	bad := map[string]Definition{
		"http":         {Name: "x", URL: "http://hooks.example/", Events: def.Events},
		"private host": {Name: "x", URL: "https://inside.example/", Events: def.Events},
		"private ip":   {Name: "x", URL: "https://127.0.0.1/", Events: def.Events},
		"metadata":     {Name: "x", URL: "https://169.254.169.254/", Events: def.Events},
		"unknown host": {Name: "x", URL: "https://nowhere.example/", Events: def.Events},
		"user info":    {Name: "x", URL: "https://u:p@hooks.example/", Events: def.Events}, //nolint:gosec // The URL a test must see refused.
		"no events":    {Name: "x", URL: def.URL},
		"bad event":    {Name: "x", URL: def.URL, Events: []string{"nope"}},
		"bad name":     {Name: "a b", URL: def.URL, Events: def.Events},
		"bad template": {Name: "x", URL: def.URL, Events: def.Events, BodyTemplate: "{{"},
	}
	for name, d := range bad {
		var inv *InvalidError
		if _, _, err := a.Create(ctx, "alice", d, ""); !errors.As(err, &inv) {
			t.Errorf("%s: err = %v, want an InvalidError", name, err)
		} else if strings.Contains(err.Error(), "tok123") || strings.Contains(err.Error(), "u:p") {
			t.Errorf("%s: the error repeats the URL: %v", name, err)
		}
	}
	if _, _, err := a.Create(ctx, "alice", Definition{Name: "fromfile", URL: def.URL, Events: def.Events}, ""); !errors.Is(err, ErrFileDefined) {
		t.Errorf("a file webhook's name: err = %v, want ErrFileDefined", err)
	}
	if _, _, err := a.Create(ctx, "alice", def, "short"); err == nil {
		t.Error("a short secret was accepted")
	}

	info, secret, err := a.Create(ctx, "alice", def, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "whsec_") || info.Source != SourceRuntime || info.Target != "https://hooks.example" || info.Version == 0 {
		t.Fatalf("created = %+v, secret prefix %.6q", info, secret)
	}
	if _, _, err := a.Create(ctx, "alice", def, ""); !errors.Is(err, meta.ErrConflict) {
		t.Errorf("a second create: err = %v, want ErrConflict", err)
	}
	// The row holds neither the secret nor its key.
	ws, _, err := st.ListRuntimeWebhooks(ctx)
	if err != nil || len(ws) != 1 {
		t.Fatalf("stored = %v, %v", ws, err)
	}
	key, _ := parseSecret(secret)
	if strings.Contains(string(ws[0].Secret), secret) || strings.Contains(string(ws[0].Secret), string(key)) || strings.Contains(string(ws[0].Spec), "whsec_") {
		t.Error("the stored webhook holds the secret in the clear")
	}
	// A sealed secret moved to another webhook's row does not open.
	if _, err := testKeyring(t, 0).OpenWebhookSecret("other", ws[0].Secret); err == nil {
		t.Error("a sealed secret opened for another webhook's name")
	}

	// The other replica reads it, with the same signing key.
	if err := b.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	hb, err := b.hook("ci")
	if err != nil || !hb.runtime || string(hb.key) != string(key) {
		t.Fatalf("the other replica's webhook = %+v, %v", hb, err)
	}
	if !b.WantsEvent(meta.EventTokenCreated) {
		t.Error("the other replica does not plan the webhook's events")
	}
	// A replica with another key leaves the webhook out and keeps running.
	c := newService(t, opts(testKeyring(t, 1)))
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hook("ci"); !errors.Is(err, ErrUnknown) {
		t.Errorf("a replica without the key has the webhook: %v", err)
	}

	// Its definition never returns the URL.
	got, version, err := a.GetDefinition("ci")
	if err != nil || got.URL != "" || version != info.Version {
		t.Fatalf("definition = %+v at %d, %v", got, version, err)
	}
	if _, _, err := a.GetDefinition("fromfile"); !errors.Is(err, ErrFileDefined) {
		t.Errorf("a file webhook's definition: err = %v", err)
	}

	// An update at an old version conflicts; one at the current keeps the
	// URL and the secret unless asked.
	change := Definition{Name: "ci", Events: []string{meta.EventDeleted}, Repositories: []string{"team-*"}}
	if _, _, err := a.Update(ctx, "alice", change, info.Version+100, false, ""); !errors.Is(err, meta.ErrConflict) {
		t.Errorf("update at a wrong version: err = %v, want ErrConflict", err)
	}
	up, made, err := a.Update(ctx, "alice", change, info.Version, false, "")
	if err != nil || made != "" || up.Version <= info.Version || up.Target != "https://hooks.example" {
		t.Fatalf("updated = %+v, secret %q, %v", up, made, err)
	}
	if h, _ := a.hook("ci"); string(h.key) != string(key) || h.c.URL != def.URL {
		t.Error("an update without a URL or a rotation changed them")
	}
	_, made, err = a.Update(ctx, "alice", change, up.Version, true, "")
	if err != nil || !strings.HasPrefix(made, "whsec_") || made == secret {
		t.Fatalf("rotation: secret %.6q, %v", made, err)
	}
	if _, _, err := a.Update(ctx, "alice", Definition{Name: "fromfile", Events: def.Events}, 1, false, ""); !errors.Is(err, ErrFileDefined) {
		t.Errorf("update of a file webhook: err = %v", err)
	}

	// A delivery to it never reaches a private address, whatever the name
	// resolves to when it is sent.
	resolver["hooks.example"] = "127.0.0.1"
	h, _ := a.hook("ci")
	if _, err := a.send(ctx, h, meta.WebhookDelivery{EventID: "evt_1", Body: []byte(`{}`)}); !errors.Is(err, errBlocked) {
		t.Errorf("send to a name that now resolves to loopback: err = %v, want errBlocked", err)
	}

	cur, _ := a.hook("ci")
	if err := a.Delete(ctx, "alice", "fromfile", 1); !errors.Is(err, ErrFileDefined) {
		t.Errorf("delete of a file webhook: err = %v", err)
	}
	if err := a.Delete(ctx, "alice", "ci", info.Version); !errors.Is(err, meta.ErrConflict) {
		t.Errorf("delete at an old version: err = %v, want ErrConflict", err)
	}
	if err := a.Delete(ctx, "alice", "ci", cur.version); err != nil {
		t.Fatal(err)
	}
	if err := b.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.hook("ci"); !errors.Is(err, ErrUnknown) {
		t.Errorf("the other replica still has the deleted webhook: %v", err)
	}
	// Without the feature nothing is made.
	if _, _, err := newService(t, fastOptions(st)).Create(ctx, "alice", def, ""); !errors.Is(err, ErrRuntimeDisabled) {
		t.Errorf("create without webhooks.runtime: err = %v", err)
	}
}

// TestStoreWritesMoreEvents checks that changes of tokens, users, rules
// and approvals write their events with them, and that no event holds a
// token's digest or a password's hash.
func TestStoreWritesMoreEvents(t *testing.T) {
	dsn, schema := newSchema(t)
	st := openStore(t, dsn, schema)
	ctx := context.Background()
	all := endpoint("all", "https://a.example/", config.WebhookEvents...)
	s := newService(t, fastOptions(st), all)
	st.SetWebhookSource(s)
	now := time.Now().UTC().Truncate(time.Second)

	sum := sha256.Sum256([]byte("the token"))
	digest := hex.EncodeToString(sum[:])
	if _, err := st.CreateRobotToken(ctx, meta.RobotToken{Name: "ci", SHA256: digest, Repositories: []string{"libs"}, Scopes: []string{"read"},
		CreatedAt: now, CreatedBy: "alice", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RevokeRobotToken(ctx, "ci", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// A second revocation changes nothing and sends nothing.
	if _, err := st.RevokeRobotToken(ctx, "ci", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	const hash = "$argon2id$v=19$m=1,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"
	u, err := st.CreateLocalUser(ctx, meta.User{Kind: meta.UserLocal, Username: "bob", PasswordHash: hash, Role: "viewer", CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DisableUser(ctx, u.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordSignInFailure(ctx, u.ID, now, func(int) time.Duration { return time.Hour }); err != nil {
		t.Fatal(err)
	}
	rule, err := st.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "age", Spec: []byte(`{"name": "age"}`), Actor: "alice", Time: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "age", Version: rule.Version, Actor: "alice", Time: now}); err != nil {
		t.Fatal(err)
	}
	// A change that fails writes no event.
	if _, err := st.CreateLocalUser(ctx, meta.User{Kind: meta.UserLocal, Username: "bob", PasswordHash: hash, Role: "viewer", CreatedAt: now}); err == nil {
		t.Fatal("a second user of the same name was created")
	}

	ds, err := st.ListWebhookDeliveries(ctx, meta.WebhookFilter{Oldest: true})
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, d := range ds {
		types = append(types, d.Event)
		full, err := st.GetWebhookDelivery(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if b := string(full.Body); strings.Contains(b, digest) || strings.Contains(b, "argon2") || strings.Contains(b, "the token") {
			t.Errorf("%s holds a credential: %s", d.Event, b)
		}
		var p struct {
			Version int
			ID      string
			Actor   string
			Data    map[string]any
		}
		if err := json.Unmarshal(full.Body, &p); err != nil || p.Version != PayloadVersion || p.ID != d.EventID || p.Actor == "" || len(p.Data) == 0 {
			t.Errorf("%s: body %s (%v)", d.Event, full.Body, err)
		}
	}
	want := []string{meta.EventTokenCreated, meta.EventTokenRevoked, meta.EventUserCreated, meta.EventUserDisabled, meta.EventUserLockedOut,
		meta.EventPolicyRuleChanged, meta.EventPolicyRuleChanged}
	if strings.Join(types, " ") != strings.Join(want, " ") {
		t.Errorf("events = %v\nwant     %v", types, want)
	}

	// An event a replica notices by itself is written once for one id.
	e := meta.StoreEvent{Type: meta.EventTokenExpiring, ID: "evt_same", Data: meta.TokenEventData{Name: "ci"}}
	for range 2 {
		if err := s.Emit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if ds, _ := st.ListWebhookDeliveries(ctx, meta.WebhookFilter{Event: meta.EventTokenExpiring}); len(ds) != 1 {
		t.Errorf("token.expiring deliveries = %d, want 1", len(ds))
	}
}

// smtpServer is a small SMTP server for tests. It records the mails it
// takes and refuses recipients at refuse.example.
type smtpServer struct {
	ln       net.Listener
	starttls bool // advertise STARTTLS (and fail it: nobody upgrades here)
	auth     string

	mu    sync.Mutex
	mails []smtpMail
	creds []string
}

type smtpMail struct {
	from string
	rcpt []string
	data string
}

func newSMTPServer(t *testing.T) *smtpServer {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpServer{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(line string) { _, _ = io.WriteString(c, line+"\r\n") }
	say("220 test ESMTP")
	var m smtpMail
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(verb, "EHLO"):
			say("250-test")
			if s.starttls {
				say("250-STARTTLS")
			}
			if s.auth != "" {
				say("250-AUTH " + s.auth)
			}
			say("250 8BITMIME")
		case strings.HasPrefix(verb, "AUTH PLAIN"):
			s.mu.Lock()
			s.creds = append(s.creds, line[len("AUTH PLAIN "):])
			s.mu.Unlock()
			say("235 ok")
		case verb == "AUTH LOGIN":
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			u, _ := r.ReadString('\n')
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			p, _ := r.ReadString('\n')
			s.mu.Lock()
			s.creds = append(s.creds, strings.TrimSpace(u)+" "+strings.TrimSpace(p))
			s.mu.Unlock()
			say("235 ok")
		case strings.HasPrefix(verb, "MAIL FROM:"):
			m = smtpMail{from: line[len("MAIL FROM:"):]}
			say("250 ok")
		case strings.HasPrefix(verb, "RCPT TO:"):
			if strings.Contains(line, "@refuse.example") {
				say("550 no such user")
				continue
			}
			m.rcpt = append(m.rcpt, strings.Trim(line[len("RCPT TO:"):], "<>"))
			say("250 ok")
		case verb == "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			m.data = b.String()
			s.mu.Lock()
			s.mails = append(s.mails, m)
			s.mu.Unlock()
			say("250 queued")
		case verb == "QUIT":
			say("221 bye")
			return
		default:
			say("502 not implemented")
		}
	}
}

func (s *smtpServer) taken() []smtpMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]smtpMail(nil), s.mails...)
}

func (s *smtpServer) config() config.SMTP {
	host, port, _ := net.SplitHostPort(s.ln.Addr().String())
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	return config.SMTP{Host: host, Port: p, TLS: config.SMTPTLSNone, From: "stowhouse <noreply@registry.example>", Timeout: config.Duration(5 * time.Second)}
}

// mailBody returns the decoded text and the headers of a message.
func mailBody(t *testing.T, data string) (headers, text string) {
	t.Helper()
	headers, body, ok := strings.Cut(data, "\r\n\r\n")
	if !ok {
		t.Fatalf("no header end in %q", data)
	}
	b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	return headers, string(b)
}

func mailService(t *testing.T, o Options, srv *smtpServer, rules ...config.NotificationRule) *Service {
	t.Helper()
	for i := range rules {
		if rules[i].MaxAttempts == 0 {
			rules[i].MaxAttempts, rules[i].MaxPending, rules[i].MinSeverity = 3, 100, "high"
		}
	}
	if o.Notifications.SMTP.Host == "" {
		o.Notifications.SMTP = srv.config()
	}
	if o.Notifications.RateLimit == 0 {
		o.Notifications.RateLimit = 30
	}
	o.Notifications.Rules = rules
	o.BaseURL = "https://registry.example"
	return newService(t, o)
}

func mailDelivery(t *testing.T, s *Service, e meta.StoreEvent) (*hook, meta.WebhookDelivery) {
	t.Helper()
	ds := s.PlanEvent(context.Background(), e)
	if len(ds) != 1 {
		t.Fatalf("deliveries = %d, want 1", len(ds))
	}
	h, err := s.hook(ds[0].Webhook)
	if err != nil {
		t.Fatal(err)
	}
	return h, meta.WebhookDelivery{Webhook: ds[0].Webhook, EventID: ds[0].EventID, Event: ds[0].Event, Body: ds[0].Body}
}

// TestMailNotification sends the mail of one event and checks who gets
// it, what it says and that nothing an event holds becomes a header.
func TestMailNotification(t *testing.T) {
	srv := newSMTPServer(t)
	asked := RecipientQuery{}
	o := Options{Recipients: func(_ context.Context, q RecipientQuery) ([]string, error) {
		asked = q
		return []string{"maint@corp.example", "ops@corp.example", "not an address", "x@refuse.example", "evil@corp.example\r\nRCPT TO:<victim@corp.example>"}, nil
	}}
	s := mailService(t, o, srv, config.NotificationRule{Name: "sec", Events: []string{meta.EventTokenRevoked, meta.EventTrashPurged},
		To: []string{"ops@corp.example"}, Roles: []string{"maintainer"}, Actor: true})
	h, d := mailDelivery(t, s, meta.StoreEvent{Type: meta.EventTrashPurged, Repos: []string{"libs"}, Actor: "local:alice",
		Data: meta.TrashEventData{Entry: 7, Kind: "version", Name: "left-pad\r\nBcc: victim@corp.example", Version: "1.0.0", Cause: "delete"}})
	if d.Webhook != "mail:sec" {
		t.Errorf("the rule's deliveries are named %q", d.Webhook)
	}
	if err := s.sendMail(context.Background(), h, []meta.WebhookDelivery{d}); err != nil {
		t.Fatal(err)
	}
	if asked.Actor != "local:alice" || len(asked.Repositories) != 1 || asked.Repositories[0] != "libs" {
		t.Errorf("recipients were asked for %+v", asked)
	}
	mails := srv.taken()
	if len(mails) != 1 {
		t.Fatalf("mails = %d, want 1", len(mails))
	}
	m := mails[0]
	if got := strings.Join(m.rcpt, ","); got != "ops@corp.example,maint@corp.example" {
		t.Errorf("recipients = %s", got)
	}
	if !strings.Contains(m.from, "noreply@registry.example") {
		t.Errorf("sender = %s", m.from)
	}
	headers, text := mailBody(t, m.data)
	for _, line := range strings.Split(headers, "\r\n") {
		// The subject names the package, on its one line.
		if strings.HasPrefix(strings.ToLower(line), "bcc:") || !strings.HasPrefix(line, "Subject: ") && (strings.Contains(line, "victim") || strings.Contains(line, "corp.example")) {
			t.Errorf("a header holds what the event or the recipients held: %q", line)
		}
	}
	if !strings.Contains(headers, "Subject: [stowhouse] trash.purged: left-pad") || !strings.Contains(headers, "To: undisclosed-recipients:;") ||
		!strings.Contains(headers, "Auto-Submitted: auto-generated") {
		t.Errorf("headers:\n%s", headers)
	}
	for _, want := range []string{"Event:        trash.purged", "Actor:        local:alice", "Repositories: libs", "version: 1.0.0", "https://registry.example/ui/webhooks", `rule "sec"`} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

// TestMailRateLimitAndNoRecipient checks the bound per address, and that
// a mail nobody is left to get is done, not retried.
func TestMailRateLimitAndNoRecipient(t *testing.T) {
	srv := newSMTPServer(t)
	o := Options{Notifications: config.Notifications{RateLimit: 2}}
	s := mailService(t, o, srv, config.NotificationRule{Name: "r", Events: []string{meta.EventTokenRevoked}, To: []string{"a@corp.example"}})
	for i := range 4 {
		h, d := mailDelivery(t, s, meta.StoreEvent{Type: meta.EventTokenRevoked, Data: meta.TokenEventData{Name: "ci"}})
		if err := s.sendMail(context.Background(), h, []meta.WebhookDelivery{d}); err != nil {
			t.Fatalf("mail %d: %v", i, err)
		}
	}
	if n := len(srv.taken()); n != 2 {
		t.Errorf("mails = %d, want the 2 the rate limit allows", n)
	}
	// Every recipient refused by the server is a failure that is retried.
	s2 := mailService(t, Options{}, srv, config.NotificationRule{Name: "r", Events: []string{meta.EventTokenRevoked}, To: []string{"a@refuse.example"}})
	h, d := mailDelivery(t, s2, meta.StoreEvent{Type: meta.EventTokenRevoked, Data: meta.TokenEventData{Name: "ci"}})
	if err := s2.sendMail(context.Background(), h, []meta.WebhookDelivery{d}); !errors.Is(err, errNoRecipient) {
		t.Errorf("all recipients refused: err = %v, want errNoRecipient", err)
	}
}

// TestSMTPSecurity checks that a password is sent only where the
// configuration allows, and is never in an error.
func TestSMTPSecurity(t *testing.T) {
	const password = "s3cret-password-value"
	getenv := func(string) string { return password }
	send := func(srv *smtpServer, c config.SMTP) error {
		m, err := newMailer(c, getenv, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Whatever the host is called, the test's server answers.
		m.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.ln.Addr().String())
		}
		_, err = m.send(context.Background(), []string{"a@corp.example"}, []byte("Subject: x\r\n\r\nhi\r\n"))
		if err != nil && strings.Contains(err.Error(), password) {
			t.Errorf("the error holds the password: %v", err)
		}
		return err
	}
	// STARTTLS is asked for and not offered: nothing is sent.
	srv := newSMTPServer(t)
	srv.auth = "PLAIN"
	c := srv.config()
	c.TLS, c.Username, c.PasswordEnv = config.SMTPTLSStartTLS, "user", "SMTP_PASSWORD"
	if err := send(srv, c); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("no STARTTLS: err = %v", err)
	}
	// No TLS to a host that is not loopback: the password stays here.
	c.TLS, c.Host = config.SMTPTLSNone, "mail.corp.example"
	if err := send(srv, c); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Errorf("a password over a clear connection: err = %v", err)
	}
	if len(srv.creds) != 0 || len(srv.taken()) != 0 {
		t.Errorf("the server got credentials %v or mail", srv.creds)
	}
	// To loopback without TLS, PLAIN and LOGIN both work.
	c.Host = "127.0.0.1"
	if err := send(srv, c); err != nil {
		t.Errorf("PLAIN to loopback: %v", err)
	}
	srv.auth = "LOGIN"
	if err := send(srv, c); err != nil {
		t.Errorf("LOGIN to loopback: %v", err)
	}
	want := base64.StdEncoding.EncodeToString([]byte("\x00user\x00" + password))
	login := base64.StdEncoding.EncodeToString([]byte("user")) + " " + base64.StdEncoding.EncodeToString([]byte(password))
	if len(srv.creds) != 2 || srv.creds[0] != want || srv.creds[1] != login {
		t.Errorf("credentials = %v", srv.creds)
	}
	// A missing password stops the start, not the first mail.
	if _, err := newMailer(c, func(string) string { return "" }, nil); err == nil {
		t.Error("an unset password variable was accepted")
	}
}

// TestMailDigest gathers a rule's events into one mail, through the outbox.
func TestMailDigest(t *testing.T) {
	dsn, schema := newSchema(t)
	st := openStore(t, dsn, schema)
	srv := newSMTPServer(t)
	s := mailService(t, fastOptions(st), srv, config.NotificationRule{Name: "findings", Events: []string{meta.EventTokenRevoked},
		To: []string{"sec@corp.example"}, Digest: config.Duration(time.Hour)})
	ctx := context.Background()
	for i := range 3 {
		if err := s.Emit(ctx, meta.StoreEvent{Type: meta.EventTokenRevoked, Data: meta.TokenEventData{Name: "ci-" + string(rune('a'+i))}}); err != nil {
			t.Fatal(err)
		}
	}
	// The delivery loop leaves a digest rule's rows alone.
	stop := run(t, s)
	time.Sleep(200 * time.Millisecond)
	stop()
	if n := len(srv.taken()); n != 0 {
		t.Fatalf("mails before the digest = %d", n)
	}
	h, _ := s.hook("mail:findings")
	s.digest(ctx, h)
	mails := srv.taken()
	if len(mails) != 1 {
		t.Fatalf("mails = %d, want one digest", len(mails))
	}
	headers, text := mailBody(t, mails[0].data)
	if !strings.Contains(headers, "Subject: [stowhouse] 3 token.revoked events") || strings.Count(text, "Event:        token.revoked") != 3 {
		t.Errorf("digest:\n%s\n%s", headers, text)
	}
	ds, err := st.ListWebhookDeliveries(ctx, meta.WebhookFilter{State: meta.WebhookDelivered})
	if err != nil || len(ds) != 3 {
		t.Errorf("delivered = %d, %v, want 3", len(ds), err)
	}
	// Nothing waits, so the next digest sends nothing.
	s.digest(ctx, h)
	if n := len(srv.taken()); n != 1 {
		t.Errorf("mails after an empty digest = %d", n)
	}
}

// TestSubscriptions checks what a user is shown.
func TestSubscriptions(t *testing.T) {
	srv := newSMTPServer(t)
	s := mailService(t, Options{}, srv,
		config.NotificationRule{Name: "byaddr", Events: []string{meta.EventTokenRevoked}, To: []string{"Me@corp.example"}},
		config.NotificationRule{Name: "byrole", Events: []string{meta.EventTokenRevoked}, Roles: []string{"maintainer"}},
		config.NotificationRule{Name: "other", Events: []string{meta.EventTokenRevoked}, To: []string{"you@corp.example"}})
	subs := s.Subscriptions("me@corp.example", []string{"maintainer"})
	if len(subs) != 2 || subs[0].Rule != "byaddr" || subs[1].Rule != "byrole" {
		t.Errorf("subscriptions = %+v", subs)
	}
	if subs := s.Subscriptions("", []string{"maintainer"}); len(subs) != 0 {
		t.Errorf("a user without an address has subscriptions: %+v", subs)
	}
}
