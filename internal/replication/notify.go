package replication

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// Change notifications (ADR 0143). A source that lists targets under
// replication.notify tells each, with a signed POST, how far the feed of a
// repository has got; a target that holds the secret pulls at once instead
// of at its next interval. The notification carries a position and no
// content: the pull of ADR 0045 stays the only path a record or a blob
// takes, so one that is lost, late, repeated or forged can cost a target
// time and never change what it holds.

const (
	// NotifyRoute is where a target takes its sources' notifications.
	NotifyRoute = "POST " + api.Prefix + "replication/notify"
	// notifyPath is NotifyRoute's path, below a target's base URL.
	notifyPath = "/api/v1/replication/notify"

	// maxNotifyBody bounds a notification, and maxNotifyAnswer what is
	// read of a target's answer.
	maxNotifyBody   = 4 << 10
	maxNotifyAnswer = 64 << 10
	// notifyDebounce is how long a source waits after the first change of
	// a burst before it reads the feed's positions, so that a publish of
	// many files is told of once.
	notifyDebounce = 100 * time.Millisecond
	// maxNotifyBackoff bounds the wait before a target that does not
	// answer is tried again.
	maxNotifyBackoff = 5 * time.Minute
	// nowPoll is the time between two notifications of a NotifyNow that
	// waits for its targets.
	nowPoll = 250 * time.Millisecond
	// MaxNotifyWait bounds how long NotifyNow waits for targets.
	MaxNotifyWait = 5 * time.Minute

	// userAgentNotify names the sender.
	userAgentNotify = "stowhouse-replication"
)

// Notification is the body of NotifyRoute: the source repository's feed
// has reached Head. Unknown fields are ignored, so a later release may add
// some.
type Notification struct {
	// InstallID is the source installation's id, as the feed's
	// Stowhouse-Install-Id header.
	InstallID string `json:"install_id"`
	// Repository is the repository's name on the source.
	Repository string `json:"repository"`
	// Head is the feed's highest sequence number.
	Head int64 `json:"head"`
	// ChangedAt is when the source recorded that change, by its own
	// clock; zero when it does not say.
	ChangedAt time.Time `json:"changed_at,omitzero"`
}

// States of a NotifiedRepo.
const (
	// NotifyPulling: the target is behind Head and pulls now.
	NotifyPulling = "pulling"
	// NotifyCurrent: the target's cursor is at or past Head.
	NotifyCurrent = "current"
	// NotifyIgnored: the target follows another installation under this
	// source URL (its state names another install id); it pulls nothing
	// for the notification.
	NotifyIgnored = "ignored"
)

// NotifyAnswer is a target's answer to a notification it accepted.
type NotifyAnswer struct {
	// Repositories are the target's repositories that replicate the one
	// named and hold the secret the notification was signed with.
	Repositories []NotifiedRepo `json:"repositories"`
}

// NotifiedRepo is one replicated repository's position on a target.
type NotifiedRepo struct {
	// Repository is the repository's name on the target.
	Repository string `json:"repository"`
	// Cursor is the source sequence number it has applied up to.
	Cursor int64 `json:"cursor"`
	// State is NotifyPulling, NotifyCurrent or NotifyIgnored.
	State string `json:"state"`
}

// Receiver is the target side of notifications: NotifyRoute.
type Receiver struct {
	// Pullers are the installation's pullers; those whose repository has
	// a notify secret take notifications.
	Pullers []*Puller
	// Store reads a repository's cursor.
	Store interface {
		GetReplicationState(ctx context.Context, repo string) (meta.ReplicationState, error)
	}
	Logger *slog.Logger
	// Metrics may be nil.
	Metrics *Metrics
	// Tolerance is how far a notification's timestamp may be from this
	// clock; zero is webhook.DefaultTolerance.
	Tolerance time.Duration
	// Now replaces time.Now in tests.
	Now func() time.Time
}

// Enabled reports whether any puller takes notifications: without one the
// route is not mounted.
func (rc *Receiver) Enabled() bool {
	return slices.ContainsFunc(rc.Pullers, func(p *Puller) bool { return p.rp.Notified() })
}

// Reasons of stowhouse_replication_notifications_rejected_total.
const (
	rejectMalformed = "malformed"
	rejectTooLarge  = "too_large"
	// rejectUnknown is a notification for a repository none of this
	// installation's repositories replicates with a notify secret.
	rejectUnknown   = "unknown_repository"
	rejectUnsigned  = "unsigned"
	rejectSignature = "signature"
	rejectStale     = "stale"
	rejectSecret    = "secret"
)

// errNotAccepted is the one answer to every notification that is not
// accepted for want of a known repository or a good signature, so that the
// answer does not say which repositories this installation replicates.
// decoyKey is what a notification of a repository nobody replicates is
// checked against. It verifies nothing: the result is discarded.
var decoyKey = make([]byte, 32)

const errNotAccepted = "the notification is not signed with the secret of a repository that replicates the one it names"

// ServeHTTP answers NotifyRoute. It authenticates by the signature alone:
// the route takes no token, and a caller without the secret of a
// repository that replicates the one named gets the same 401 whether the
// repository is unknown, the signature wrong or the timestamp stale.
func (rc *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now()
	if rc.Now != nil {
		now = rc.Now()
	}
	tolerance := rc.Tolerance
	if tolerance <= 0 {
		tolerance = webhook.DefaultTolerance
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxNotifyBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			rc.Metrics.notifyRejected(rejectTooLarge)
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("a notification is at most %d bytes", maxNotifyBody))
			return
		}
		rc.Metrics.notifyRejected(rejectMalformed)
		writeError(w, http.StatusBadRequest, "the body could not be read")
		return
	}
	var n Notification
	if err := json.Unmarshal(body, &n); err != nil || n.Repository == "" || n.InstallID == "" || n.Head < 0 {
		rc.Metrics.notifyRejected(rejectMalformed)
		writeError(w, http.StatusBadRequest, "the body is not a notification: it needs install_id, repository and a head that is not negative")
		return
	}
	// The strongest reason any candidate gave, for the metric and the log.
	reason := rejectUnknown
	var accepted []*Puller
	for _, p := range rc.Pullers {
		if !p.rp.Notified() || p.source != n.Repository {
			continue
		}
		key, err := p.notifySecret()
		if err != nil {
			reason = rejectSecret
			rc.Logger.ErrorContext(ctx, "replication: the notify secret cannot be read; notifications of this repository are refused",
				"repo", p.o.Repo.Name, "err", err)
			continue
		}
		switch _, _, err := webhook.Verify(r.Header, key, body, now, tolerance); {
		case err == nil:
			accepted = append(accepted, p)
		case errors.Is(err, webhook.ErrStale):
			reason = rejectStale
		case errors.Is(err, webhook.ErrSignature) && reason != rejectStale:
			reason = rejectSignature
		case errors.Is(err, webhook.ErrUnsigned) && reason == rejectUnknown:
			reason = rejectUnsigned
		}
	}
	if len(accepted) == 0 {
		if reason == rejectUnknown {
			// The work a known repository costs, so that the time the
			// refusal takes does not tell which names are replicated.
			_, _, _ = webhook.Verify(r.Header, decoyKey, body, now, tolerance)
		}
		rc.Metrics.notifyRejected(reason)
		rc.Logger.WarnContext(ctx, "replication: notification refused", "reason", reason, "remote", r.RemoteAddr)
		writeError(w, http.StatusUnauthorized, errNotAccepted)
		return
	}
	out := NotifyAnswer{Repositories: make([]NotifiedRepo, 0, len(accepted))}
	for _, p := range accepted {
		repo := p.o.Repo.Name
		st, err := rc.Store.GetReplicationState(ctx, repo)
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			rc.Logger.ErrorContext(ctx, "replication: notification", "repo", repo, "err", err)
			writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
			return
		}
		nr := NotifiedRepo{Repository: repo, Cursor: st.Cursor, State: NotifyPulling}
		switch {
		case st.Started() && st.SourceInstallID != n.InstallID:
			// The pull would refuse it too (ErrSourceChanged); nothing
			// here is trusted from an installation the cursor is not of.
			nr.State = NotifyIgnored
		case st.Started() && st.Cursor >= n.Head:
			// A repeat, a replay, or news the interval already brought.
			nr.State = NotifyCurrent
		default:
			p.Notify(n.Head, n.ChangedAt)
		}
		rc.Metrics.notifyReceived(repo, nr.State)
		out.Repositories = append(out.Repositories, nr)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// notifySecret returns the key the repository's notifications are signed
// with. The file is read each time, so replacing it rotates the secret.
func (p *Puller) notifySecret() ([]byte, error) {
	return readNotifySecret(p.rp.NotifySecretEnv, p.rp.NotifySecretFile, p.o.Getenv, p.o.ReadFile)
}

// readNotifySecret reads a notification secret from the variable env or
// the file. Its errors do not repeat the secret.
func readNotifySecret(env, file string, getenv func(string) string, readFile func(string) ([]byte, error)) ([]byte, error) {
	if env != "" {
		key, err := webhook.ParseSecret(getenv(env))
		if err != nil {
			return nil, fmt.Errorf("the notification secret in environment variable %s %w", env, err)
		}
		return key, nil
	}
	b, err := readFile(file)
	if err != nil {
		return nil, fmt.Errorf("read the notification secret: %w", err)
	}
	if len(b) > webhook.MaxSecretBytes {
		return nil, fmt.Errorf("the notification secret in %s is longer than %d bytes", file, webhook.MaxSecretBytes)
	}
	key, err := webhook.ParseSecret(string(b))
	if err != nil {
		return nil, fmt.Errorf("the notification secret in %s %w", file, err)
	}
	return key, nil
}

// NotifierOptions configure a Notifier.
type NotifierOptions struct {
	// Targets is replication.notify.
	Targets []config.ReplicationNotify
	// Store reads the feed's positions.
	Store interface {
		ReplicationHeads(ctx context.Context, repos []string) (map[string]meta.RepoHead, error)
	}
	// InstallID returns this installation's id.
	InstallID func(ctx context.Context) (string, error)
	Logger    *slog.Logger
	// Metrics may be nil.
	Metrics *SourceMetrics
	// Transport is the base of the HTTP transport; nil is a clone of
	// http.DefaultTransport.
	Transport *http.Transport
	// Now, Getenv and ReadFile replace time.Now, os.Getenv and os.ReadFile
	// in tests, and Resolver the one the address check uses.
	Now      func() time.Time
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
	Resolver netguard.Resolver
}

// Notifier is the source side of notifications: it tells each target of
// replication.notify how far the feeds of its repositories have got. Every
// replica of the source runs one and keeps what it told each target in
// memory only: the source stores nothing per target, and a target is told
// of a change by the replica that served it at once and by the others at
// their next check, which costs the target one look at its cursor each.
type Notifier struct {
	o       NotifierOptions
	targets []*notifyTarget
	// repos are the repositories some target is told of.
	repos map[string]bool

	idMu sync.Mutex
	id   string
}

// notifyTarget is one target with its client and what it was last told.
type notifyTarget struct {
	c      config.ReplicationNotify
	client *http.Client
	wake   chan struct{}

	mu sync.Mutex
	// sent is the head each repository's last accepted notification
	// named.
	sent map[string]int64
	// failures counts the attempts that failed in a row, and retryAt is
	// the time before which the target is not tried again.
	failures int
	retryAt  time.Time
}

// NewNotifier returns the Notifier of o.Targets, or nil when there are
// none.
func NewNotifier(o NotifierOptions) *Notifier {
	if len(o.Targets) == 0 {
		return nil
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	n := &Notifier{o: o, repos: map[string]bool{}}
	for _, c := range o.Targets {
		n.targets = append(n.targets, &notifyTarget{c: c, client: notifyClient(o.Transport, c), wake: make(chan struct{}, 1), sent: map[string]int64{}})
		for _, r := range c.Repositories {
			n.repos[r] = true
		}
	}
	return n
}

// notifyClient returns the client of one target, as a webhook's (ADR
// 0068): it follows no redirect, because the answer would choose where the
// notification goes, and unless the target allows private addresses it
// cannot connect to one, whatever the name resolves to (internal/netguard).
func notifyClient(base *http.Transport, c config.ReplicationNotify) *http.Client {
	if base == nil {
		base, _ = http.DefaultTransport.(*http.Transport)
	}
	var t *http.Transport
	if c.AllowPrivateAddresses && base != nil {
		t = base.Clone()
	} else {
		t = netguard.Transport(base)
	}
	t.MaxResponseHeaderBytes = 64 << 10
	t.MaxIdleConnsPerHost = 2
	return &http.Client{
		Transport:     t,
		Timeout:       c.Timeout.Std(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Covers reports whether some target is told of repo's changes.
func (n *Notifier) Covers(repo string) bool { return n != nil && n.repos[repo] }

// Changed tells the notifier that repo may have changed on this replica:
// the targets told of it are checked after a moment instead of at their
// next interval. It never blocks; several calls before the check are one.
func (n *Notifier) Changed(repo string) {
	if !n.Covers(repo) {
		return
	}
	for _, t := range n.targets {
		if slices.Contains(t.c.Repositories, repo) {
			select {
			case t.wake <- struct{}{}:
			default:
			}
		}
	}
}

// Run checks every target each of its intervals, and a moment after
// Changed, until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range n.targets {
		wg.Go(func() {
			defer t.client.CloseIdleConnections()
			tick := time.NewTicker(t.c.CheckInterval.Std())
			defer tick.Stop()
			for {
				n.check(ctx, t)
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				case <-t.wake:
					// The rest of the burst is told of with its start.
					select {
					case <-ctx.Done():
						return
					case <-time.After(notifyDebounce):
					}
					select {
					case <-t.wake:
					default:
					}
				}
			}
		})
	}
	wg.Wait()
}

// check tells t of every repository whose feed has got past what t was
// last told. A target that failed is left alone until its retry time.
func (n *Notifier) check(ctx context.Context, t *notifyTarget) {
	t.mu.Lock()
	wait := n.o.Now().Before(t.retryAt)
	t.mu.Unlock()
	if wait || ctx.Err() != nil {
		return
	}
	heads, err := n.o.Store.ReplicationHeads(ctx, t.c.Repositories)
	if err != nil {
		if ctx.Err() == nil {
			n.o.Logger.WarnContext(ctx, "replication: reading the feed's positions to notify", "target", t.c.Name, "err", err)
		}
		return
	}
	for _, repo := range t.c.Repositories {
		h := heads[repo]
		t.mu.Lock()
		told := t.sent[repo]
		t.mu.Unlock()
		if h.Head <= told {
			continue
		}
		if _, err := n.send(ctx, t, repo, h); err != nil {
			if ctx.Err() != nil {
				return
			}
			t.mu.Lock()
			t.failures++
			delay := min(t.c.CheckInterval.Std()<<min(t.failures-1, 10), maxNotifyBackoff)
			t.retryAt = n.o.Now().Add(delay)
			first := t.failures == 1
			t.mu.Unlock()
			if first {
				// Once per outage: the interval of the target's own pull
				// still brings it the change.
				n.o.Logger.WarnContext(ctx, "replication: a target could not be notified; it pulls at its own interval meanwhile",
					"target", t.c.Name, "repo", repo, "err", err)
			}
			// The other repositories of a target that does not answer
			// wait for the retry too.
			return
		}
	}
}

// errNotifyBlocked is the error of a notification the address check
// refused.
var errNotifyBlocked = errors.New("the target's address is loopback, private or otherwise internal; " +
	"set allow_private_addresses on the target if it is meant to be")

// send posts one notification and records its outcome. Its error does not
// repeat the secret or anything the target answered but the status.
func (n *Notifier) send(ctx context.Context, t *notifyTarget, repo string, h meta.RepoHead) (NotifyAnswer, error) {
	ans, err := n.post(ctx, t, repo, h)
	result := "delivered"
	switch {
	case errors.Is(err, errNotifyBlocked):
		result = "blocked"
	case err != nil:
		result = "failed"
	}
	n.o.Metrics.notified(t.c.Name, result)
	if err != nil {
		return NotifyAnswer{}, err
	}
	t.mu.Lock()
	t.sent[repo] = max(t.sent[repo], h.Head)
	t.failures, t.retryAt = 0, time.Time{}
	t.mu.Unlock()
	return ans, nil
}

func (n *Notifier) installID(ctx context.Context) (string, error) {
	n.idMu.Lock()
	defer n.idMu.Unlock()
	if n.id == "" {
		id, err := n.o.InstallID(ctx)
		if err != nil {
			return "", fmt.Errorf("read the installation id: %w", err)
		}
		n.id = id
	}
	return n.id, nil
}

func (n *Notifier) post(ctx context.Context, t *notifyTarget, repo string, h meta.RepoHead) (NotifyAnswer, error) {
	var ans NotifyAnswer
	id, err := n.installID(ctx)
	if err != nil {
		return ans, err
	}
	key, err := readNotifySecret(t.c.SecretEnv, t.c.SecretFile, n.o.Getenv, n.o.ReadFile)
	if err != nil {
		return ans, err
	}
	body, err := json.Marshal(Notification{InstallID: id, Repository: repo, Head: h.Head, ChangedAt: h.ChangedAt})
	if err != nil {
		return ans, err
	}
	ctx, cancel := context.WithTimeout(ctx, t.c.Timeout.Std())
	defer cancel()
	if !t.c.AllowPrivateAddresses {
		// The dialer checks every direct connection; this also covers one
		// through a proxy, as far as names resolve here.
		if err := netguard.CheckURL(ctx, n.o.Resolver, t.c.URL); errors.Is(err, netguard.ErrBlocked) {
			return ans, errNotifyBlocked
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(t.c.URL, "/")+notifyPath, bytes.NewReader(body))
	if err != nil {
		return ans, errors.New("the target's URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgentNotify)
	webhook.Sign(req.Header, key, "ntf_"+rand.Text(), n.o.Now(), body)
	resp, err := t.client.Do(req)
	if err != nil {
		return ans, notifyError(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxNotifyAnswer))
	if resp.StatusCode != http.StatusOK {
		return ans, fmt.Errorf("the target answered with status %d", resp.StatusCode)
	}
	if err := json.Unmarshal(b, &ans); err != nil {
		return ans, errors.New("the target's answer is not a notification answer")
	}
	return ans, nil
}

// notifyError takes the URL out of a client error: url.Error repeats it.
func notifyError(err error) error {
	if errors.Is(err, netguard.ErrBlocked) {
		return errNotifyBlocked
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return errors.New("the request timed out")
		}
		return fmt.Errorf("the request failed: %w", ue.Err)
	}
	return err
}

// NotifyResult is what one target answered for one repository to
// NotifyNow.
type NotifyResult struct {
	// Target is the target's name in replication.notify.
	Target string `json:"target"`
	// Repository is the repository's name on the source, and Head its
	// feed's highest sequence number when the target was last told.
	Repository string `json:"repository"`
	Head       int64  `json:"head"`
	// Repositories are the target's repositories that replicate it, each
	// with the cursor it had when it answered.
	Repositories []NotifiedRepo `json:"repositories"`
	// Error is why the target could not be told, or "".
	Error string `json:"error,omitempty"`
}

// Caught reports whether every repository of the target that replicates
// this one has applied the feed up to Head (or follows another
// installation, and never will).
func (r NotifyResult) Caught() bool {
	if r.Error != "" {
		return false
	}
	for _, t := range r.Repositories {
		if t.State != NotifyIgnored && t.Cursor < r.Head {
			return false
		}
	}
	return true
}

// ErrNotNotified is wrapped by NotifyNow's error for a repository no
// target is told of.
var ErrNotNotified = errors.New("replication: no target of replication.notify is told of the repository")

// NotifyNow tells the targets of repos (every notified repository when
// empty) where their feeds are, whether or not they were told before, and
// returns each target's answer: the push-shaped view of the pull (ADR
// 0143). With wait above zero it tells them again every moment until each
// has applied the feed up to the head it was told of, or wait (at most
// MaxNotifyWait) has passed; the results are then the last answers. A
// target that cannot be reached is a result with an Error, not an error.
func (n *Notifier) NotifyNow(ctx context.Context, repos []string, wait time.Duration) ([]NotifyResult, error) {
	if n == nil {
		return nil, fmt.Errorf("%w: replication.notify lists no target", ErrNotNotified)
	}
	for _, r := range repos {
		if !n.repos[r] {
			return nil, fmt.Errorf("%w: %q", ErrNotNotified, r)
		}
	}
	deadline := n.o.Now().Add(min(wait, MaxNotifyWait))
	for {
		out, err := n.notifyOnce(ctx, repos)
		if err != nil {
			return nil, err
		}
		done := !slices.ContainsFunc(out, func(r NotifyResult) bool { return r.Error == "" && !r.Caught() })
		if done || wait <= 0 || !n.o.Now().Before(deadline) {
			return out, nil
		}
		select {
		case <-ctx.Done():
			return out, nil
		case <-time.After(nowPoll):
		}
	}
}

// notifyOnce sends one notification for each target and repository.
func (n *Notifier) notifyOnce(ctx context.Context, repos []string) ([]NotifyResult, error) {
	var all []string
	for r := range n.repos {
		if len(repos) == 0 || slices.Contains(repos, r) {
			all = append(all, r)
		}
	}
	slices.Sort(all)
	heads, err := n.o.Store.ReplicationHeads(ctx, all)
	if err != nil {
		return nil, err
	}
	var out []NotifyResult
	for _, t := range n.targets {
		for _, repo := range t.c.Repositories {
			if !slices.Contains(all, repo) {
				continue
			}
			h := heads[repo]
			res := NotifyResult{Target: t.c.Name, Repository: repo, Head: h.Head, Repositories: []NotifiedRepo{}}
			ans, err := n.send(ctx, t, repo, h)
			if err != nil {
				res.Error = err.Error()
			} else if ans.Repositories != nil {
				res.Repositories = ans.Repositories
			}
			out = append(out, res)
		}
	}
	return out, nil
}
