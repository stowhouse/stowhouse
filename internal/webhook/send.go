package webhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

const (
	// concurrency is how many deliveries of one webhook a replica sends at
	// once.
	concurrency = 8
	// maxResponse is how much of an answer's body is read, and thrown away.
	maxResponse = 4 << 10

	firstRetry = 30 * time.Second
	maxRetry   = 4 * time.Hour

	statsInterval = 30 * time.Second
	// PruneInterval is the time between two prunes on one replica.
	PruneInterval = time.Hour
	pruneBatch    = 1000
	// storeTimeout bounds a store call made while stopping.
	storeTimeout = 5 * time.Second
)

// backoff is how long to wait after the attempts-th attempt failed: 30s,
// doubling to 4h, give or take a fifth so that a receiver that comes back
// does not get everything at once.
func backoff(attempts int) time.Duration {
	d := maxRetry
	if attempts < 12 {
		d = min(firstRetry<<max(attempts-1, 0), maxRetry)
	}
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // Jitter, not a secret.
}

// lease is how long an attempt holds its delivery: past its timeout with
// room to record the outcome, so only a replica that died or hangs loses it.
func lease(c config.Webhook) time.Duration { return 2*c.Timeout.Std() + 30*time.Second }

// newClient returns the client of one webhook. It follows no redirect: the
// answer would choose where the event goes. Unless the webhook allows
// private addresses, it cannot connect to one, whatever the name resolves
// to (internal/netguard).
func newClient(base *http.Transport, c config.Webhook) *http.Client {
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
	t.MaxIdleConnsPerHost = concurrency
	return &http.Client{
		Transport:     t,
		Timeout:       c.Timeout.Std(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Run sends deliveries until ctx ends, then writes the refusals gathered so
// far and gives the deliveries it was sending back.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	// The webhooks change at runtime (ADR 0146), so each look at the
	// outbox starts a drain for every one that has none running.
	wg.Go(func() {
		s.every(ctx, s.o.Poll, func() {
			for _, h := range s.hooks() {
				if h.mail != nil && h.mail.Digest != 0 {
					continue
				}
				if _, running := s.busy.LoadOrStore(h.c.Name, true); running {
					continue
				}
				wg.Go(func() {
					defer s.busy.Delete(h.c.Name)
					s.drain(ctx, h)
				})
			}
		})
		for _, h := range s.hooks() {
			if h.client != nil {
				h.client.CloseIdleConnections()
			}
		}
	})
	wg.Go(func() { s.every(ctx, statsInterval, func() { s.reportStats(ctx) }) })
	if s.o.Runtime != nil {
		wg.Go(func() {
			s.every(ctx, s.o.Reload, func() {
				if err := s.Reload(ctx); err != nil && ctx.Err() == nil {
					s.o.Logger.Warn("webhook: read the webhooks made at runtime", "err", err)
				}
			})
		})
	}
	if slices.ContainsFunc(s.fixed, func(h *hook) bool { return h.mail != nil && h.mail.Digest != 0 }) {
		wg.Go(func() { s.runDigests(ctx) })
	}
	// Also when no webhook wants refusals now: one made at runtime may.
	wg.Go(func() {
		s.every(ctx, refusalFlush, func() {
			if err := s.flushRefusals(ctx); err != nil && ctx.Err() == nil {
				s.o.Logger.Warn("webhook: write refusals", "err", err)
			}
		})
		last, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
		defer cancel()
		if err := s.flushRefusals(last); err != nil {
			s.o.Logger.Warn("webhook: write refusals", "err", err)
		}
	})
	// Also without webhooks: rows of ones that were removed must go.
	wg.Go(func() {
		s.every(ctx, PruneInterval, func() {
			if err := s.PruneDeliveries(ctx); err != nil && ctx.Err() == nil {
				s.o.Logger.Warn("webhook: prune deliveries", "err", err)
			}
		})
	})
	wg.Wait()
}

// every calls f now and each interval until ctx ends.
func (s *Service) every(ctx context.Context, interval time.Duration, f func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for ctx.Err() == nil {
		f()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}

// PruneDeliveries deletes the deliveries that are older than
// webhooks.retention. It needs no lock: replicas that do so at once skip
// each other's rows.
func (s *Service) PruneDeliveries(ctx context.Context) (err error) {
	start := time.Now()
	defer func() { s.o.Jobs.Done(ctx, jobs.WebhookPrune, start, err) }()
	for ctx.Err() == nil {
		n, err := s.o.Outbox.PruneWebhookDeliveries(ctx, s.o.Config.Retention.Std(), pruneBatch)
		if err != nil {
			return err
		}
		if n < pruneBatch {
			return nil
		}
	}
	return ctx.Err()
}

func (s *Service) reportStats(ctx context.Context) {
	st, err := s.stats(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.o.Logger.Warn("webhook: count deliveries", "err", err)
		}
		return
	}
	for name, v := range st {
		s.o.Metrics.stats(name, v, s.o.Now())
	}
}

// drain sends what is due for h.
func (s *Service) drain(ctx context.Context, h *hook) {
	for ctx.Err() == nil {
		ds, err := s.o.Outbox.ClaimWebhookDeliveries(ctx, h.c.Name, concurrency, h.c.MaxAttempts, lease(h.c))
		if err != nil {
			if ctx.Err() == nil {
				s.o.Logger.Warn("webhook: claim deliveries", "webhook", h.c.Name, "err", err)
			}
			return
		}
		var wg sync.WaitGroup
		for _, d := range ds {
			wg.Go(func() { s.deliver(ctx, h, d) })
		}
		wg.Wait()
		if len(ds) < concurrency {
			return
		}
	}
}

// deliver makes one attempt and records its outcome.
func (s *Service) deliver(ctx context.Context, h *hook, d meta.WebhookDelivery) {
	start := time.Now()
	var status int
	var err error
	if h.mail != nil {
		err = s.sendMail(ctx, h, []meta.WebhookDelivery{d})
	} else {
		status, err = s.send(ctx, h, d)
	}
	s.finish(ctx, h, d, status, err, time.Since(start))
}

// finish records the outcome of an attempt at d.
func (s *Service) finish(ctx context.Context, h *hook, d meta.WebhookDelivery, status int, err error, took time.Duration) {
	// The outcome is recorded also while stopping.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	if err != nil && ctx.Err() != nil {
		if err := s.o.Outbox.ReleaseWebhookDelivery(sctx, d); err != nil {
			s.o.Logger.Warn("webhook: release delivery", "webhook", h.c.Name, "delivery", d.ID, "err", err)
		}
		return
	}
	r := meta.WebhookResult{StatusCode: status}
	result := "delivered"
	if err != nil {
		r.Error = err.Error()
		r.Dead = d.Attempts >= h.c.MaxAttempts
		r.Retry = s.o.Backoff(d.Attempts)
		result = "retry"
		if r.Dead {
			result = "dead"
		}
		s.o.Logger.Warn("webhook: delivery failed", "webhook", h.c.Name, "delivery", d.ID, "event_id", d.EventID,
			"attempt", d.Attempts, "result", result, "err", err)
	}
	held, err := s.o.Outbox.FinishWebhookDelivery(sctx, d, r)
	switch {
	case err != nil:
		// The lease runs out and the delivery is sent again.
		s.o.Logger.Warn("webhook: record delivery", "webhook", h.c.Name, "delivery", d.ID, "err", err)
	case !held:
		s.o.Logger.Warn("webhook: the delivery's lease ran out before its outcome was recorded", "webhook", h.c.Name, "delivery", d.ID)
	default:
		s.o.Metrics.attempt(h.c.Name, result, took)
	}
}

// send makes one request. Its error does not repeat the URL, the secret or
// anything the receiver answered but the status.
func (s *Service) send(ctx context.Context, h *hook, d meta.WebhookDelivery) (status int, err error) {
	key := h.key
	if !h.runtime {
		if key, err = s.secret(h.c); err != nil {
			return 0, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, h.c.Timeout.Std())
	defer cancel()
	if !h.c.AllowPrivateAddresses {
		// The dialer checks every direct connection; this also covers one
		// through a proxy, as far as names resolve here.
		if err := netguard.CheckURL(ctx, s.o.Resolver, h.c.URL); errors.Is(err, netguard.ErrBlocked) {
			return 0, errBlocked
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.c.URL, bytes.NewReader(d.Body))
	if err != nil {
		return 0, errors.New("the webhook's URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "stowhouse-webhook")
	sign(req.Header, key, d.EventID, s.o.Now(), d.Body)
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, sendError(err)
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, maxResponse)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("the receiver answered with status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

var errBlocked = errors.New("the receiver's address is loopback, private or otherwise internal; " +
	"set allow_private_addresses on the webhook if it is meant to be")

// sendError takes the URL out of a client error: url.Error repeats it.
func sendError(err error) error {
	if errors.Is(err, netguard.ErrBlocked) {
		return errBlocked
	}
	if ue, ok := errors.AsType[*url.Error](err); ok {
		if ue.Timeout() {
			return errors.New("the receiver did not answer in time")
		}
		return ue.Err
	}
	return err
}
