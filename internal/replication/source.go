// Package replication mirrors a hosted repository of one installation
// (the source) into a read-only hosted repository of another (the
// target), ADR 0045.
//
// The source side (Source) serves the repository's change feed, in the
// bundle record format of ADR 0039 (internal/bundle/record), and the
// blobs the repository references. The target side (Puller) pulls the
// feed from a stored cursor under a cluster lock, fetches and pins the
// blobs it lacks, and hands each page to an Applier: the import apply
// path of M5-BUNDLE-2, which writes records with the same invariant
// checks, policy, quota and GC guard as a bundle import.
package replication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Routes and headers of the source side.
const (
	// FeedRoute is the change feed of a repository.
	FeedRoute = "GET " + api.Prefix + "replication/{repo}/feed"
	// BlobRoute is a blob the repository named by ?repo= references.
	BlobRoute = "GET " + api.Prefix + "blobs/{digest}"
	// AccessRoute takes the downloads a target's clients made of a
	// repository's content (Source.AcceptAccess).
	AccessRoute = "POST " + api.Prefix + "replication/{repo}/access"

	// HeaderInstallID is the source installation's id.
	HeaderInstallID = "Stowhouse-Install-Id"
	// HeaderNext is the cursor to ask for next: the highest sequence
	// number the page covers, or the cursor asked with when it is empty.
	HeaderNext = "Stowhouse-Feed-Next"
	// HeaderHead is the repository's highest sequence number.
	HeaderHead = "Stowhouse-Feed-Head"
	// HeaderHorizon is the repository's re-seed horizon: the highest
	// sequence number of a pruned tombstone, or 0.
	HeaderHorizon = "Stowhouse-Feed-Horizon"
	// HeaderDigest is a blob response's digest.
	HeaderDigest = "Stowhouse-Digest"

	// ContentTypeFeed is the feed's media type.
	ContentTypeFeed = "application/x-ndjson"

	// DefaultPageSize is the limit of a feed request that names none.
	DefaultPageSize = config.DefaultReplicationPageSize
	// maxPageBytes is the size past which a page stops taking further
	// changes (it always takes one): the page is built in memory so a
	// failure never leaves a target with a truncated page that looks
	// complete.
	maxPageBytes = 32 << 20
	// enableBudget bounds the backfill one feed request runs.
	enableBudget = 20 * time.Second
	// maxAccessBody bounds an access report's body: meta.MaxAccessReport
	// entries of a name, a version and a time.
	maxAccessBody = 8 << 20
)

// Store is what the source side reads, and writes for AccessRoute.
type Store interface {
	meta.Replication
}

// Source serves the source side of replication: FeedRoute and BlobRoute.
type Source struct {
	// Store is the metadata store and Blobs the blob store.
	Store Store
	Blobs blob.Store
	// Auth authenticates requests; both routes need auth.ActionReplicate
	// on the repository. Nil allows every request (tests).
	Auth *auth.Authenticator
	// Repository returns the repository served under name now.
	Repository func(name string) (config.Repository, bool)
	Logger     *slog.Logger
	// Metrics may be nil.
	Metrics *SourceMetrics
	// Signer, when set, signs every feed page (ADR 0058).
	Signer *Signer
	// AcceptAccess mounts AccessRoute (replication.accept_access): the
	// replicate scope on a repository then also records the downloads a
	// target reports of what the repository holds. Off, the route does
	// not exist and replicate reads only.
	AcceptAccess bool
	// AccessResolution is access.resolution: a unit whose stored last
	// access is less than this older than a reported one is not written.
	AccessResolution time.Duration
	// Config mounts ConfigRoute (replication.serve_config, ADR 0125); nil:
	// the route does not exist.
	Config ConfigStore
	// Takes is this installation's own replication.config: what it has from
	// a source of its own is not served on. May be nil.
	Takes *config.RuntimeReplication
	// Now replaces time.Now in tests.
	Now func() time.Time
}

// Mount mounts the source routes with mount.
func (s *Source) Mount(mount func(pattern string, h http.Handler)) {
	mount(FeedRoute, http.HandlerFunc(s.serveFeed))
	mount(BlobRoute, http.HandlerFunc(s.serveBlob))
	if s.AcceptAccess {
		mount(AccessRoute, http.HandlerFunc(s.serveAccess))
	}
	if s.Config != nil {
		mount(ConfigRoute, http.HandlerFunc(s.serveConfig))
	}
}

// AccessReport is the body of AccessRoute: the last download of each
// unit a target's clients fetched since its previous report.
type AccessReport struct {
	Accesses []ReportedAccess `json:"accesses"`
}

// ReportedAccess is one unit's last download on a target: a hosted
// version, a hosted file of no version (Version "", Name its path) or an
// OCI manifest (Version the digest's text form).
type ReportedAccess struct {
	Name         string    `json:"name"`
	Version      string    `json:"version"`
	LastAccessed time.Time `json:"last_accessed"`
}

// serveAccess answers AccessRoute (ADR 0045 section 5 as amended): it
// records the reported downloads as downloads of the repository's own
// clients are recorded, for the units the repository holds now and
// nothing else, so a target cannot write access rows of content that
// does not exist or of another repository. A time in the future is
// recorded as now: a target's clock cannot keep content past its use.
func (s *Source) serveAccess(w http.ResponseWriter, r *http.Request) {
	repo := r.PathValue("repo")
	if _, ok := s.authorize(w, r, repo); !ok {
		return
	}
	var rep AccessReport
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAccessBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the report is larger than %d bytes", maxAccessBody))
			return
		}
		writeError(w, http.StatusBadRequest, "the body is not an access report: "+err.Error())
		return
	}
	if len(rep.Accesses) > meta.MaxAccessReport {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("a report holds at most %d accesses, got %d", meta.MaxAccessReport, len(rep.Accesses)))
		return
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	touches := make([]meta.AccessTouch, len(rep.Accesses))
	for i, a := range rep.Accesses {
		t := meta.AccessTouch{Repo: repo, Name: a.Name, Version: a.Version, At: a.LastAccessed}
		if !meta.ValidAccessTouch(t) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("accesses[%d] needs a name and a last_accessed time, as text that can be stored", i))
			return
		}
		if t.At.After(now) {
			t.At = now
		}
		touches[i] = t
	}
	n, err := s.Store.TouchHeldAccess(r.Context(), repo, touches, s.AccessResolution)
	if err != nil {
		s.Logger.ErrorContext(r.Context(), "replication: access report", "repo", repo, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
		return
	}
	s.Metrics.accessReported(repo, len(touches), n)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Recorded int64 `json:"recorded"`
	}{n})
}

// CodeReseedRequired is the "code" of the feed's 410 answer to a cursor
// below the repository's re-seed horizon (ADR 0045 section 4): the
// source pruned tombstones the target has not applied, so following the
// feed from that cursor would keep what the source deleted.
const CodeReseedRequired = "reseed_required"

// errBelowHorizon is serveFeed's own error for such a cursor.
type errBelowHorizon struct {
	after, horizon int64
	// oldTarget is whether the request has a cursor and names no
	// bootstrap horizon. A target of this release sends one with every
	// request once it has state, so this is a target of a release from
	// before tombstone pruning (or a request made by hand): it reports
	// the answer as a failed fetch and cannot tell that it must be
	// re-seeded, so the answer says so first, within the part of an
	// error body such a target keeps.
	oldTarget bool
}

func (e errBelowHorizon) Error() string {
	if e.oldTarget {
		return fmt.Sprintf("upgrade this replication target, then re-seed it (stowhouse replication reseed): its request names no bootstrap horizon, so it runs a release from before tombstone pruning, and its cursor %d is below the re-seed horizon %d: deletes at or below the horizon were pruned from the feed",
			e.after, e.horizon)
	}
	return fmt.Sprintf("the cursor %d is below the re-seed horizon %d: deletes at or below the horizon were pruned from the feed; re-seed the target (stowhouse replication reseed)",
		e.after, e.horizon)
}

// belowHorizonAllowed reports whether the feed serves the cursor after
// under horizon. At or above it the target has applied every pruned
// delete. Below it, the target must have started from nothing under this
// very horizon, so everything it holds was read after those tombstones
// were pruned: it says so with ?bootstrap=, the horizon its first page
// reported, which it stored before applying that page (bootstrap -1: the
// request names none). A first request (after 0, no bootstrap) is a
// target with no state at all. Once the horizon has moved past the one a
// target started under, a delete of something it already holds may be
// among what was pruned, and it is refused.
func belowHorizonAllowed(after, bootstrap, horizon int64) bool {
	return after >= horizon || bootstrap == horizon || (after == 0 && bootstrap < 0)
}

// writeError answers {"error": msg} with status.
func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{msg})
}

// authorize checks that r carries credentials, then that repo is hosted
// and that they may replicate it, so an unauthenticated client learns
// nothing about which repositories exist. It answers the request and
// returns false when not.
func (s *Source) authorize(w http.ResponseWriter, r *http.Request, repo string) (config.Repository, bool) {
	id, ok := s.authenticate(w, r)
	if !ok {
		return config.Repository{}, false
	}
	rc, ok := s.Repository(repo)
	if !ok || rc.Type != config.TypeHosted {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no hosted repository %q", repo))
		return config.Repository{}, false
	}
	if s.Auth != nil {
		if err := s.Auth.Authorize(id, repo, auth.ActionReplicate, ""); err != nil {
			s.Auth.Deny(w, r, repo, err)
			return config.Repository{}, false
		}
	}
	return rc, true
}

// authenticate answers a request without good credentials and returns false.
func (s *Source) authenticate(w http.ResponseWriter, r *http.Request) (auth.Identity, bool) {
	if s.Auth == nil {
		return auth.Identity{}, true
	}
	id, err := s.Auth.Authenticate(r)
	var limited *auth.RateLimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", limited.RetryAfter())
		writeError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
		return auth.Identity{}, false
	case err != nil:
		w.Header().Set("WWW-Authenticate", `Bearer realm="stowhouse"`)
		writeError(w, http.StatusUnauthorized, "replication needs credentials")
		return auth.Identity{}, false
	}
	return id, true
}

// serveFeed answers FeedRoute: ?after= (default 0) and ?limit= (default
// DefaultPageSize, at most meta.MaxFeedPage). The page is built whole in
// one snapshot, then sent with its length, so a target reads either all
// of it or an error.
func (s *Source) serveFeed(w http.ResponseWriter, r *http.Request) {
	repo := r.PathValue("repo")
	rc, ok := s.authorize(w, r, repo)
	if !ok {
		return
	}
	after, limit, msg := pageArgs(r)
	bootstrap := int64(-1)
	if v := r.URL.Query().Get("bootstrap"); v != "" && msg == "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			msg = fmt.Sprintf("bootstrap must be a sequence number, got %q", v)
		}
		bootstrap = n
	}
	// A target that knows the promotion kind asks for the log rows;
	// one that does not would refuse a page carrying them.
	var opts []RenderOption
	switch v := r.URL.Query().Get("promotions"); {
	case msg != "":
	case v == "1":
		opts = append(opts, WithPromotions())
	case v != "" && v != "0":
		msg = fmt.Sprintf("promotions must be 0 or 1, got %q", v)
	}
	// So with custom properties, a field an earlier release refuses.
	switch v := r.URL.Query().Get("properties"); {
	case msg != "":
	case v == "1":
		opts = append(opts, WithProperties())
	case v != "" && v != "0":
		msg = fmt.Sprintf("properties must be 0 or 1, got %q", v)
	}
	nonce, nmsg := nonceArg(r)
	if msg == "" {
		msg = nmsg
	}
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if !s.enable(w, r) {
		return
	}
	var page *Page
	var horizon int64
	err := s.Store.ReplicationFeed(r.Context(), repo, after, limit, func(head meta.FeedHead, changes []meta.Change, snap meta.FeedSnapshot) error {
		horizon = head.Horizon
		if !belowHorizonAllowed(after, bootstrap, head.Horizon) {
			return errBelowHorizon{after: after, horizon: head.Horizon, oldTarget: bootstrap < 0}
		}
		var err error
		page, err = Render(r.Context(), snap, rc.Ecosystem(), head, after, changes, maxPageBytes, opts...)
		// A page that takes every remaining change moves the cursor to
		// the head, which is never below the horizon: the tombstones
		// pruned above the last surviving change leave nothing to read
		// there, and a cursor left below them would be refused next.
		if err == nil && len(changes) < limit && (len(changes) == 0 || page.Next == changes[len(changes)-1].Seq) {
			page.Next = max(page.Next, head.Head)
		}
		s.Metrics.served(head.Keys)
		return err
	})
	var below errBelowHorizon
	switch {
	case errors.As(err, &below):
		s.Metrics.belowHorizon(repo)
		if below.oldTarget {
			// Such a target neither reports reseed_required nor alerts
			// on it: the source is the only place that can name it.
			s.Metrics.oldTarget(repo)
			s.Logger.WarnContext(r.Context(), "replication: a target of a release from before tombstone pruning is below the re-seed horizon; it stalls until it is upgraded and re-seeded",
				"repo", repo, "after", below.after, "horizon", below.horizon, "remote", r.RemoteAddr)
		}
		w.Header().Set(HeaderHorizon, strconv.FormatInt(below.horizon, 10))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_ = json.NewEncoder(w).Encode(struct {
			Error   string `json:"error"`
			Code    string `json:"code"`
			Horizon int64  `json:"horizon"`
		}{below.Error(), CodeReseedRequired, below.horizon})
		return
	case errors.Is(err, meta.ErrFeedBusy):
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "the replication feed is busy; retry")
		return
	case errors.Is(err, ErrPageTooLarge):
		s.Metrics.tooLarge(repo)
		s.Logger.ErrorContext(r.Context(), "replication: a change does not fit in a page; the feed of this repository is stuck until it changes", "repo", repo, "err", err)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err != nil {
		s.Logger.ErrorContext(r.Context(), "replication: feed", "repo", repo, "after", after, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
		return
	}
	h := w.Header()
	if err := s.Signer.signPage(h, repo, after, limit, bootstrap, nonce, horizon, page); err != nil {
		s.Logger.ErrorContext(r.Context(), "replication: signing the feed page", "repo", repo, "after", after, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
		return
	}
	h.Set("Content-Type", ContentTypeFeed)
	h.Set("Content-Length", strconv.Itoa(len(page.Body)))
	h.Set(HeaderInstallID, page.InstallID)
	h.Set(HeaderNext, strconv.FormatInt(page.Next, 10))
	h.Set(HeaderHead, strconv.FormatInt(page.Head, 10))
	h.Set(HeaderHorizon, strconv.FormatInt(horizon, 10))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(page.Body)
}

// enable makes the installation a replication source on the first feed
// request (ADR 0045 section 1): the triggers start recording and existing
// content is backfilled. A backfill that does not finish within
// enableBudget answers 503 with Retry-After; the next request carries on.
func (s *Source) enable(w http.ResponseWriter, r *http.Request) bool {
	ctx, cancel := context.WithTimeout(r.Context(), enableBudget)
	defer cancel()
	ready, err := s.Store.EnableReplicationSource(ctx)
	switch {
	case ready:
		return true
	case err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, meta.ErrFeedBusy):
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "the replication feed is being prepared; retry")
	default:
		s.Logger.ErrorContext(r.Context(), "replication: enabling the source", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
	}
	return false
}

// pageArgs parses ?after= and ?limit=, or returns a message.
func pageArgs(r *http.Request) (after int64, limit int, msg string) {
	q := r.URL.Query()
	limit = DefaultPageSize
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return 0, 0, fmt.Sprintf("after must be a sequence number, got %q", v)
		}
		after = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > meta.MaxFeedPage {
			return 0, 0, fmt.Sprintf("limit must be 1 to %d, got %q", meta.MaxFeedPage, v)
		}
		limit = n
	}
	return after, limit, ""
}

// serveBlob answers BlobRoute: the blob, if the repository named by
// ?repo= references it now (meta.Replication.RepoHoldsBlob), and 404
// otherwise, so replicating one repository never reads another's bytes.
// It records no download (ADR 0045 section 5).
func (s *Source) serveBlob(w http.ResponseWriter, r *http.Request) {
	repo := r.URL.Query().Get("repo")
	if _, ok := s.authorize(w, r, repo); !ok {
		return
	}
	d, err := blob.ParseDigest(r.PathValue("digest"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	ok, err := s.Store.RepoHoldsBlob(ctx, repo, d)
	if err != nil {
		s.Logger.ErrorContext(ctx, "replication: blob", "repo", repo, "digest", d.String(), "err", err)
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("repository %q does not reference %s", repo, d))
		return
	}
	rc, info, err := s.Blobs.Get(ctx, d)
	switch {
	case errors.Is(err, blob.ErrNotFound):
		writeError(w, http.StatusNotFound, fmt.Sprintf("blob %s is not stored", d))
		return
	case err != nil:
		s.Logger.ErrorContext(ctx, "replication: blob", "repo", repo, "digest", d.String(), "err", err)
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
		return
	}
	defer rc.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
	h.Set(HeaderDigest, d.String())
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, rc); err != nil {
		// The client sees a short body; the digest check on its side
		// refuses it.
		s.Logger.WarnContext(ctx, "replication: blob copy", "repo", repo, "digest", d.String(), "err", err)
	}
}
