package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// What the Client does under an inquiry (package inquiry, ADR 0091), a
// request that asks what a download would be answered and is served
// nothing: a cached document answers it at any age, the upstream is asked
// for metadata only when the inquiry may fetch, and the content of an
// allowed version is never read.

// observeCache reports how a request was answered, unless it is an
// inquiry, which is no client's use of the cache.
func (c *Client) observeCache(ctx context.Context, kind Kind, result CacheResult) {
	if !inquiry.Active(ctx) {
		c.obs.ObserveCache(c.repo, kind, result)
	}
}

// notAsked is the error for what, which q does not have fetched. It wraps
// ErrUnavailable, so no handler takes it for a "not found".
func (c *Client) notAsked(q *inquiry.Inquiry, what string) error {
	q.Miss(c.repo, what)
	return fmt.Errorf("%w: %s: %w", ErrUnavailable, c.repo, &inquiry.NotAskedError{What: what})
}

// inquiredDocument answers q with the cached copy of req's document, past
// its TTL, when there is one (have).
func (c *Client) inquiredDocument(ctx context.Context, q *inquiry.Inquiry, req DocumentRequest, cached meta.Document, have bool) (*Document, error) {
	if have {
		d, err := c.open(ctx, docResult{doc: cached, result: CacheHit})
		if err == nil {
			q.SetStale()
			return d, nil
		}
		if !errors.Is(err, blob.ErrNotFound) {
			return nil, err
		}
	}
	return nil, c.notAsked(q, "document "+req.Key)
}

// CachedDigest returns the digest of key's artifact in the index, or the zero
// Digest when it is not there. Nothing is fetched or opened: it is for an
// inquiry about a file that is judged by its content.
func (c *Client) CachedDigest(ctx context.Context, key meta.ArtifactKey) (blob.Digest, error) {
	key.Repo = c.repo
	a, err := c.meta.GetArtifact(ctx, key)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return blob.Digest{}, fmt.Errorf("upstream: %s: read artifact index: %w", c.repo, err)
	}
	return a.Digest, nil
}

// inquiredContent answers q, whose version the repository's rules allowed,
// for the version's content: no bytes, so that the handler ends as it does
// for a download it serves. An offline repository has only what is cached.
func (c *Client) inquiredContent(ctx context.Context, q *inquiry.Inquiry, req ArtifactRequest) (*Artifact, error) {
	if c.cfg.Offline {
		a, err := c.meta.GetArtifact(ctx, req.Key)
		switch {
		case errors.Is(err, meta.ErrNotFound) || err == nil && !matches(a, req.Expect):
			return nil, c.offline(req.Key.Coordinates.String() + " " + req.Key.Filename)
		case err != nil:
			return nil, fmt.Errorf("upstream: %s: read artifact index: %w", c.repo, err)
		}
	}
	q.Reach(c.repo)
	return &Artifact{Body: http.NoBody, Artifact: meta.Artifact{ArtifactKey: req.Key}, Result: CacheHit}, nil
}
