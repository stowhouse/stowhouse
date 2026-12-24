package upstream

import (
	"context"
	"errors"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// An artifact index entry means one thing: these bytes were fetched from
// this repository's upstream for this key, and verified (by Expect, or by
// being the digest of what was received). Artifact serves an indexed key
// from the blob store without asking the upstream, so an entry for bytes
// that were never fetched for it would serve whatever the shared blob
// store holds under that digest, another repository's content included.
// Nothing here records a digest the Client has not received (ADR 0030).

// IndexDocument indexes doc, a document Document returned (fetched from
// this upstream, possibly earlier and served from the cache), as the
// artifact key, unless the key is indexed already, and returns the
// indexed artifact. The entry's CreatedAt is the first time any replica
// indexed it, since PutArtifact keeps an existing entry's CreatedAt: an
// OCI proxy reads it as the first time it saw the content (ADR 0030).
// key's Repo is ignored; rawURL is recorded as the upstream URL.
func (c *Client) IndexDocument(ctx context.Context, key meta.ArtifactKey, doc *Document, rawURL string) (meta.Artifact, error) {
	key.Repo = c.repo
	switch {
	case doc == nil || doc.Digest.IsZero():
		return meta.Artifact{}, fmt.Errorf("upstream: %s: index document: no fetched document", c.repo)
	case key.Coordinates.Validate() != nil || key.Coordinates.Version == "" || key.Filename == "":
		return meta.Artifact{}, fmt.Errorf("upstream: %s: index document: artifact %s %q needs valid coordinates with a version and a filename",
			c.repo, key.Coordinates, key.Filename)
	}
	got, err := c.meta.GetArtifact(ctx, key)
	switch {
	case err == nil && got.Digest == doc.Digest:
		return got, nil
	case err != nil && !errors.Is(err, meta.ErrNotFound):
		return meta.Artifact{}, fmt.Errorf("upstream: %s: read artifact index: %w", c.repo, err)
	}
	a := meta.Artifact{ArtifactKey: key, Digest: doc.Digest, Size: doc.Size, UpstreamURL: rawURL, CreatedAt: c.now()}
	if inquiry.Active(ctx) {
		return a, nil // What a client's request would index now.
	}
	if err := c.meta.PutArtifact(ctx, a); err != nil {
		return meta.Artifact{}, fmt.Errorf("upstream: %s: index artifact %s: %w", c.repo, key.Filename, err)
	}
	if c.onCached != nil {
		c.onCached(a)
	}
	return c.Indexed(ctx, key)
}

// Indexed returns the artifact index entry of key (its Repo is ignored),
// or an error wrapping meta.ErrNotFound.
func (c *Client) Indexed(ctx context.Context, key meta.ArtifactKey) (meta.Artifact, error) {
	key.Repo = c.repo
	a, err := c.meta.GetArtifact(ctx, key)
	if err != nil {
		return meta.Artifact{}, fmt.Errorf("upstream: %s: read artifact index: %w", c.repo, err)
	}
	return a, nil
}

// linkContentType marks a document cache row written by Link, which no
// Document request reads.
const linkContentType = "application/vnd.stowhouse.link"

// Link records, once, that key points at target, content already fetched
// from this upstream (an OCI index that lists the manifest key names). It
// lives in the document cache under key, which the caller keeps apart from
// the keys it fetches documents under, and never in the artifact index:
// it says nothing about bytes being fetched. A key already linked keeps its
// first target.
func (c *Client) Link(ctx context.Context, key string, target blob.Digest) error {
	if key == "" || target.IsZero() {
		return fmt.Errorf("upstream: %s: link needs a key and a target", c.repo)
	}
	if inquiry.Active(ctx) {
		return nil
	}
	_, err := c.meta.GetDocument(ctx, c.repo, key)
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("upstream: %s: read link %s: %w", c.repo, key, err)
	}
	d := meta.Document{Repo: c.repo, Key: key, ContentType: linkContentType, FetchedAt: c.now(), Digest: target}
	if err := c.meta.PutDocument(ctx, d); err != nil {
		return fmt.Errorf("upstream: %s: record link %s: %w", c.repo, key, err)
	}
	return nil
}

// Linked returns the target Link recorded for key, and false when there
// is none (or the row under key is not a link).
func (c *Client) Linked(ctx context.Context, key string) (blob.Digest, bool, error) {
	d, err := c.meta.GetDocument(ctx, c.repo, key)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return blob.Digest{}, false, nil
	case err != nil:
		return blob.Digest{}, false, fmt.Errorf("upstream: %s: read link %s: %w", c.repo, key, err)
	case d.ContentType != linkContentType || d.NotFound:
		return blob.Digest{}, false, nil
	}
	return d.Digest, true, nil
}
