package sigstore

import (
	"fmt"
	"sync"

	"github.com/sigstore/sigstore-go/pkg/tuf"
	tufconfig "github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

// TUFOptions locate a TUF repository serving a trusted root.
type TUFOptions struct {
	// URL is the repository's base URL.
	URL string
	// Root is the TUF root.json the repository's metadata must chain to;
	// nil means the sigstore public-good TUF root sigstore-go embeds.
	Root []byte
}

// tufVersions are the versions of the top-level TUF metadata a client has
// verified.
type tufVersions struct{ timestamp, snapshot, targets int64 }

// TUFClient fetches trusted roots from one TUF repository. It keeps, in
// memory only (ADR 0004: nodes are stateless), the newest TUF root and
// metadata versions it has committed: every fetch starts from that root, so
// root rotations only move forward, and refuses timestamp, snapshot or
// targets metadata older than what it has committed, so a mirror or an
// attacker replaying old, still-unexpired metadata cannot roll the trusted
// root back. A fresh updater is built per fetch (go-tuf allows one refresh
// per updater); the state above carries the protection across them. Safe
// for concurrent use.
type TUFClient struct {
	url string

	mu       sync.Mutex
	root     []byte
	versions tufVersions
}

// NewTUFClient returns a client for the repository o names.
func NewTUFClient(o TUFOptions) *TUFClient {
	root := o.Root
	if root == nil {
		root = tuf.DefaultRoot()
	}
	return &TUFClient{url: o.URL, root: root}
}

// tufFetch is a verified fetch not yet committed: the trusted root's JSON
// and the TUF state that produced it.
type tufFetch struct {
	trustedRoot []byte
	tufRoot     []byte
	versions    tufVersions
}

// fetch downloads and verifies the repository's metadata and trusted root
// target. It does not change the client: commit records the result once
// the caller has accepted the trusted root.
func (c *TUFClient) fetch() (tufFetch, error) {
	c.mu.Lock()
	start, floor := c.root, c.versions
	c.mu.Unlock()
	cfg, err := tufconfig.New(c.url, start)
	if err != nil {
		return tufFetch{}, fmt.Errorf("sigstore: tuf %s: %w", c.url, err)
	}
	cfg.DisableLocalCache = true
	up, err := updater.New(cfg)
	if err != nil {
		return tufFetch{}, fmt.Errorf("sigstore: tuf %s: %w", c.url, err)
	}
	if err := up.Refresh(); err != nil {
		return tufFetch{}, fmt.Errorf("sigstore: tuf %s: %w", c.url, err)
	}
	tm := up.GetTrustedMetadataSet()
	got := tufVersions{
		timestamp: tm.Timestamp.Signed.Version,
		snapshot:  tm.Snapshot.Signed.Version,
		targets:   tm.Targets["targets"].Signed.Version,
	}
	for _, v := range []struct {
		role      string
		got, have int64
	}{{"timestamp", got.timestamp, floor.timestamp}, {"snapshot", got.snapshot, floor.snapshot}, {"targets", got.targets, floor.targets}} {
		if v.got < v.have {
			return tufFetch{}, fmt.Errorf("sigstore: tuf %s: %s metadata version %d is older than version %d already trusted (rollback refused)",
				c.url, v.role, v.got, v.have)
		}
	}
	ti, err := up.GetTargetInfo(TrustedRootTarget)
	if err != nil {
		return tufFetch{}, fmt.Errorf("sigstore: tuf %s: %w", c.url, err)
	}
	_, b, err := up.DownloadTarget(ti, "", "")
	if err != nil {
		return tufFetch{}, fmt.Errorf("sigstore: tuf %s: %w", c.url, err)
	}
	tufRoot, err := tm.Root.ToBytes(false)
	if err != nil {
		return tufFetch{}, fmt.Errorf("sigstore: tuf %s: %w", c.url, err)
	}
	return tufFetch{trustedRoot: b, tufRoot: tufRoot, versions: got}, nil
}

// commit makes f the state later fetches start from.
func (c *TUFClient) commit(f tufFetch) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.root, c.versions = f.tufRoot, f.versions
}

// FetchTrustedRoot fetches the trusted root from a TUF repository, verifying
// the repository's metadata from o.Root up, and returns its JSON. Nothing
// is cached on disk.
func FetchTrustedRoot(o TUFOptions) ([]byte, error) {
	f, err := NewTUFClient(o).fetch()
	if err != nil {
		return nil, err
	}
	if _, err := ParseTrustedRoot(f.trustedRoot); err != nil {
		return nil, fmt.Errorf("sigstore: tuf %s: %w", o.URL, err)
	}
	return f.trustedRoot, nil
}
