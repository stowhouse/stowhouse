package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Usage (ADR 0044) in the in-memory store is computed from the content
// maps on every read, so it is always exact and ReconcileUsage never finds
// drift; the quota checks run under the mutex of the content a write
// touches, so concurrent writers to one repository are serialised as the
// Postgres store's usage row serialises them.

// usageMem is what the in-memory store keeps about usage besides the
// content: when each repository was last reconciled, and the blob links
// a test marked as never measured.
type usageMem struct {
	reconciled map[string]time.Time // guarded by Store.mu
}

// hostedBytes returns the bytes of repo's hosted files. h.mu is held.
func (h *hosted) bytes(repo string) int64 {
	var n int64
	for _, f := range h.files {
		if f.Repo == repo {
			n += f.Size
		}
	}
	return n
}

// ociBytes returns the bytes of repo's manifests and blob links. o.mu is
// held.
func (o *ociContent) bytes(repo string) int64 {
	var n int64
	for _, m := range o.manifests {
		if m.Repo == repo {
			n += m.Size
		}
	}
	for _, l := range o.links {
		if l.Repo == repo {
			n += l.Size
		}
	}
	return n
}

// namespaceBytes returns the bytes of repo's hosted files in namespace
// ns. h.mu is held.
func (h *hosted) namespaceBytes(repo, ns string) int64 {
	var n int64
	for _, f := range h.files {
		if f.Repo == repo && meta.HostedNamespace(f.Name) == ns {
			n += f.Size
		}
	}
	return n
}

// namespaceBytes returns the bytes of repo's manifests and blob links in
// namespace ns. o.mu is held.
func (o *ociContent) namespaceBytes(repo, ns string) int64 {
	var n int64
	for _, m := range o.manifests {
		if m.Repo == repo && meta.OCINamespace(m.Name) == ns {
			n += m.Size
		}
	}
	for _, l := range o.links {
		if l.Repo == repo && meta.OCINamespace(l.Name) == ns {
			n += l.Size
		}
	}
	return n
}

// overNamespaceQuota returns the *meta.QuotaError of a write adding delta
// bytes to namespace ns of repo, which holds used() bytes, under limits,
// or nil. used is only called when ns has a limit.
func overNamespaceQuota(repo, ns string, used func(repo, ns string) int64, delta int64, limits map[string]int64) error {
	limit := meta.NamespaceLimit(limits, ns)
	if limit <= 0 || delta <= 0 {
		return nil
	}
	u := used(repo, ns)
	if u+delta <= limit {
		return nil
	}
	return &meta.QuotaError{Repo: repo, Namespace: ns, Used: u, Adding: delta, Max: limit}
}

// unmeasured reports whether repo, or its namespace ns when ns is not
// empty, holds a blob link that was never measured. o.mu is held.
func (o *ociContent) unmeasured(repo, ns string) bool {
	for k := range o.unsized {
		if l, ok := o.links[k]; ok && l.Repo == repo && (ns == "" || meta.OCINamespace(l.Name) == ns) {
			return true
		}
	}
	return false
}

// overQuotas returns the *meta.QuotaError of a write adding delta bytes
// to image name of repo under the repository's limit maxBytes and the
// namespace limits, or nil: over a limit, or under one that cannot be
// checked while blob links are unmeasured, the repository's first, as the
// Postgres store's deferred checks answer. o.mu is held.
func (o *ociContent) overQuotas(repo, name string, delta, maxBytes int64, limits map[string]int64) error {
	if err := overQuota(repo, o.bytes(repo), delta, maxBytes); err != nil {
		return err
	}
	if maxBytes > 0 && delta > 0 && o.unmeasured(repo, "") {
		return &meta.QuotaError{Repo: repo, Max: maxBytes, Unmeasured: true}
	}
	ns := meta.OCINamespace(name)
	if err := overNamespaceQuota(repo, ns, o.namespaceBytes, delta, limits); err != nil {
		return err
	}
	if limit := meta.NamespaceLimit(limits, ns); limit > 0 && delta > 0 && o.unmeasured(repo, ns) {
		return &meta.QuotaError{Repo: repo, Namespace: ns, Max: limit, Unmeasured: true}
	}
	return nil
}

// GetNamespaceUsage implements meta.Usage.
func (s *Store) GetNamespaceUsage(ctx context.Context, repo, ns string) (meta.NamespaceUsage, error) {
	u := meta.NamespaceUsage{Repo: repo, Namespace: ns}
	if ns == "" {
		return u, nil
	}
	all, err := s.ListNamespaceUsage(ctx, repo)
	if err != nil {
		return meta.NamespaceUsage{}, err
	}
	for _, x := range all {
		if x.Namespace == ns {
			return x, nil
		}
	}
	return u, nil
}

// ListNamespaceUsage implements meta.Usage.
func (s *Store) ListNamespaceUsage(_ context.Context, repo string) ([]meta.NamespaceUsage, error) {
	by := map[string]*meta.NamespaceUsage{}
	add := func(ns string, size int64) {
		if ns == "" {
			return
		}
		u := by[ns]
		if u == nil {
			u = &meta.NamespaceUsage{Repo: repo, Namespace: ns}
			by[ns] = u
		}
		u.Bytes += size
		u.Files++
	}
	h := &s.hosted
	h.mu.Lock()
	for _, f := range h.files {
		if f.Repo == repo {
			add(meta.HostedNamespace(f.Name), f.Size)
		}
	}
	h.mu.Unlock()
	o := &s.oci
	o.mu.Lock()
	for _, x := range o.manifests {
		if x.Repo == repo {
			add(meta.OCINamespace(x.Name), x.Size)
		}
	}
	for _, l := range o.links {
		if l.Repo == repo {
			add(meta.OCINamespace(l.Name), l.Size)
		}
	}
	o.mu.Unlock()
	out := make([]meta.NamespaceUsage, 0, len(by))
	for _, u := range by {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(a, b meta.NamespaceUsage) int { return cmp.Compare(a.Namespace, b.Namespace) })
	return out, nil
}

func invalidUsage(format string, args ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), meta.ErrInvalid)
}

// overQuota returns the *meta.QuotaError of a write adding delta bytes to
// repo, which holds used, under the limit maxBytes, or nil.
func overQuota(repo string, used, delta, maxBytes int64) error {
	if maxBytes <= 0 || delta <= 0 || used+delta <= maxBytes {
		return nil
	}
	return &meta.QuotaError{Repo: repo, Used: used, Adding: delta, Max: maxBytes}
}

// GetUsage implements meta.Usage.
func (s *Store) GetUsage(_ context.Context, repo string) (meta.RepoUsage, error) {
	return s.usage(repo), nil
}

func (s *Store) usage(repo string) meta.RepoUsage {
	u := meta.RepoUsage{Repo: repo}
	h := &s.hosted
	h.mu.Lock()
	for _, f := range h.files {
		if f.Repo == repo {
			u.Bytes += f.Size
			u.Files++
		}
	}
	h.mu.Unlock()
	m := s.MemStore
	m.mu.Lock()
	for _, a := range m.arts {
		if a.Repo == repo {
			u.Bytes += a.Size
			u.Files++
		}
	}
	m.mu.Unlock()
	o := &s.oci
	o.mu.Lock()
	for _, x := range o.manifests {
		if x.Repo == repo {
			u.Bytes += x.Size
			u.Files++
		}
	}
	for _, l := range o.links {
		if l.Repo == repo {
			u.Bytes += l.Size
			u.Files++
		}
	}
	o.mu.Unlock()
	s.mu.Lock()
	u.ReconciledAt = s.use.reconciled[repo]
	s.mu.Unlock()
	return u
}

// ListUsage implements meta.Usage.
func (s *Store) ListUsage(_ context.Context) ([]meta.RepoUsage, error) {
	repos := map[string]bool{}
	h := &s.hosted
	h.mu.Lock()
	for _, f := range h.files {
		repos[f.Repo] = true
	}
	h.mu.Unlock()
	m := s.MemStore
	m.mu.Lock()
	for _, a := range m.arts {
		repos[a.Repo] = true
	}
	m.mu.Unlock()
	o := &s.oci
	o.mu.Lock()
	for _, x := range o.manifests {
		repos[x.Repo] = true
	}
	for _, l := range o.links {
		repos[l.Repo] = true
	}
	o.mu.Unlock()
	s.mu.Lock()
	for r := range s.use.reconciled {
		repos[r] = true
	}
	s.mu.Unlock()
	out := make([]meta.RepoUsage, 0, len(repos))
	for r := range repos {
		out = append(out, s.usage(r))
	}
	slices.SortFunc(out, func(a, b meta.RepoUsage) int { return cmp.Compare(a.Repo, b.Repo) })
	return out, nil
}

// ReconcileUsage implements meta.Usage.
func (s *Store) ReconcileUsage(_ context.Context, repo string, now time.Time) (before, after meta.RepoUsage, err error) {
	if repo == "" || !storableAll(repo) {
		return meta.RepoUsage{}, meta.RepoUsage{}, invalidUsage("usage: repository %q is not a valid name", repo)
	}
	before = s.usage(repo)
	s.mu.Lock()
	if s.use.reconciled == nil {
		s.use.reconciled = map[string]time.Time{}
	}
	s.use.reconciled[repo] = dbTime(now)
	s.mu.Unlock()
	return before, s.usage(repo), nil
}

// UnsizedBlobLinks implements meta.Usage: the links a test marked with
// UnsizeBlobLink.
func (s *Store) UnsizedBlobLinks(_ context.Context, after meta.UnsizedBlobLink, limit int) ([]meta.UnsizedBlobLink, error) {
	if limit <= 0 {
		limit = 500
	}
	o := &s.oci
	o.mu.Lock()
	var out []meta.UnsizedBlobLink
	for k := range o.unsized {
		l, ok := o.links[k]
		if !ok {
			continue
		}
		u := meta.UnsizedBlobLink{Repo: l.Repo, Name: l.Name, Digest: l.Digest}
		if compareUnsized(u, after) > 0 {
			out = append(out, u)
		}
	}
	o.mu.Unlock()
	slices.SortFunc(out, compareUnsized)
	return out[:min(len(out), limit)], nil
}

func compareUnsized(a, b meta.UnsizedBlobLink) int {
	return cmp.Or(strings.Compare(a.Repo, b.Repo), strings.Compare(a.Name, b.Name), slices.Compare(a.Digest[:], b.Digest[:]))
}

// SetBlobLinkSize implements meta.Usage.
func (s *Store) SetBlobLinkSize(_ context.Context, u meta.UnsizedBlobLink, size int64) error {
	if size < 0 {
		return invalidUsage("oci blob link %s %q %s: negative size %d", u.Repo, u.Name, u.Digest, size)
	}
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	k := ociKey(u.Repo, u.Name, u.Digest.String())
	l, ok := o.links[k]
	if !o.unsized[k] || !ok {
		return nil
	}
	l.Size = size
	o.links[k] = l
	delete(o.unsized, k)
	return nil
}

// UnsizeBlobLink marks a blob link as never measured, as a link written
// before ADR 0044 (or by an earlier release) is: it counts 0 bytes until
// SetBlobLinkSize measures it. It reports whether the link exists.
func (s *Store) UnsizeBlobLink(repo, name string, d blob.Digest) bool {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	k := ociKey(repo, name, d.String())
	l, ok := o.links[k]
	if !ok {
		return false
	}
	l.Size = 0
	o.links[k] = l
	if o.unsized == nil {
		o.unsized = map[string]bool{}
	}
	o.unsized[k] = true
	return true
}
