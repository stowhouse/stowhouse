package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Storage usage and quotas (ADR 0044). Usage is the logical bytes and
// files of a repository: the sum of the sizes of its hosted_files,
// artifacts, oci_manifests and oci_blob_links rows, each row counted in
// full whatever other rows share its blob. The store keeps it in the
// transaction of every write to those rows, from any path, and a write
// that carries a limit (HostedPublish.MaxBytes and the like) fails with a
// *QuotaError, writing nothing, when it would take its repository's usage
// over the limit.

// ErrQuotaExceeded is wrapped by the error of a write refused because it
// would take a repository's usage over its quota. Nothing is written when
// it is returned.
var ErrQuotaExceeded = errors.New("repository storage quota exceeded")

// QuotaError is the error, wrapping ErrQuotaExceeded, of a write over a
// repository's quota.
type QuotaError struct {
	Repo string
	// Namespace, when not empty, is the namespace whose limit
	// (quota.namespaces) refused the write; Used, Adding and Max are then
	// the namespace's. Empty, the repository's own limit refused it.
	Namespace string
	// Used is the repository's usage before the write, Adding the bytes
	// the write would have added, net of those it frees, and Max the
	// limit.
	Used, Adding, Max int64
	// Unmeasured is set when the write was refused not because it would
	// pass the limit but because the repository, or the namespace, holds
	// OCI blob links whose size was never measured: they count as
	// nothing, so the limit cannot be checked until the usage reconcile
	// has measured them. Used and Adding are then zero.
	Unmeasured bool
}

func (e *QuotaError) Error() string {
	if e.Unmeasured {
		const why = "holds OCI blob links whose size is not measured yet, so its storage quota (%s) cannot be checked: " +
			"writes that add bytes are refused until the usage reconcile has measured them"
		if e.Namespace != "" {
			return fmt.Sprintf("namespace %s of repository %s "+why, e.Namespace, e.Repo, "quota.namespaces")
		}
		return fmt.Sprintf("repository %s "+why, e.Repo, "quota.max_bytes")
	}
	if e.Namespace != "" {
		return fmt.Sprintf("namespace %s of repository %s is over its storage quota (quota.namespaces): %d bytes used of %d; this publish adds %d bytes",
			e.Namespace, e.Repo, e.Used, e.Max, e.Adding)
	}
	return fmt.Sprintf("repository %s is over its storage quota (quota.max_bytes): %d bytes used of %d; this publish adds %d bytes",
		e.Repo, e.Used, e.Max, e.Adding)
}

// Unwrap makes the error match ErrQuotaExceeded.
func (e *QuotaError) Unwrap() error { return ErrQuotaExceeded }

// RepoUsage is one repository's usage.
type RepoUsage struct {
	Repo  string
	Bytes int64
	Files int64
	// ReconciledAt is when the reconcile job last recomputed the row, or
	// zero if it never has.
	ReconciledAt time.Time
}

// NamespaceUsage is the usage of one namespace of a hosted repository
// (ADR 0044, amendment): the bytes and files of its rows whose name is in
// the namespace.
type NamespaceUsage struct {
	Repo, Namespace string
	Bytes, Files    int64
}

// HostedNamespace is the fixed namespace of a hosted package or file name
// (hosted_files): its first path segment when it has a slash, which is an
// npm scope ("@scope" of "@scope/pkg") or a generic file's first
// directory; else the part before its first colon, the groupId of a Maven
// "groupId:artifactId"; and "" otherwise (an unscoped npm package, a PyPI
// project, a deb or rpm package, a generic file at the root), which is in
// no namespace and under no namespace limit. It is the usage_namespace
// function of migration 0029_namespace_quotas.
func HostedNamespace(name string) string {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[:i]
	}
	if i := strings.IndexByte(name, ':'); i >= 0 {
		return name[:i]
	}
	return ""
}

// OCINamespace is the fixed namespace of an OCI image name: its first
// path segment, which is the whole name of an image without a slash.
func OCINamespace(name string) string {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[:i]
	}
	return name
}

// NamespaceLimit returns the limit limits sets for ns, or 0 for none:
// the empty namespace never has one.
func NamespaceLimit(limits map[string]int64, ns string) int64 {
	if ns == "" {
		return 0
	}
	return limits[ns]
}

// UnsizedBlobLink names an OCI blob link whose size was never measured
// (written before quotas existed, or by a replica of an earlier release).
type UnsizedBlobLink struct {
	Repo, Name string
	Digest     blob.Digest
}

// Usage reads and reconciles storage usage.
type Usage interface {
	// GetUsage returns repo's usage; a repository with nothing stored has
	// zero usage, not ErrNotFound.
	GetUsage(ctx context.Context, repo string) (RepoUsage, error)
	// ListUsage returns the usage of every repository that has stored
	// anything, by name.
	ListUsage(ctx context.Context) ([]RepoUsage, error)
	// ListNamespaceUsage returns the usage of every namespace of repo
	// that holds anything, by namespace.
	ListNamespaceUsage(ctx context.Context, repo string) ([]NamespaceUsage, error)
	// GetNamespaceUsage returns the usage of one namespace of repo: a
	// single counter, where ListNamespaceUsage reads them all. A
	// namespace that holds nothing, and the empty namespace, which is
	// not counted, have zero usage, not ErrNotFound.
	GetNamespaceUsage(ctx context.Context, repo, namespace string) (NamespaceUsage, error)
	// ReconcileUsage recomputes repo's usage, and its namespaces', from
	// its rows, with its usage row locked so that concurrent writers land
	// wholly before or after the recompute, stores it with ReconciledAt
	// now, and returns the repository's usage before and after.
	ReconcileUsage(ctx context.Context, repo string, now time.Time) (before, after RepoUsage, err error)
	// UnsizedBlobLinks returns up to limit blob links without a size, in
	// (repo, name, digest) order after the cursor after (zero: from the
	// start).
	UnsizedBlobLinks(ctx context.Context, after UnsizedBlobLink, limit int) ([]UnsizedBlobLink, error)
	// SetBlobLinkSize records the size of a blob link that has none; a
	// link that has a size already, or no longer exists, is left as it
	// is, and that is not an error.
	SetBlobLinkSize(ctx context.Context, l UnsizedBlobLink, size int64) error
}

// UnknownSize is the adding of a CheckQuota whose write cannot tell its
// size before reading its body (npm's base64 JSON, PyPI's form, a chunk
// streamed without Content-Length).
const UnknownSize int64 = -1

// CheckQuota is the early answer of a write that would add adding bytes to
// repo, whose quota is maxBytes (zero or negative: none). It mirrors the
// trigger: a write of known size is refused (*QuotaError) only when it
// adds bytes (adding > 0) and committed usage plus adding is over the
// quota, so a write that adds nothing (a re-mount, a redeploy) always
// passes. A write of UnknownSize (any negative adding) is refused only
// when the repository is already at or over its quota. It reads committed
// usage, so it is advisory: the write's own transaction decides (ADR 0044,
// section 3). Bundle import calls it per target repository before writing.
func CheckQuota(ctx context.Context, u Usage, repo string, maxBytes, adding int64) error {
	if maxBytes <= 0 || adding == 0 {
		return nil
	}
	cur, err := u.GetUsage(ctx, repo)
	if err != nil {
		return fmt.Errorf("meta: usage of %s: %w", repo, err)
	}
	if adding < 0 {
		if cur.Bytes >= maxBytes {
			return &QuotaError{Repo: repo, Used: cur.Bytes, Max: maxBytes}
		}
		return nil
	}
	if cur.Bytes+adding > maxBytes {
		return &QuotaError{Repo: repo, Used: cur.Bytes, Adding: adding, Max: maxBytes}
	}
	return nil
}

// CheckNamespaceQuota is CheckQuota for namespace ns of repo, whose limit
// is maxBytes (zero or negative, or an empty ns: none), with the same
// rule and as advisory: the write's own transaction decides.
func CheckNamespaceQuota(ctx context.Context, u Usage, repo, ns string, maxBytes, adding int64) error {
	if ns == "" || maxBytes <= 0 || adding == 0 {
		return nil
	}
	cur, err := u.GetNamespaceUsage(ctx, repo, ns)
	if err != nil {
		return fmt.Errorf("meta: usage of namespace %s of %s: %w", ns, repo, err)
	}
	if adding < 0 {
		if cur.Bytes >= maxBytes {
			return &QuotaError{Repo: repo, Namespace: ns, Used: cur.Bytes, Max: maxBytes}
		}
		return nil
	}
	if cur.Bytes+adding > maxBytes {
		return &QuotaError{Repo: repo, Namespace: ns, Used: cur.Bytes, Adding: adding, Max: maxBytes}
	}
	return nil
}
