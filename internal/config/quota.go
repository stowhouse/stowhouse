package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// RepositoryQuota is a hosted repository's storage quota (ADR 0044): a hard
// limit on its logical bytes. A publish, push or promotion that would take
// the repository over it is refused; nothing else is.
type RepositoryQuota struct {
	// MaxBytes is the limit in bytes; positive, or 0 for none when
	// Namespaces is set. YAML key max_bytes.
	MaxBytes int64 `yaml:"max_bytes,omitempty"`
	// Namespaces are hard limits, in bytes, on single namespaces of the
	// repository, by namespace (ADR 0044, amendment): an npm scope
	// ("@acme"), the first path segment of an OCI image name or of a
	// generic file's path, a Maven groupId. A namespace not listed has no
	// limit of its own. YAML key namespaces.
	Namespaces map[string]int64 `yaml:"namespaces,omitempty"`
}

// RepositoryCache is a proxy's cache budget (ADR 0044): a soft limit.
// Cache fills are never refused; a delete-mode retention run evicts the
// least recently used cached versions of a proxy over its budget until it
// is at most CacheEvictTarget of it. With EvictInterval, eviction also
// runs on its own schedule, whatever retention.enabled and retention.mode
// say.
type RepositoryCache struct {
	// MaxBytes is the budget in bytes; positive. YAML key max_bytes.
	MaxBytes int64 `yaml:"max_bytes"`
	// EvictInterval, when set, is how often each replica checks the proxy
	// against its budget and evicts it when over, without waiting for a
	// retention run; a fill that takes the proxy over its budget is
	// checked sooner. At least MinCacheEvictInterval. YAML key
	// evict_interval. Unset: only retention runs evict.
	EvictInterval Duration `yaml:"evict_interval,omitempty"`
}

// MinCacheEvictInterval is the shortest cache.evict_interval.
const MinCacheEvictInterval = time.Minute

// CacheEvictTarget is the fraction of cache.max_bytes an eviction brings a
// proxy's usage down to: the headroom keeps every run from evicting a
// sliver.
const CacheEvictTarget = 0.9

// Usage configures storage usage accounting (ADR 0044). File only.
type Usage struct {
	// ReconcileInterval is the time between runs of the job that
	// recomputes every repository's usage from its rows and measures blob
	// links written without a size; at least 1m. YAML key
	// reconcile_interval. Default 24h.
	ReconcileInterval Duration `yaml:"reconcile_interval"`
}

const (
	defaultUsageReconcile = 24 * time.Hour
	minUsageReconcile     = time.Minute
)

func defaultUsage() Usage {
	return Usage{ReconcileInterval: Duration(defaultUsageReconcile)}
}

// QuotaBytes returns the repository's hard limit (quota.max_bytes), or 0
// for none.
func (r Repository) QuotaBytes() int64 {
	if r.Quota == nil {
		return 0
	}
	return r.Quota.MaxBytes
}

// NamespaceQuotas returns the repository's limits per namespace
// (quota.namespaces), or nil for none. The map is the configuration's own:
// callers must not change it.
func (r Repository) NamespaceQuotas() map[string]int64 {
	if r.Quota == nil {
		return nil
	}
	return r.Quota.Namespaces
}

// CacheBytes returns the proxy's eviction budget (cache.max_bytes), or 0
// for none.
func (r Repository) CacheBytes() int64 {
	if r.Cache == nil {
		return 0
	}
	return r.Cache.MaxBytes
}

// CacheEvictInterval returns how often the proxy is evicted on its own
// schedule (cache.evict_interval), or 0 when only retention runs evict it.
func (r Repository) CacheEvictInterval() time.Duration {
	if r.Type != TypeProxy || r.CacheBytes() <= 0 {
		return 0
	}
	return r.Cache.EvictInterval.Std()
}

// repositoryQuota validates r's quota and cache blocks at path.
func (v *validator) repositoryQuota(path string, r *Repository) {
	if q := r.Quota; q != nil {
		switch {
		case r.Type != TypeHosted:
			v.add(path+".quota", "set only when type is %s: a proxy has cache.max_bytes, which evicts instead of refusing, and a group holds nothing", TypeHosted)
		case q.MaxBytes < 0 || q.MaxBytes == 0 && len(q.Namespaces) == 0:
			v.add(path+".quota.max_bytes", "must be positive; omit the quota block for no limit")
		}
		if r.Type == TypeHosted {
			v.namespaceQuotas(path+".quota.namespaces", r.Format, q.Namespaces)
		}
	}
	if c := r.Cache; c != nil {
		switch {
		case r.Type != TypeProxy:
			v.add(path+".cache", "set only when type is %s: a hosted repository has quota.max_bytes", TypeProxy)
		case c.MaxBytes <= 0:
			v.add(path+".cache.max_bytes", "must be positive; omit the cache block for no budget")
		case c.EvictInterval != 0:
			v.gcAtLeast(path+".cache.evict_interval", c.EvictInterval, MinCacheEvictInterval)
		}
	}
}

// namespaceQuotas validates quota.namespaces of a hosted repository of
// format at path: each key is a namespace as the format's names have them
// (meta.HostedNamespace, meta.OCINamespace), each limit positive.
func (v *validator) namespaceQuotas(path, format string, limits map[string]int64) {
	if len(limits) == 0 {
		return
	}
	switch format {
	case FormatNPM, FormatOCI, FormatGeneric, FormatMaven:
	case FormatTerraform, FormatComposer, FormatConan, FormatSwift:
		v.add(path, "not supported on %s repositories: use quota.max_bytes", format)
		return
	default:
		v.add(path, "set only on %s, %s, %s and %s repositories: %s names have no namespace", FormatNPM, FormatOCI, FormatGeneric, FormatMaven, format)
		return
	}
	for _, ns := range slices.Sorted(maps.Keys(limits)) {
		p := fmt.Sprintf("%s[%q]", path, ns)
		switch {
		case ns == "" || strings.ContainsAny(ns, "/ \t\r\n") || strings.ContainsRune(ns, 0):
			v.add(p, "must be one namespace: not empty, without a slash or white space")
		case format == FormatNPM && !validNPMScope(ns):
			v.add(p, "an npm namespace is a scope, written with its @ (\"@acme\"): letters, digits and \"-._~!*'()\" after the @, not starting with '.'")
		case format == FormatOCI && !ValidOCIComponent(ns):
			v.add(p, "an oci namespace is the first path component of an image name: lower-case letters and digits, separated by '.', '_', '__' or dashes")
		case format == FormatMaven && !validMavenGroupID(ns):
			v.add(p, "a maven namespace is a groupId, without a colon: segments of letters, digits, '-' and '_', each at most %d bytes, separated by '.'", maxMavenSegment)
		}
		if limits[ns] <= 0 {
			v.add(p, "must be positive; omit the namespace for no limit")
		}
	}
}

// validNPMScope reports whether ns is a scope the npm handler accepts in a
// package name, written with its @: after the @, 1+ letters, digits and
// "-._~!*'()", not starting with '.'. A limit on any other key could
// never bind, since no package of that scope can be published.
func validNPMScope(ns string) bool {
	scope, ok := strings.CutPrefix(ns, "@")
	if !ok || scope == "" || scope[0] == '.' {
		return false
	}
	return asciiWord(scope, "-._~!*'()")
}

// maxMavenSegment bounds one dot-separated part of a groupId, as the
// Maven handler bounds one path segment.
const maxMavenSegment = 255

// validMavenGroupID reports whether ns is a groupId the Maven handler
// routes: dot-separated segments, each 1 to maxMavenSegment letters,
// digits, '-' and '_'. A limit on any other key could never bind.
func validMavenGroupID(ns string) bool {
	for seg := range strings.SplitSeq(ns, ".") {
		if seg == "" || len(seg) > maxMavenSegment || !asciiWord(seg, "-_") {
			return false
		}
	}
	return true
}

// asciiWord reports whether s is only ASCII letters, digits and the bytes
// in extra.
func asciiWord(s, extra string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(extra, c) >= 0:
		default:
			return false
		}
	}
	return true
}

// usage validates the usage block.
func (v *validator) usage(u *Usage) {
	v.gcAtLeast("usage.reconcile_interval", u.ReconcileInterval, minUsageReconcile)
}
