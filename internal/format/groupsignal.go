package format

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
)

// Internal response headers a member repository sets only on answers to
// a group's read (GroupRead), and that the group strips before anything
// reaches a client (StripInternalHeaders). They carry what a merge needs
// beyond the answer itself.
const (
	// HeaderHostedClaim on a 404 of a hosted member's package metadata
	// says the name is claimed (meta.HostedClaim): nothing is published
	// under it now, but it is an internal name, so the group must not ask
	// its proxies about it (ADR 0019).
	HeaderHostedClaim = "Stowhouse-Hosted-Claim"
	// HeaderRefusedVersions lists the versions the member's policy refused
	// and left out of the metadata it answered, so a group leaves them
	// out of every later member's contribution too. PyPI lists them by
	// version key, helm, whose index is the whole repository's, as
	// "<chart>@<version>", and conan, in the answer to a search, likewise.
	HeaderRefusedVersions = "Stowhouse-Refused-Versions"
	// HeaderRefusedPackages lists the packages of which a conda,
	// RubyGems or apk member's policy refused every file, and which are therefore
	// not in the index it answered: the group must not take them from a
	// later member (ADR 0092, ADR 0100, ADR 0118).
	HeaderRefusedPackages = "Stowhouse-Refused-Packages"
	// HeaderRefusedFiles lists the PyPI files the member's policy refused
	// on their own (by file name).
	HeaderRefusedFiles = "Stowhouse-Refused-Files"
	// HeaderAuditWithheld lists the package names an npm proxy member did
	// not send to its upstream in an audit (ADR 0069), so the group can say
	// how many no member audited.
	HeaderAuditWithheld = "Stowhouse-Audit-Withheld"
	// HeaderOCISubjectHeld on an oci hosted member's referrers listing
	// says the member holds the subject manifest itself, so the group
	// answers with that member's signatures and attestations alone.
	HeaderOCISubjectHeld = "Stowhouse-Oci-Subject-Held"
	// HeaderOCISubjectUnknown on an oci proxy member's empty referrers
	// listing says the member's upstream does not hold the subject: the
	// listing is the answer for a subject nobody has, not what a member
	// holding it lists, so the group does not let it stand for a member
	// that had no listing (ADR 0041).
	HeaderOCISubjectUnknown = "Stowhouse-Oci-Subject-Unknown"
	// HeaderMavenPluginGroup on a maven hosted member's
	// <g>/<a>/maven-metadata.xml says the document lists the plugins of
	// groupId "g.a" and no version of artifact g:a, which the member does
	// not have: the hit does not make g:a an internal name, so the group
	// still asks its proxies (ADR 0049).
	HeaderMavenPluginGroup = "Stowhouse-Maven-Plugin-Group"
	// HeaderUpstreamPatterns on a helm, conda or apk proxy member's index lists
	// its upstream.include patterns, each after a '+', and its
	// upstream.exclude patterns, each after a '-'. A chart or package they
	// keep out is not in the index, and the group must not take it from a
	// later member either (ADR 0064, ADR 0067, ADR 0092, ADR 0118).
	HeaderUpstreamPatterns = "Stowhouse-Upstream-Patterns"
)

// GroupRead reports whether r is a group's read of repository repo, the
// only kind of request whose answer carries the internal headers.
func GroupRead(r *http.Request, repo string) bool {
	_, ok := auth.ReadAuthorizedBy(r.Context(), repo)
	return ok
}

type groupProbeKey struct{}

// WithGroupProbe returns ctx marking a group's read as a probe: the group
// asks a member only whether it has a package name (internal/group's
// Probe), and no client asked for what the member answers.
func WithGroupProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, groupProbeKey{}, true)
}

// GroupProbe reports whether r is a group's probe of repository repo: a
// GroupRead marked WithGroupProbe. A member answers a probe as it answers
// the same read, but writes no decision audit event for it: the client's
// own request (the group's read of the artifact, or of the metadata) is
// what the audit trail records.
func GroupProbe(r *http.Request, repo string) bool {
	probe, _ := r.Context().Value(groupProbeKey{}).(bool)
	return probe && GroupRead(r, repo)
}

// SetClaimed marks hdr, a 404 of a claimed package name, for a group.
func SetClaimed(hdr http.Header) { hdr.Set(HeaderHostedClaim, "1") }

// Claimed reports whether hdr marks a claimed package name.
func Claimed(hdr http.Header) bool { return hdr.Get(HeaderHostedClaim) == "1" }

// SetList sets header key of hdr to values, each query-escaped, joined
// with commas; an empty list sets nothing.
func SetList(hdr http.Header, key string, values []string) {
	if len(values) == 0 {
		return
	}
	esc := make([]string, len(values))
	for i, v := range values {
		esc[i] = url.QueryEscape(v)
	}
	hdr.Set(key, strings.Join(esc, ","))
}

// List returns the values SetList set under key of hdr, as a set; a value
// that does not unescape is left out.
func List(hdr http.Header, key string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range hdr.Values(key) {
		for v := range strings.SplitSeq(raw, ",") {
			if s, err := url.QueryUnescape(v); err == nil && s != "" {
				out[s] = true
			}
		}
	}
	return out
}

// StripInternalHeaders removes the internal headers from hdr.
func StripInternalHeaders(hdr http.Header) {
	hdr.Del(HeaderHostedClaim)
	hdr.Del(HeaderRefusedVersions)
	hdr.Del(HeaderRefusedFiles)
	hdr.Del(HeaderRefusedPackages)
	hdr.Del(HeaderAuditWithheld)
	hdr.Del(HeaderOCISubjectHeld)
	hdr.Del(HeaderOCISubjectUnknown)
	hdr.Del(HeaderMavenPluginGroup)
	hdr.Del(HeaderUpstreamPatterns)
}

// ErrMemoryBusy is returned by MemoryBudget.Acquire when the bytes do not
// become free within the wait.
var ErrMemoryBusy = errors.New("format: group merge memory is in use")

// MemoryBudget is a server-wide weighted semaphore on the bytes group
// merges buffer (config server.group_merge_memory): every group request
// reserves what it holds of its members' answers and releases it when it
// is answered. It is safe for concurrent use; a nil *MemoryBudget limits
// nothing.
type MemoryBudget struct {
	mu   sync.Mutex
	size int64
	used int64
	// freed is closed, and replaced, whenever bytes are released, waking
	// every waiter to try again.
	freed chan struct{}
}

// NewMemoryBudget returns a budget of size bytes (> 0).
func NewMemoryBudget(size int64) *MemoryBudget {
	return &MemoryBudget{size: size, freed: make(chan struct{})}
}

// Acquire reserves n bytes, waiting up to wait for them to be released
// by others. It returns ErrMemoryBusy when they are not free in time (at
// once, when n exceeds the whole budget), or ctx's error.
func (b *MemoryBudget) Acquire(ctx context.Context, n int64, wait time.Duration) error {
	if b == nil || n <= 0 {
		return nil
	}
	if n > b.size {
		return ErrMemoryBusy
	}
	var timer *time.Timer
	for {
		b.mu.Lock()
		if b.used+n <= b.size {
			b.used += n
			b.mu.Unlock()
			if timer != nil {
				timer.Stop()
			}
			return nil
		}
		freed := b.freed
		b.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(wait)
			defer timer.Stop()
		}
		select {
		case <-freed:
		case <-timer.C:
			return ErrMemoryBusy
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Release returns n bytes Acquire reserved.
func (b *MemoryBudget) Release(n int64) {
	if b == nil || n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	close(b.freed)
	b.freed = make(chan struct{})
	b.mu.Unlock()
}

// Used returns the bytes reserved now.
func (b *MemoryBudget) Used() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
