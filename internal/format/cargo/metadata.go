package cargo

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const (
	// maxIndexBytes bounds one upstream index file. The largest on
	// crates.io (web-sys) is under 5 MiB.
	maxIndexBytes = 64 << 20
	// maxConfigBytes bounds the upstream config.json.
	maxConfigBytes = 64 << 10
	// maxRefusalExamples is how many refused versions the 403 for a crate
	// whose every version is refused lists by name and reason.
	maxRefusalExamples = 3
	// indexContentType is the Content-Type of an index file.
	indexContentType = "text/plain; charset=utf-8"
)

// registryConfig is the config.json stowhouse serves.
type registryConfig struct {
	DL           string `json:"dl"`
	AuthRequired bool   `json:"auth-required"`
}

// dlTemplate is the path, below the repository URL, of config.json's dl
// template; parsePath routes what cargo makes of it (downloadPrefix,
// downloadSuffix) to serveDownload.
const dlTemplate = "api/v1/crates/{crate}/{version}/download"

// serveConfig answers /config.json: downloads go to this repository, and
// cargo must send its token on every request when the repository needs
// one.
func (h *Handler) serveConfig(w http.ResponseWriter, r *http.Request) {
	cfg := registryConfig{
		DL:           format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo) + "/" + dlTemplate,
		AuthRequired: h.deps.Auth.Required(h.repo),
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		h.internalError(r.Context(), w, "encode config.json", err)
		return
	}
	body = append(body, '\n')
	if h.metadataHeaders(w, r, "application/json", etag("cargo-config-v1", string(body)), 0) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeSmall(w, r, body)
}

// fetchIndex returns the cached upstream index file of crate (lowercase).
func (h *Handler) fetchIndex(ctx context.Context, crate string) (*upstream.Document, error) {
	p := indexPath(crate)
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      "index/" + p,
		URL:      p,
		MaxBytes: maxIndexBytes,
	})
	if err != nil {
		return nil, err
	}
	if doc.Stale {
		h.log.InfoContext(ctx, "cargo: serving stale index file", "repo", h.repo, "crate", crate, "err", doc.UpstreamErr)
	}
	return doc, nil
}

// loadIndex fetches and scans the index file of crate (lowercase).
func (h *Handler) loadIndex(ctx context.Context, crate string) (*upstream.Document, *index, error) {
	doc, err := h.fetchIndex(ctx, crate)
	if err != nil {
		return nil, nil, err
	}
	x, err := scanIndex(doc.Body, crate)
	_ = doc.Body.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("index of %s: %w", crate, err)
	}
	if x.skipped > 0 {
		h.log.InfoContext(ctx, "cargo: index lines without a usable name, version or checksum; left out",
			"repo", h.repo, "crate", crate, "skipped", x.skipped)
	}
	return doc, x, nil
}

// publishTimes is the policy.Provider for the versions of one index file:
// each version's pubtime, or zero.
func publishTimes(x *index) policy.Provider {
	// Not x.find: policy asks for every version.
	published := make(map[string]time.Time, len(x.entries))
	for _, e := range x.entries {
		published[e.vers] = e.published
	}
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: published[c.Version]}, nil
	})
}

// verdicts is the outcome of evaluating every version of an index file.
type verdicts struct {
	// refused maps each refused version to its result.
	refused map[string]policy.Result
	// would holds the versions with a dry-run finding, in a repository in
	// policy dry-run (nil otherwise).
	would map[string]bool
}

// evaluate judges every entry of x with one policy.EvaluateMany, auditing
// refusals and dry-run findings.
func (h *Handler) evaluate(ctx context.Context, r *http.Request, x *index) (verdicts, error) {
	v := verdicts{refused: map[string]policy.Result{}}
	cs := make([]coord.Coordinates, 0, len(x.entries))
	for _, e := range x.entries {
		cs = append(cs, coords(e.name, e.vers))
	}
	results, err := h.deps.Policy.EvaluateMany(ctx, cs, publishTimes(x))
	if err != nil {
		return verdicts{}, err
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	dryRun := h.deps.Policy.DryRun()
	for _, res := range results {
		h.auditPage(ctx, req, res)
		if dryRun && res.WouldRefuse() {
			if v.would == nil {
				v.would = map[string]bool{}
			}
			v.would[res.Coordinates.Version] = true
		}
		if res.Refused() {
			v.refused[res.Coordinates.Version] = res
		}
	}
	return v, nil
}

// serveIndex answers an index file: the upstream file without the lines of
// refused versions (and of lines policy cannot judge), with an ETag over
// the upstream content and the verdicts.
func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request, crate string) {
	ctx := r.Context()
	doc, x, err := h.loadIndex(ctx, crate)
	if err != nil {
		h.failed(ctx, w, crate, err)
		return
	}
	v, err := h.evaluate(ctx, r, x)
	if err != nil {
		h.internalError(ctx, w, "policy evaluation failed", err)
		return
	}
	if len(x.entries) > 0 && len(v.refused) == len(x.entries) {
		format.WriteTextError(w, http.StatusForbidden, allRefusedMessage(crate, x, v.refused))
		return
	}

	if format.GroupRead(r, h.repo) {
		// A group does not take these from a later member (ADR 0154).
		format.SetList(w.Header(), format.HeaderRefusedVersions, sortedKeys(v.refused))
	}
	keep := make(map[int]bool, len(x.entries)-len(v.refused))
	length := 0
	for _, e := range x.entries {
		if _, refused := v.refused[e.vers]; !refused {
			keep[e.line] = true
			length += e.size
		}
	}
	tag := etag("cargo-index-v1", doc.Digest.String(), strings.Join(sortedKeys(v.refused), "\n"),
		strings.Join(sortedKeys(v.would), "\n"))
	if h.metadataHeaders(w, r, indexContentType, tag, len(v.would)) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body, _, err := h.deps.Blobs.Get(ctx, doc.Digest)
	if err != nil {
		w.Header().Del("ETag")
		h.internalError(ctx, w, "read cached index file", err)
		return
	}
	defer body.Close()
	w.Header().Set("Content-Length", strconv.Itoa(length))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if err := renderIndex(w, body, keep); err != nil {
		// The status is sent; the only way left to signal the failure is to cut
		// the response short, so cargo does not take a truncated file.
		h.log.ErrorContext(ctx, "cargo: index rewrite failed mid-response", "repo", h.repo, "crate", crate, "err", err)
		panic(http.ErrAbortHandler)
	}
}

// sortedKeys returns m's keys in order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// allRefusedMessage explains a 403 for a crate with no allowed version,
// listing the first few refusals in file order.
func allRefusedMessage(crate string, x *index, refused map[string]policy.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "every version of %s is refused by stowhouse policy", crate)
	n := 0
	for _, e := range x.entries {
		if n == maxRefusalExamples {
			break
		}
		fmt.Fprintf(&b, "; %s@%s refused by %s", e.name, e.vers, format.RefusalText(refused[e.vers]))
		n++
	}
	if more := len(x.entries) - n; more > 0 {
		fmt.Fprintf(&b, "; and %d more", more)
	}
	return b.String()
}
