package pypi

// Yanking a hosted release (PEP 592, ADR 0154). PEP 592 says how an index
// marks a yanked file and what installers do with it (skip it unless a
// requirement pins exactly that version); how a release gets yanked is the
// index's own. Here it is a request below the repository, so that a group
// passes it to its writable member and a token's paths hold for it:
//
//   - POST /yank/<project>/<version>, with an optional "reason" in the
//     query or an urlencoded form, yanks every file of the release.
//   - DELETE /yank/<project>/<version> takes the yank back.
//
// A yank needs the delete scope on the project and its undoing the write
// scope (as NuGet's unlist and relist do); both are refused in a read_only
// repository. The yank is stored as the version's deprecation mark
// (meta.HostedVersion.Deprecated), as cargo's yank and NuGet's unlisting
// are, so it travels with the version through replication, bundles and
// promotion.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// yankedMark starts the deprecation mark of a yanked release; the
	// reason follows it after yankedSep.
	yankedMark = "yanked"
	yankedSep  = ": "
	// MaxYankReason bounds a yank's reason, in bytes: it is written into
	// every file's entry on the project's page.
	MaxYankReason = 512
	// maxYankBody bounds the form of a yank.
	maxYankBody = 16 << 10
)

// YankMark is what a yanked release's meta.HostedVersion.Deprecated holds
// for reason, which CheckYankReason accepts ("" for none).
func YankMark(reason string) string {
	if reason == "" {
		return yankedMark
	}
	return yankedMark + yankedSep + reason
}

// Yanked reads a hosted release's deprecation mark: whether the release is
// yanked, and why. A mark that YankMark did not write (one that came with
// a version from elsewhere) is the reason itself.
func Yanked(deprecated string) (yanked bool, reason string) {
	switch rest, ok := strings.CutPrefix(deprecated, yankedMark); {
	case deprecated == "":
		return false, ""
	case ok && rest == "":
		return true, ""
	case ok && strings.HasPrefix(rest, yankedSep):
		return true, rest[len(yankedSep):]
	}
	return true, deprecated
}

// CheckYankReason refuses a reason that is too long, not UTF-8 or not one
// line of text: it is shown by installers and written into HTML and JSON.
func CheckYankReason(reason string) error {
	switch {
	case len(reason) > MaxYankReason:
		return errors.New("the reason is longer than 512 bytes")
	case !utf8.ValidString(reason):
		return errors.New("the reason is not UTF-8")
	case strings.ContainsFunc(reason, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }):
		return errors.New("the reason must be one line of text, without control characters")
	case strings.TrimSpace(reason) != reason:
		return errors.New("the reason starts or ends with a space")
	}
	return nil
}

// yankPath parses "/yank/<project>/<version>": the normalised project and
// the release as it is stored. ok is false for any other path, and for a
// version that is no PEP 440 version.
func yankPath(rest string) (project, release string, ok bool) {
	segs := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	if len(segs) != 3 || segs[0] != "yank" {
		return "", "", false
	}
	name, err1 := url.PathUnescape(segs[1])
	ver, err2 := url.PathUnescape(segs[2])
	if err1 != nil || err2 != nil || !validProject(name) || !safeVersion(ver) {
		return "", "", false
	}
	if release, ok = canonicalVersion(ver); !ok {
		return "", "", false
	}
	return normalize(name), release, true
}

// serveYank answers a yank of release of project, or its undoing.
func (h *HostedHandler) serveYank(w http.ResponseWriter, r *http.Request, project, release string) {
	ctx := r.Context()
	c := coords(project, versionKey(release))
	fail := func(err error) { h.hosted.Fail(w, r, c, err) }
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: POST yanks a release, DELETE takes the yank back")
		return
	}
	// As NuGet's unlisting: taking a release away from installers needs
	// the delete scope, giving it back the write scope.
	action := auth.ActionDelete
	if r.Method == http.MethodDelete {
		action = auth.ActionWrite
	}
	if err := h.hosted.Authorize(r, action, project); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	mark, verb, reason := "", "unyanked ", ""
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxYankBody)
		if err := r.ParseForm(); err != nil {
			fail(hosted.Invalid("reading the form: %v", err))
			return
		}
		reason = r.Form.Get("reason")
		if err := CheckYankReason(reason); err != nil {
			fail(hosted.Invalid("%v", err))
			return
		}
		mark, verb = YankMark(reason), "yanked "
	}
	err := h.deps.Hosted.SetHostedDeprecated(ctx, h.repo, project, release, mark)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+project+" "+release)
		return
	case err != nil:
		fail(err)
		return
	}
	what := verb + project + " " + release
	if reason != "" {
		what += yankedSep + reason
	}
	err = h.deps.Audit.Activity(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies),
		audit.Activity{Action: meta.ActionHostedDeprecate, Coordinates: c, Reason: what})
	if err != nil {
		h.log.ErrorContext(ctx, "pypi: audit", "repo", h.repo, "coords", c.String(), "err", err)
	}
	out := struct {
		Project string `json:"project"`
		Version string `json:"version"`
		Yanked  bool   `json:"yanked"`
		Reason  string `json:"yanked_reason,omitempty"`
	}{project, release, mark != "", reason}
	b, _ := json.Marshal(out)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(b, '\n'))
}

// isWheel reports whether filename names a wheel.
func isWheel(filename string) bool { return strings.HasSuffix(strings.ToLower(filename), ".whl") }

// wheelMetadata remembers which stored wheels have a METADATA that can be
// served (PEP 658), by digest: a page names it for every wheel, and reading
// each wheel's directory for every page would cost a blob read per file.
// A blob never changes, so an entry is never wrong.
type wheelMetadata struct {
	mu sync.Mutex
	m  map[blob.Digest]bool
}

// maxWheelMetadata bounds the entries kept; past it the cache starts over.
const maxWheelMetadata = 1 << 16

// has reports whether the stored wheel f, named filename, has core
// metadata to serve. A blob that cannot be read has none this time.
func (h *HostedHandler) hasCoreMetadata(ctx context.Context, f meta.HostedFile, filename string) bool {
	if !isWheel(filename) {
		return false
	}
	c := h.wheels
	c.mu.Lock()
	has, ok := c.m[f.Digest]
	c.mu.Unlock()
	if ok {
		return has
	}
	md, err := coreMetadata(ctx, h.deps.Blobs, f.Digest, f.Size, filename, 0)
	if err != nil {
		return false
	}
	c.mu.Lock()
	if len(c.m) >= maxWheelMetadata {
		clear(c.m)
	}
	c.m[f.Digest] = len(md) > 0
	c.mu.Unlock()
	return len(md) > 0
}
