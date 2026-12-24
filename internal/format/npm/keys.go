package npm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// keysPath is where npm registries publish the keys that sign their
// packuments' dist.signatures.
const keysPath = "/-/npm/v1/keys"

// keysKey is the upstream cache key of the signing keys document.
const keysKey = "keys"

// maxKeysDocBytes bounds the signing keys document: a registry lists a few
// keys of a few hundred bytes each.
const maxKeysDocBytes = 1 << 20

// errKeysMalformed is a keys document that is not {"keys": [...]}.
var errKeysMalformed = errors.New("npm: malformed upstream signing keys")

// upstreamKeys reads the upstream registry's signing keys, parsed so a client
// never gets bytes stowhouse did not read. Each key is kept as upstream wrote it.
// stale reports a document served past its TTL because upstream failed.
func upstreamKeys(ctx context.Context, up *upstream.Client) (keys []json.RawMessage, stale bool, err error) {
	doc, err := up.Document(ctx, upstream.DocumentRequest{
		Key: keysKey, URL: keysPath,
		Header: http.Header{"Accept": {contentTypeJSON}}, MaxBytes: maxKeysDocBytes,
	})
	if err != nil {
		return nil, false, err
	}
	defer doc.Body.Close()
	var d struct {
		Keys []json.RawMessage `json:"keys"`
	}
	dec := json.NewDecoder(doc.Body)
	if err := dec.Decode(&d); err != nil || d.Keys == nil {
		return nil, false, fmt.Errorf("%w: %v", errKeysMalformed, err) //nolint:errorlint // Context only.
	}
	return d.Keys, doc.Stale, nil
}

// serveKeys answers GET /-/npm/v1/keys on a proxy: upstream's signing keys,
// so "npm audit signatures" run against stowhouse verifies the signatures
// of the packuments stowhouse relays against the keys of the registry that
// made them. A client trusting stowhouse's own root would otherwise have
// nothing to check them with, as the keys are not in the packument.
func (h *Handler) serveKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	keys, _, err := upstreamKeys(ctx, h.deps.Upstream)
	switch {
	case errors.Is(err, errKeysMalformed):
		if ctx.Err() == nil {
			h.log.WarnContext(ctx, "npm: malformed upstream signing keys", "repo", h.repo, "err", err)
			format.WriteJSONError(w, http.StatusBadGateway, "upstream signing keys are malformed")
		}
		return
	case err != nil:
		h.upstreamFailed(ctx, w, "signing keys", err)
		return
	}
	body, err := json.Marshal(struct {
		Keys []json.RawMessage `json:"keys"`
	}{keys})
	if err != nil {
		format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	body = append(bytes.TrimSpace(body), '\n')
	hdr := w.Header()
	hdr.Set("Content-Type", contentTypeJSON)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
