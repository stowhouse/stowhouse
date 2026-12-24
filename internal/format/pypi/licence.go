package pypi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/licence"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// The licence rule (ADR 0031) needs a release's declared licence, which
// the simple index does not carry. A proxy reads it from the upstream's
// JSON API (/pypi/<project>/<version>/json, as PyPI and its mirrors
// serve it) when a licence rule asks at a download, cached as a metadata
// document; an upstream without that API leaves the licence unknown. A
// hosted repository reads it from the core metadata stored with the
// release, and judges a publish by the upload's own fields.

// releaseMetadata is the part of the JSON API's release document, or of a
// hosted release's stored core metadata, that says the licence.
type releaseMetadata struct {
	LicenseExpression string   `json:"license_expression"`
	Classifiers       []string `json:"classifiers"`
}

func (m releaseMetadata) licences() []string {
	return licence.FromPyPI(m.LicenseExpression, m.Classifiers)
}

// jsonKey is the cache key of a release's JSON API document.
func jsonKey(project, version string) string { return "json/" + project + "/" + version }

// maxReleaseDocument bounds the JSON API's document of one release, which
// is held in memory whole. Its largest part is the project's description.
const maxReleaseDocument = 16 << 20

// releaseDocument returns the upstream's JSON API document of project's
// release version: what a licence rule reads, and what the release's own
// document is made of (ADR 0104).
func (h *Handler) releaseDocument(ctx context.Context, project, version string) (*upstream.Document, error) {
	return h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      jsonKey(project, version),
		URL:      jsonPath(project, version),
		Header:   http.Header{"Accept": {"application/json"}},
		MaxBytes: maxReleaseDocument,
	})
}

// upstreamLicences returns the declared licence of project's release
// version from the upstream's JSON API: nil (unknown) when the upstream
// has no such document.
func (h *Handler) upstreamLicences(ctx context.Context, c coord.Coordinates) ([]string, error) {
	doc, err := h.releaseDocument(ctx, c.Name, c.Version)
	switch {
	case errors.Is(err, upstream.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("pypi: JSON API for %s: %w", c, err)
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(doc.Body)
	if err != nil {
		return nil, fmt.Errorf("pypi: read JSON API document for %s: %w", c, err)
	}
	var d struct {
		Info releaseMetadata `json:"info"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("pypi: JSON API document for %s: %w", c, err)
	}
	return d.Info.licences(), nil
}

// maxLicenceScan is maxSdistScan for fileLicences, which the first download
// of a file waits for.
const maxLicenceScan = 32 << 20

// fileLicences returns the declared licence in the core metadata inside
// the stored distribution file a, for the licence report (ADR 0089): the
// file is at hand, where the JSON API would cost a request. A file whose
// metadata cannot be read is said to declare that, which is no licence
// anyone knows.
func fileLicences(ctx context.Context, blobs blob.Store, a meta.Artifact) ([]string, error) {
	raw, err := coreMetadata(ctx, blobs, a.Digest, a.Size, a.Filename, maxLicenceScan)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return []string{"(the file's core metadata cannot be read)"}, nil
	}
	form := newUploadForm()
	parseCoreMetadata(raw, form.fields)
	return form.licences(), nil
}

// licences returns the declared licence an upload's core metadata fields
// state, or nil.
func (f *uploadForm) licences() []string {
	var expr string
	if v := f.fields["license_expression"]; len(v) > 0 {
		expr = v[0]
	}
	return licence.FromPyPI(expr, f.fields["classifiers"])
}

// StoredLicences returns the declared licence in a hosted release's
// stored core metadata (meta.HostedVersion.Metadata), or nil: what the
// release's reads are judged by, and its promotion (internal/promote).
func StoredLicences(metadata []byte) []string {
	var m releaseMetadata
	if json.Unmarshal(metadata, &m) != nil {
		return nil
	}
	return m.licences()
}
