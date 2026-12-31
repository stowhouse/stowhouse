package meta

import (
	"context"
	"sync/atomic"
)

// ClaimReport is where a store's oci writes say that they inserted the
// claim of their image name (ADR 0041, as amended): CreateOCIUpload,
// LinkOCIBlob, PutOCIManifest, PromoteOCI and ClaimOCIName each claim the
// name unless it is claimed, and only the write that inserted the row
// made the name internal. The server reads the report to make its
// proxies reload the claims at once (their dependency-confusion rules,
// ADR 0032), which a write under a name claimed already need not do.
//
// The report travels in the context rather than in the methods' results
// so that the callers that do not read it (every handler, import, the
// tests) keep the methods as they are. A store reports after the insert,
// before its transaction commits, and may report an insert that a retry
// of the transaction then finds made by someone else: a report is read
// only when the write succeeded, and one too many costs one reload of
// the claims, where one too few would leave a just-claimed name served
// by a proxy for the claim cache's lifetime. Every store must report:
// the stores' conformance tests hold them to it (OCIClaimReport).
type ClaimReport struct{ inserted atomic.Bool }

type claimReportKey struct{}

// WithClaimReport returns a context whose oci writes report to the
// ClaimReport returned with it.
func WithClaimReport(ctx context.Context) (context.Context, *ClaimReport) {
	r := &ClaimReport{}
	return context.WithValue(ctx, claimReportKey{}, r), r
}

// Inserted reports whether a write under the report's context inserted a
// claim.
func (r *ClaimReport) Inserted() bool { return r.inserted.Load() }

// ReportClaimInserted is called by a store's oci write once it has
// inserted the claim of its image name. It does nothing in a context
// without a report.
func ReportClaimInserted(ctx context.Context) {
	if r, ok := ctx.Value(claimReportKey{}).(*ClaimReport); ok {
		r.inserted.Store(true)
	}
}
