package meta

import "testing"

// UsageConformance exposes the usage conformance tests (ADR 0044) for the
// in-memory store, as RetentionConformance does.
var UsageConformance = map[string]func(t *testing.T, s Store){
	"ZeroForUnknownRepo":    testUsageZeroForUnknownRepo,
	"CountsHostedFiles":     testUsageCountsHostedFiles,
	"CountsArtifacts":       testUsageCountsArtifacts,
	"CountsOCI":             testUsageCountsOCI,
	"QuotaRefusesPublish":   testUsageQuotaRefusesPublish,
	"QuotaNeverRefusesFree": testUsageQuotaNeverRefusesFreeing,
	"QuotaOCI":              testUsageQuotaOCI,
	"QuotaPromotion":        testUsageQuotaPromotion,
	"ConcurrentQuota":       testUsageConcurrentQuota,
	"ConcurrentAccounting":  testUsageConcurrentAccounting,
	"Reconcile":             testUsageReconcile,
	"BlobLinkSize":          testUsageBlobLinkSize,
	// Per-namespace quotas (ADR 0044, amendment).
	"CountsNamespaces":         testUsageCountsNamespaces,
	"NamespaceQuota":           testUsageNamespaceQuota,
	"NamespaceAndRepoQuota":    testUsageNamespaceAndRepositoryQuota,
	"NamespaceQuotaOCI":        testUsageNamespaceQuotaOCI,
	"NamespaceQuotaPromotion":  testUsageNamespaceQuotaPromotion,
	"ConcurrentNamespaceQuota": testUsageConcurrentNamespaceQuota,
	"NamespaceCrossReplace":    testUsageNamespaceQuotaCrossNamespaceReplace,
	// The check at the end of the transaction (ADR 0044, amendment).
	"QuotaNetChange":       testUsageQuotaNetChange,
	"QuotaUnmeasuredLinks": testUsageQuotaUnmeasuredLinks,
	"GetNamespace":         testUsageGetNamespace,
}
