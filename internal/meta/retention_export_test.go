package meta

import "testing"

// RetentionConformance exposes the retention conformance tests (ADR 0040)
// for the in-memory store, as PromotionConformance does.
var RetentionConformance = map[string]func(t *testing.T, s Store){
	"TouchAccess":           testRetentionTouchAccess,
	"Downloads":             testDownloads,
	"DownloadsDeleted":      testDownloadsDeleted,
	"HostedListing":         testRetentionHostedListing,
	"DeleteHostedVersionIf": testRetentionDeleteHostedVersionIf,
	"PromotedVersion":       testRetentionPromotedVersion,
	"DeleteHostedFileIf":    testRetentionDeleteHostedFileIf,
	"DeleteSnapshotBuildIf": testRetentionDeleteSnapshotBuildIf,
	"DeleteArtifactsIf":     testRetentionDeleteArtifactsIf,
	"OCI":                   testRetentionOCI,
	"SweepAccess":           testRetentionSweepAccess,
	"SweepFacts":            testRetentionSweepFacts,
	"Runs":                  testRetentionRuns,
	"Arming":                testRetentionArming,
	"ConcurrentDelete":      testRetentionConcurrentDelete,
	"CosignTagScheme":       testRetentionCosignTagScheme,
	"TrackingRestart":       testRetentionTrackingRestart,
	"PruneArming":           testRetentionPruneArming,
	"PruneArmingSuffix":     testRetentionPruneArmingSuffix,
	"SubjectDepthFailsSafe": testRetentionSubjectDepthFailsSafe,
	"SweepFactsNonHex":      testRetentionSweepFactsNonHexVersion,
}
