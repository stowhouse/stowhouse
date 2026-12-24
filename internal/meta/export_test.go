package meta

import "testing"

// SessionConformance exposes the session conformance tests to the external
// test package, which can import internal/testutil (this package cannot,
// testutil imports it) and so hold the in-memory store to the same contract.
var SessionConformance = map[string]func(t *testing.T, s Store){
	"LoginStates":       testLoginStates,
	"Sessions":          testSessions,
	"SessionGC":         testSessionGC,
	"NPMLogins":         testNPMLogins,
	"SessionValidation": testSessionValidation,
}

// RuntimeConformance exposes the runtime repository and rule conformance
// tests the same way, for the in-memory store server tests use as
// replicas' shared database.
var RuntimeConformance = map[string]func(t *testing.T, s Store){
	"RuntimeRepositories":         testRuntimeRepositories,
	"RuntimeRepositoryValidation": testRuntimeRepositoryValidation,
	"RuntimeRepositoryConcurrent": testRuntimeRepositoryConcurrent,
	"RuntimeRepositoryRecreate":   testRuntimeRepositoryRecreate,
	"RuntimeRules":                testRuntimeRules,
	"RuntimeRuleRefs":             testRuntimeRuleRefs,
	"RuntimeRuleRefsConcurrent":   testRuntimeRuleRefsConcurrent,
	"RuntimeGroupMembers":         testRuntimeGroupMembers,
	"RuntimeGroupMemberRefs":      testRuntimeGroupMemberRefs,
	"RuntimeGroupMemberUpdate":    testRuntimeGroupMemberUpdate,
	"RuntimeSnapshot":             testRuntimeSnapshot,
	"RuntimeRestore":              testRuntimeRestore,
	"RuntimeChanges":              testRuntimeChanges,
	"RuntimeReplicated":           testRuntimeReplicated,
	"ConfigReplicationState":      testConfigReplicationState,
}

// BrowseConformance exposes the browsing tests (package listing and the
// audit query) the same way.
var BrowseConformance = map[string]func(t *testing.T, s Store){
	"Packages":   testPackages,
	"AuditQuery": testAuditQuery,
}

// HostedConformance exposes the hosted content and robot token tests the
// same way, for the in-memory store server and format handler tests use.
var HostedConformance = map[string]func(t *testing.T, s Store){
	"Hosted":                     testHosted,
	"HostedDelete":               testHostedDelete,
	"HostedFolders":              testHostedFolders,
	"HostedFolderCount":          testHostedFolderCount,
	"HostedValidation":           testHostedValidation,
	"HostedConcurrent":           testHostedConcurrent,
	"HostedSameFile":             testHostedSameFile,
	"HostedProperties":           testHostedProperties,
	"HostedPropertiesPublish":    testHostedPropertiesPublish,
	"HostedPropertiesConcurrent": testHostedPropertiesConcurrent,
	"HostedKeepNewerFileTimes":   testHostedKeepNewerFileTimes,
	"HostedRevision":             testHostedRevision,
	"HostedExactFiles":           testHostedExactFiles,
	"HostedPruneRace":            testHostedPruneRace,
	"HostedClaims":               testHostedClaims,
	"HostedClaimRace":            testHostedClaimRace,
	"HostedClaimsIn":             testHostedClaimsIn,
	"RobotTokens":                testRobotTokens,
	"RobotTokenValidation":       testRobotTokenValidation,
	"RobotTokenRotation":         testRobotTokenRotation,
	"RobotTokenRotationOwner":    testRobotTokenRotationOwner,
	"RobotTokenRotationRace":     testRobotTokenRotationRace,
	"RobotTokenRanges":           testRobotTokenRanges,
	"AgentRuns":                  testAgentRuns,
	"AgentRunLimits":             testAgentRunLimits,
	"HostedCheckVersion":         testHostedCheckVersion,
}

// SearchConformance exposes the package search tests the same way, for the
// in-memory store the server, admin API and format handler tests use.
var SearchConformance = map[string]func(t *testing.T, s Store){
	"Search":                testSearch,
	"SearchMatch":           testSearchMatch,
	"SearchValidation":      testSearchValidation,
	"SearchExclude":         testSearchExclude,
	"SearchGroups":          testSearchGroups,
	"SearchSort":            testSearchSort,
	"SearchDeleteRepo":      testSearchDeleteRepo,
	"AssetSearch":           testAssetSearch,
	"AssetSearchProperties": testAssetSearchProperties,
	"ArtifactSHA1":          testArtifactSHA1,
	"UnindexedPackages":     testUnindexedPackages,
	"UnindexedHosted":       testUnindexedHosted,
}

// AttestationConformance exposes the attestation tests the same way.
var AttestationConformance = map[string]func(t *testing.T, s Store){
	"Attestations":                testAttestations,
	"AttestationValidation":       testAttestationValidation,
	"AttestationConcurrent":       testAttestationConcurrent,
	"AttestationCap":              testAttestationCap,
	"AttestationForgetsDecisions": testAttestationForgetsDecisions,
}

// AutoPin wraps a store so the conformance suites' writes pin their
// digests, as Puts through a pinned blob store do.
var AutoPin = autoPin

// ExportConformance exposes the export snapshot tests the same way.
var ExportConformance = map[string]func(t *testing.T, s Store){
	"ExportSnapshot":         testExportSnapshot,
	"ExportSnapshotStops":    testExportSnapshotStops,
	"ExportSnapshotIsolated": testExportSnapshotIsolated,
	"ExportSnapshotCanceled": testExportSnapshotCanceled,
}

// DocumentConformance exposes the cached document conformance tests the
// same way: the upstream client's tests and the format handlers' rely on
// the in-memory store deleting a document conditionally as Postgres does.
var DocumentConformance = map[string]func(t *testing.T, s Store){
	"DocumentDeleteIf": testDocumentDeleteIf,
}
