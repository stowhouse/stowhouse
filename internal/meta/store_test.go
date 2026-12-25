package meta

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// testStore is the conformance suite every Store implementation must pass.
// It runs against Postgres when STOWHOUSE_TEST_POSTGRES_DSN is set (always
// in CI) and is skipped otherwise.
func testStore(t *testing.T, open func(t *testing.T) Store) {
	tests := []struct {
		name string
		fn   func(t *testing.T, s Store)
	}{
		{"Documents", testDocuments},
		{"DocumentDeleteIf", testDocumentDeleteIf},
		{"DocumentValidation", testDocumentValidation},
		{"ExpiredNegatives", testExpiredNegatives},
		{"ExpireDocuments", testExpireDocuments},
		{"Artifacts", testArtifacts},
		{"Packages", testPackages},
		{"DigestReferenced", testDigestReferenced},
		{"Decisions", testDecisions},
		{"FirstSeen", testFirstSeen},
		{"FirstSeenPeek", testFirstSeenPeek},
		{"FirstSeenArtifact", testFirstSeenArtifact},
		{"FirstSeenConcurrent", testFirstSeenConcurrent},
		{"FirstSeenValidation", testFirstSeenValidation},
		{"PathDate", testPathDate},
		{"PathDateConcurrent", testPathDateConcurrent},
		{"PathDateValidation", testPathDateValidation},
		{"DecisionBatch", testDecisionBatch},
		{"Malicious", testMalicious},
		{"FeedState", testFeedState},
		{"Vulnerabilities", testVulnerabilities},
		{"VulnerabilityFeed", testVulnerabilityFeed},
		{"Exploits", testExploits},
		{"ExploitFeed", testExploitFeed},
		{"AdvisoriesKnownSince", testAdvisoriesKnownSince},
		{"AdvisedCachedVersions", testAdvisedCachedVersions},
		{"Audit", testAudit},
		{"AuditBatch", testAuditBatch},
		{"AuditQuery", testAuditQuery},
		{"Unstorable", testUnstorable},
		{"Locker", testLocker},
		{"JobRuns", testJobRuns},
		{"JobHistories", testJobHistories},
		{"HeldLocks", testHeldLocks},
		{"RuntimeRepositories", testRuntimeRepositories},
		{"RuntimeRepositoryValidation", testRuntimeRepositoryValidation},
		{"RuntimeRepositoryConcurrent", testRuntimeRepositoryConcurrent},
		{"RuntimeRepositoryRecreate", testRuntimeRepositoryRecreate},
		{"RuntimeRules", testRuntimeRules},
		{"RuntimeRuleRefs", testRuntimeRuleRefs},
		{"RuntimeRuleRefsConcurrent", testRuntimeRuleRefsConcurrent},
		{"RuntimeGroupMembers", testRuntimeGroupMembers},
		{"RuntimeGroupMemberRefs", testRuntimeGroupMemberRefs},
		{"RuntimeGroupMemberUpdate", testRuntimeGroupMemberUpdate},
		{"RuntimeSnapshot", testRuntimeSnapshot},
		{"RuntimeRestore", testRuntimeRestore},
		{"RuntimeChanges", testRuntimeChanges},
		{"RuntimeReplicated", testRuntimeReplicated},
		{"ConfigReplicationState", testConfigReplicationState},
		{"LoginStates", testLoginStates},
		{"Sessions", testSessions},
		{"SessionGC", testSessionGC},
		{"NPMLogins", testNPMLogins},
		{"SessionValidation", testSessionValidation},
		{"Users", testUsers},
		{"UserValidation", testUserValidation},
		{"UserSignInCounters", testUserSignInCounters},
		{"UserSSOUpsert", testUserSSOUpsert},
		{"UserDisableSessions", testUserDisableSessions},
		{"UserBootstrap", testUserBootstrap},
		{"UserBootstrapRace", testUserBootstrapRace},
		{"UserLastAdmin", testUserLastAdmin},
		{"UserLastAdminRace", testUserLastAdminRace},
		{"UserSetRole", testUserSetRole},
		{"UserDelete", testUserDelete},
		{"UserDeleteSSO", testUserDeleteSSO},
		{"UserResetPassword", testUserResetPassword},
		{"UserSessions", testUserSessions},
		{"MFAEnrol", testMFAEnrol},
		{"MFACheckTOTP", testMFACheckTOTP},
		{"MFARecoveryCodes", testMFARecoveryCodes},
		{"MFARaces", testMFARaces},
		{"MFASignIns", testMFASignIns},
		{"MFAReseal", testMFAReseal},
		{"SecurityKeys", testSecurityKeys},
		{"Hosted", testHosted},
		{"HostedIndexes", testHostedIndexes},
		{"LFSLocks", testLFSLocks},
		{"HostedIndexValidation", testHostedIndexValidation},
		{"HostedDelete", testHostedDelete},
		{"HostedFolders", testHostedFolders},
		{"HostedFolderCount", testHostedFolderCount},
		{"HostedValidation", testHostedValidation},
		{"HostedConcurrent", testHostedConcurrent},
		{"HostedSameFile", testHostedSameFile},
		{"HostedProperties", testHostedProperties},
		{"HostedPropertiesPublish", testHostedPropertiesPublish},
		{"HostedPropertiesConcurrent", testHostedPropertiesConcurrent},
		{"HostedCheckVersion", testHostedCheckVersion},
		{"HostedKeepNewerFileTimes", testHostedKeepNewerFileTimes},
		{"HostedRevision", testHostedRevision},
		{"HostedExactFiles", testHostedExactFiles},
		{"HostedPruneRace", testHostedPruneRace},
		{"HostedClaims", testHostedClaims},
		{"HostedClaimRace", testHostedClaimRace},
		{"HostedClaimsIn", testHostedClaimsIn},
		{"RobotTokens", testRobotTokens},
		{"AgentRuns", testAgentRuns},
		{"AgentRunLimits", testAgentRunLimits},
		{"RobotTokenValidation", testRobotTokenValidation},
		{"RobotTokensByOwner", testRobotTokensByOwner},
		{"RobotTokenMissingOwner", testRobotTokenMissingOwner},
		{"RobotTokenOwners", testRobotTokenOwners},
		{"Attestations", testAttestations},
		{"AttestationValidation", testAttestationValidation},
		{"AttestationConcurrent", testAttestationConcurrent},
		{"AttestationCap", testAttestationCap},
		{"AttestationForgetsDecisions", testAttestationForgetsDecisions},
		{"SBOMs", testSBOMs},
		{"SBOMValidation", testSBOMValidation},
		{"SBOMConcurrent", testSBOMConcurrent},
		{"SBOMCap", testSBOMCap},
		{"SBOMIndex", testSBOMIndex},
		{"ComponentSearch", testComponentSearch},
		{"LicenceReport", testLicenceReport},
		{"Inspections", testInspections},
		{"InspectionValidation", testInspectionValidation},
		{"SecretFindings", testSecretFindings},
		{"ArtifactLicences", testArtifactLicences},
		{"Scans", testScans},
		{"VEX", testVEX},
		{"VEXValidation", testVEXValidation},
		{"ScanValidation", testScanValidation},
		{"ScanQueue", testScanQueue},
		{"ScanGenerationVisible", testScanGenerationVisible},
		{"ScanConcurrent", testScanConcurrent},
		{"ScanFindings", testScanFindings},
		{"RescanRequest", testRescanRequest},
		{"PromoteRefusalCount", testPromoteRefusalCount},
		{"Search", testSearch},
		{"SearchMatch", testSearchMatch},
		{"SearchValidation", testSearchValidation},
		{"SearchExclude", testSearchExclude},
		{"SearchGroups", testSearchGroups},
		{"SearchSort", testSearchSort},
		{"SearchDeleteRepo", testSearchDeleteRepo},
		{"AssetSearch", testAssetSearch},
		{"AssetSearchProperties", testAssetSearchProperties},
		{"ArtifactSHA1", testArtifactSHA1},
		{"UnindexedPackages", testUnindexedPackages},
		{"UnindexedHosted", testUnindexedHosted},
		{"Concurrent", testConcurrent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { t.Parallel(); tt.fn(t, autoPin(open(t))) })
	}
}

// t0 has sub-microsecond parts so tests show they are truncated, not
// rounded or rejected.
var t0 = time.Date(2026, 11, 21, 10, 30, 0, 123456789, time.UTC)

func us(t time.Time) time.Time { return t.Truncate(time.Microsecond) }

func mustCoord(t *testing.T, s string) coord.Coordinates {
	t.Helper()
	c, err := coord.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testDocuments(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetDocument(ctx, "npm", "/express"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing document: err = %v, want ErrNotFound", err)
	}
	docs := []Document{
		{Repo: "npm", Key: "/express", ETag: `W/"abc"`, LastModified: "Fri, 20 Nov 2026 10:00:00 GMT",
			ContentType: "application/json", FetchedAt: t0, Digest: blob.Sum([]byte("a")), Size: 1},
		{Repo: "npm", Key: "/@types%2fnode", FetchedAt: t0, Digest: blob.Sum([]byte("b")), Size: 0},
		{Repo: "npm", Key: "/missing", FetchedAt: t0, NotFound: true},
		{Repo: "other", Key: "/express", FetchedAt: t0.Add(time.Hour), Digest: blob.Sum([]byte("c")), Size: 7},
	}
	for _, d := range docs {
		if err := s.PutDocument(ctx, d); err != nil {
			t.Fatalf("PutDocument(%s %s): %v", d.Repo, d.Key, err)
		}
	}
	for _, want := range docs {
		got, err := s.GetDocument(ctx, want.Repo, want.Key)
		if err != nil {
			t.Fatalf("GetDocument(%s %s): %v", want.Repo, want.Key, err)
		}
		want.FetchedAt = us(want.FetchedAt)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("GetDocument(%s %s) =\n%+v\nwant\n%+v", want.Repo, want.Key, got, want)
		}
	}

	// Replace: a 404 turns into a body, and validators change.
	upd := Document{Repo: "npm", Key: "/missing", ETag: `"v2"`, FetchedAt: t0.Add(time.Minute), Digest: blob.Sum([]byte("d")), Size: 4}
	if err := s.PutDocument(ctx, upd); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDocument(ctx, "npm", "/missing")
	upd.FetchedAt = us(upd.FetchedAt)
	if err != nil || !reflect.DeepEqual(got, upd) {
		t.Fatalf("after replace: %+v, %v; want %+v", got, err, upd)
	}

	if err := s.DeleteDocument(ctx, "npm", "/missing"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDocument(ctx, "npm", "/missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted document: err = %v", err)
	}
	if err := s.DeleteDocument(ctx, "npm", "/missing"); err != nil {
		t.Fatalf("deleting a missing document: %v", err)
	}
}

// testDocumentDeleteIf covers DeleteDocumentIf. Its times are whole
// microseconds, so that it holds for a store that keeps more of a time
// than Postgres does.
func testDocumentDeleteIf(t *testing.T, s Store) {
	ctx := context.Background()
	at := us(t0)
	for _, d := range []Document{
		{Repo: "npm", Key: "/express", ETag: `W/"abc"`, LastModified: "Fri, 20 Nov 2026 10:00:00 GMT",
			ContentType: "application/json", FetchedAt: at, Digest: blob.Sum([]byte("a")), Size: 1},
		{Repo: "npm", Key: "/@types%2fnode", FetchedAt: at, Digest: blob.Sum([]byte("b")), Size: 0},
		{Repo: "other", Key: "/express", FetchedAt: at.Add(time.Hour), Digest: blob.Sum([]byte("c")), Size: 7},
	} {
		if err := s.PutDocument(ctx, d); err != nil {
			t.Fatalf("PutDocument(%s %s): %v", d.Repo, d.Key, err)
		}
	}

	// DeleteDocumentIf removes the document only as it was read: one
	// that differs in any stored field stays.
	read, err := s.GetDocument(ctx, "npm", "/express")
	if err != nil {
		t.Fatal(err)
	}
	other := blob.Sum([]byte("b")) // referenced, so the document may name it
	for name, change := range map[string]func(*Document){
		"etag":          func(d *Document) { d.ETag = `W/"abd"` },
		"last modified": func(d *Document) { d.LastModified = "" },
		"content type":  func(d *Document) { d.ContentType = "text/plain" },
		"fetched at":    func(d *Document) { d.FetchedAt = d.FetchedAt.Add(time.Microsecond) },
		"digest":        func(d *Document) { d.Digest = other },
		"size":          func(d *Document) { d.Size++ },
		"not found":     func(d *Document) { d.NotFound, d.Digest, d.Size = true, blob.Digest{}, 0 },
	} {
		// The stored document was replaced since read, in one field.
		now := read
		change(&now)
		if err := s.PutDocument(ctx, now); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ok, err := s.DeleteDocumentIf(ctx, read); err != nil || ok {
			t.Errorf("DeleteDocumentIf with another %s stored = %v, %v; want false", name, ok, err)
		}
		if got, err := s.GetDocument(ctx, "npm", "/express"); err != nil || !reflect.DeepEqual(got, now) {
			t.Errorf("%s: the document stored since is %+v, %v", name, got, err)
		}
	}
	if err := s.PutDocument(ctx, read); err != nil {
		t.Fatal(err)
	}
	// The same key in another repository is another document.
	elsewhere := read
	elsewhere.Repo = "other"
	if ok, err := s.DeleteDocumentIf(ctx, elsewhere); err != nil || ok {
		t.Errorf("DeleteDocumentIf in another repository = %v, %v; want false", ok, err)
	}
	// FetchedAt is compared as stored, to the microsecond, and Pin not at
	// all: neither is read back.
	asWritten := read
	asWritten.FetchedAt = read.FetchedAt.Add(999 * time.Nanosecond)
	asWritten.Pin = 7
	if ok, err := s.DeleteDocumentIf(ctx, asWritten); err != nil || !ok {
		t.Fatalf("DeleteDocumentIf of the stored document = %v, %v; want true", ok, err)
	}
	if _, err := s.GetDocument(ctx, "npm", "/express"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after DeleteDocumentIf: err = %v, want ErrNotFound", err)
	}
	if ok, err := s.DeleteDocumentIf(ctx, read); err != nil || ok {
		t.Errorf("DeleteDocumentIf of a missing document = %v, %v; want false", ok, err)
	}
	if got, err := s.GetDocument(ctx, "other", "/express"); err != nil || got.Size != 7 {
		t.Errorf("another repository's document: %+v, %v", got, err)
	}
	// A cached 404 is deleted the same way.
	neg := Document{Repo: "npm", Key: "/gone", FetchedAt: at, NotFound: true}
	if err := s.PutDocument(ctx, neg); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.DeleteDocumentIf(ctx, neg); err != nil || !ok {
		t.Errorf("DeleteDocumentIf of a cached 404 = %v, %v; want true", ok, err)
	}
	if ok, err := s.DeleteDocumentIf(ctx, Document{Repo: "r", Key: "a\x00b", FetchedAt: at, NotFound: true}); err != nil || ok {
		t.Errorf("DeleteDocumentIf with a NUL key = %v, %v; want false", ok, err)
	}
}

func testExpiredNegatives(t *testing.T, s Store) {
	ctx := context.Background()
	docs := []Document{
		{Repo: "npm", Key: "/old-missing", FetchedAt: t0, NotFound: true},
		{Repo: "pypi", Key: "/old-missing", FetchedAt: t0.Add(time.Minute), NotFound: true},
		{Repo: "npm", Key: "/new-missing", FetchedAt: t0.Add(2 * time.Hour), NotFound: true},
		{Repo: "npm", Key: "/old-present", FetchedAt: t0, Digest: blob.Sum([]byte("a")), Size: 1},
	}
	for _, d := range docs {
		if err := s.PutDocument(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteExpiredNegatives(ctx, t0.Add(time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("DeleteExpiredNegatives = %d, %v; want 2", n, err)
	}
	for _, d := range docs {
		_, err := s.GetDocument(ctx, d.Repo, d.Key)
		gone := errors.Is(err, ErrNotFound)
		if want := d.NotFound && d.FetchedAt.Before(t0.Add(time.Hour)); gone != want {
			t.Errorf("%s %s gone = %v, want %v (%v)", d.Repo, d.Key, gone, want, err)
		}
	}
	if n, err := s.DeleteExpiredNegatives(ctx, t0.Add(time.Hour)); err != nil || n != 0 {
		t.Errorf("second collection = %d, %v; want 0", n, err)
	}
}

func testExpireDocuments(t *testing.T, s Store) {
	ctx := context.Background()
	body, to := blob.Sum([]byte("a")), t0.Add(time.Hour)
	docs := []Document{
		{Repo: "npm", Key: "a", FetchedAt: t0.Add(2 * time.Hour), Digest: body, Size: 1, ETag: `"1"`, LastModified: "then", ContentType: "text/plain"},
		{Repo: "npm", Key: "b", FetchedAt: t0, Digest: body, Size: 1},
		{Repo: "npm", Key: "c", FetchedAt: t0.Add(2 * time.Hour), NotFound: true},
		{Repo: "npm", Key: "d", FetchedAt: t0.Add(2 * time.Hour), Digest: body, Size: 1},
		{Repo: "pypi", Key: "a", FetchedAt: t0.Add(2 * time.Hour), Digest: body, Size: 1},
	}
	for _, d := range docs {
		if err := s.PutDocument(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	var keys []DocumentKey
	for after := ""; ; after = keys[len(keys)-1].Key {
		page, err := s.ListDocumentKeys(ctx, "npm", after, 3)
		if err != nil {
			t.Fatal(err)
		}
		if keys = append(keys, page...); len(page) < 3 {
			break
		}
	}
	if want := []DocumentKey{{Key: "a"}, {Key: "b"}, {Key: "c", NotFound: true}, {Key: "d"}}; !slices.Equal(keys, want) {
		t.Errorf("keys = %v, want %v", keys, want)
	}
	expired, negatives, err := s.ExpireDocuments(ctx, "npm", []string{"a", "b", "c", "missing"}, to)
	if err != nil || expired != 2 || negatives != 1 {
		t.Fatalf("ExpireDocuments = %d, %d, %v; want 2, 1", expired, negatives, err)
	}
	if _, err := s.GetDocument(ctx, "npm", "c"); !errors.Is(err, ErrNotFound) {
		t.Errorf("negative entry: %v, want it gone", err)
	}
	// The newer one moved back and is otherwise as it was; the older one,
	// the one not named and the other repository's did not change.
	docs[0].FetchedAt = to
	for _, i := range []int{0, 1, 3, 4} {
		got, err := s.GetDocument(ctx, docs[i].Repo, docs[i].Key)
		if err != nil || !SameDocument(got, docs[i]) {
			t.Errorf("%s %s = %+v, %v; want %+v", docs[i].Repo, docs[i].Key, got, err, docs[i])
		}
	}
	if expired, negatives, err := s.ExpireDocuments(ctx, "npm", nil, to); err != nil || expired != 0 || negatives != 0 {
		t.Errorf("no keys = %d, %d, %v", expired, negatives, err)
	}
}

func testDocumentValidation(t *testing.T, s Store) {
	ctx := context.Background()
	d := blob.Sum([]byte("x"))
	tests := []struct {
		name string
		doc  Document
	}{
		{"no repo", Document{Key: "k", FetchedAt: t0, Digest: d}},
		{"no key", Document{Repo: "r", FetchedAt: t0, Digest: d}},
		{"no fetch time", Document{Repo: "r", Key: "k", Digest: d}},
		{"no digest", Document{Repo: "r", Key: "k", FetchedAt: t0}},
		{"negative size", Document{Repo: "r", Key: "k", FetchedAt: t0, Digest: d, Size: -1}},
		{"not found with digest", Document{Repo: "r", Key: "k", FetchedAt: t0, NotFound: true, Digest: d}},
		{"not found with size", Document{Repo: "r", Key: "k", FetchedAt: t0, NotFound: true, Size: 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.PutDocument(ctx, tt.doc); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if _, err := s.GetDocument(ctx, tt.doc.Repo, tt.doc.Key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("invalid document was stored: %v", err)
			}
		})
	}
}

func testArtifacts(t *testing.T, s Store) {
	ctx := context.Background()
	k := ArtifactKey{Repo: "pypi", Coordinates: mustCoord(t, "pypi:requests@2.32.3"), Filename: "requests-2.32.3-py3-none-any.whl"}
	if _, err := s.GetArtifact(ctx, k); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing artifact: err = %v", err)
	}
	a := Artifact{ArtifactKey: k, Digest: blob.Sum([]byte("whl")), Size: 3,
		UpstreamURL: "https://files.pythonhosted.org/packages/x/requests-2.32.3-py3-none-any.whl", CreatedAt: t0}
	sdist := a
	sdist.Filename = "requests-2.32.3.tar.gz"
	sdist.Digest = blob.Sum([]byte("sdist"))
	for _, x := range []Artifact{a, sdist} {
		if err := s.PutArtifact(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []Artifact{a, sdist} {
		got, err := s.GetArtifact(ctx, want.ArtifactKey)
		want.CreatedAt = us(want.CreatedAt)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("GetArtifact(%s) = %+v, %v; want %+v", want.Filename, got, err, want)
		}
	}

	// Replacing keeps CreatedAt.
	repl := a
	repl.Digest, repl.Size, repl.CreatedAt = blob.Sum([]byte("new")), 9, t0.Add(time.Hour)
	if err := s.PutArtifact(ctx, repl); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetArtifact(ctx, k)
	if err != nil || got.Digest != repl.Digest || got.Size != 9 || !got.CreatedAt.Equal(us(t0)) {
		t.Fatalf("after replace: %+v, %v", got, err)
	}

	// Unset CreatedAt is filled in.
	fresh := Artifact{ArtifactKey: ArtifactKey{Repo: "npm", Coordinates: mustCoord(t, "npm:@types/node@22.0.0"), Filename: "node-22.0.0.tgz"},
		Digest: blob.Sum([]byte("tgz")), Size: 3}
	if err := s.PutArtifact(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetArtifact(ctx, fresh.ArtifactKey); err != nil || got.CreatedAt.IsZero() {
		t.Fatalf("CreatedAt not set: %+v, %v", got, err)
	}

	bad := []struct {
		name string
		a    Artifact
	}{
		{"no version", Artifact{ArtifactKey: ArtifactKey{Repo: "r", Coordinates: mustCoord(t, "npm:x"), Filename: "f"}, Digest: a.Digest}},
		{"invalid coordinates", Artifact{ArtifactKey: ArtifactKey{Repo: "r", Coordinates: coord.Coordinates{Ecosystem: "NPM", Name: "x", Version: "1"}, Filename: "f"}, Digest: a.Digest}},
		{"no repo", Artifact{ArtifactKey: ArtifactKey{Coordinates: k.Coordinates, Filename: "f"}, Digest: a.Digest}},
		{"no filename", Artifact{ArtifactKey: ArtifactKey{Repo: "r", Coordinates: k.Coordinates}, Digest: a.Digest}},
		{"no digest", Artifact{ArtifactKey: k}},
		{"negative size", Artifact{ArtifactKey: k, Digest: a.Digest, Size: -1}},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.PutArtifact(ctx, tt.a); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func testDigestReferenced(t *testing.T, s Store) {
	ctx := context.Background()
	byDoc, byArt, none := blob.Sum([]byte("doc")), blob.Sum([]byte("art")), blob.Sum([]byte("none"))
	if err := s.PutDocument(ctx, Document{Repo: "r", Key: "k", FetchedAt: t0, Digest: byDoc}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "r", Coordinates: mustCoord(t, "npm:a@1.0.0"), Filename: "a-1.0.0.tgz"}, Digest: byArt}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		d    blob.Digest
		want bool
	}{{byDoc, true}, {byArt, true}, {none, false}} {
		got, err := s.DigestReferenced(ctx, tt.d)
		if err != nil || got != tt.want {
			t.Errorf("DigestReferenced(%s) = %v, %v; want %v", tt.d, got, err, tt.want)
		}
	}
	if _, err := s.DigestReferenced(ctx, blob.Digest{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero digest: err = %v", err)
	}
}

func testDecisions(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "npm:left-pad@1.3.0")
	d := Decision{Coordinates: c, RuleSetHash: "rs1", Verdict: "deny", Rule: "min-age",
		Reason: "published 2h ago, minimum age is 72h", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if err := s.PutDecision(ctx, d); err != nil {
		t.Fatal(err)
	}
	want := d
	want.DecidedAt, want.ExpiresAt = us(d.DecidedAt), us(d.ExpiresAt)

	tests := []struct {
		name    string
		c       coord.Coordinates
		ruleSet string
		now     time.Time
		found   bool
	}{
		{"fresh", c, "rs1", t0.Add(time.Minute), true},
		{"just before expiry", c, "rs1", t0.Add(time.Hour - time.Microsecond), true},
		{"at expiry", c, "rs1", t0.Add(time.Hour), false},
		{"after expiry", c, "rs1", t0.Add(2 * time.Hour), false},
		{"other rule set", c, "rs2", t0, false},
		{"other version", mustCoord(t, "npm:left-pad@1.3.1"), "rs1", t0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.GetDecision(ctx, tt.c, tt.ruleSet, tt.now)
			if !tt.found {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("err = %v, want ErrNotFound", err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, %v; want %+v", got, err, want)
			}
		})
	}

	// Replace, then expire.
	d.Verdict, d.Rule, d.Reason, d.ExpiresAt = "allow", "", "", t0.Add(3*time.Hour)
	if err := s.PutDecision(ctx, d); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetDecision(ctx, c, "rs1", t0.Add(2*time.Hour)); err != nil || got.Verdict != "allow" {
		t.Fatalf("after replace: %+v, %v", got, err)
	}
	other := Decision{Coordinates: mustCoord(t, "pypi:requests@2.0.0"), RuleSetHash: "rs1", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(time.Minute)}
	if err := s.PutDecision(ctx, other); err != nil {
		t.Fatal(err)
	}
	n, err := s.DeleteExpiredDecisions(ctx, t0.Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpiredDecisions = %d, %v; want 1", n, err)
	}
	if _, err := s.GetDecision(ctx, c, "rs1", t0); err != nil {
		t.Fatalf("unexpired decision deleted: %v", err)
	}

	bad := []struct {
		name string
		d    Decision
	}{
		{"no version", Decision{Coordinates: mustCoord(t, "npm:x"), RuleSetHash: "r", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(1)}},
		{"no rule set", Decision{Coordinates: c, Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(time.Second)}},
		{"no verdict", Decision{Coordinates: c, RuleSetHash: "r", DecidedAt: t0, ExpiresAt: t0.Add(time.Second)}},
		{"no times", Decision{Coordinates: c, RuleSetHash: "r", Verdict: "allow"}},
		{"expires before decided", Decision{Coordinates: c, RuleSetHash: "r", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0}},
		{"expires within the same microsecond", Decision{Coordinates: c, RuleSetHash: "r", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(100)}},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.PutDecision(ctx, tt.d); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
	if _, err := s.GetDecision(ctx, mustCoord(t, "npm:x"), "rs1", t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetDecision without version: err = %v", err)
	}
}

// testDecisionBatch covers GetDecisions and PutDecisions, and the
// dry-run findings column through both the single and the batch paths.
func testDecisionBatch(t *testing.T, s Store) {
	ctx := context.Background()
	a := mustCoord(t, "npm:@scope/a@1.0.0")
	b := mustCoord(t, "npm:@scope/a@2.0.0-rc.1")
	c := mustCoord(t, "pypi:requests@2.32.3")
	expired := mustCoord(t, "npm:@scope/a@0.9.0")
	ds := []Decision{
		{Coordinates: a, RuleSetHash: "rs", Verdict: "allow", Reason: "allowed; dry-run rule age would deny",
			DryRunFindings: []string{"age", "osv"}, DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		{Coordinates: b, RuleSetHash: "rs", Verdict: "deny", Rule: "osv", Reason: "malicious",
			DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		{Coordinates: c, RuleSetHash: "rs", Verdict: "allow", DryRunFindings: []string{}, DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		{Coordinates: expired, RuleSetHash: "rs", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(time.Minute)},
		// Same key as the first under another rule set.
		{Coordinates: a, RuleSetHash: "other", Verdict: "deny", Rule: "x", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)},
	}
	if err := s.PutDecisions(ctx, ds); err != nil {
		t.Fatal(err)
	}
	want := func(d Decision) Decision {
		d.DecidedAt, d.ExpiresAt = us(d.DecidedAt), us(d.ExpiresAt)
		if len(d.DryRunFindings) == 0 {
			d.DryRunFindings = nil
		}
		return d
	}

	missing := mustCoord(t, "npm:@scope/a@3.0.0")
	got, err := s.GetDecisions(ctx, []coord.Coordinates{a, b, c, expired, missing, a}, "rs", t0.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	wantMap := map[coord.Coordinates]Decision{a: want(ds[0]), b: want(ds[1]), c: want(ds[2])}
	if !reflect.DeepEqual(got, wantMap) {
		t.Fatalf("GetDecisions =\n%+v\nwant\n%+v", got, wantMap)
	}
	if one, err := s.GetDecision(ctx, a, "rs", t0); err != nil || !reflect.DeepEqual(one, want(ds[0])) {
		t.Fatalf("GetDecision after PutDecisions = %+v, %v; want %+v", one, err, want(ds[0]))
	}
	if got, err := s.GetDecisions(ctx, []coord.Coordinates{a}, "other", t0); err != nil || got[a].Verdict != "deny" {
		t.Fatalf("GetDecisions other rule set = %+v, %v", got, err)
	}
	for name, cs := range map[string][]coord.Coordinates{"empty": nil, "none found": {missing}} {
		if got, err := s.GetDecisions(ctx, cs, "rs", t0); err != nil || len(got) != 0 {
			t.Errorf("GetDecisions %s = %+v, %v", name, got, err)
		}
	}
	if got, err := s.GetDecisions(ctx, []coord.Coordinates{a}, "rs\x00", t0); err != nil || len(got) != 0 {
		t.Errorf("GetDecisions unstorable rule set = %+v, %v", got, err)
	}
	if _, err := s.GetDecisions(ctx, []coord.Coordinates{a, mustCoord(t, "npm:x")}, "rs", t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetDecisions without version: err = %v, want ErrInvalid", err)
	}

	// One round trip for versions under different rule set hashes.
	ka, kb, kOther := DecisionKey{a, "rs"}, DecisionKey{b, "rs"}, DecisionKey{a, "other"}
	keyed, err := s.GetDecisionsKeyed(ctx, []DecisionKey{ka, kb, kOther, ka, {expired, "rs"}, {missing, "rs"}, {b, "other"}, {c, "rs\x00"}},
		t0.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if wantKeyed := map[DecisionKey]Decision{ka: want(ds[0]), kb: want(ds[1]), kOther: want(ds[4])}; !reflect.DeepEqual(keyed, wantKeyed) {
		t.Fatalf("GetDecisionsKeyed =\n%+v\nwant\n%+v", keyed, wantKeyed)
	}
	if got, err := s.GetDecisionsKeyed(ctx, nil, t0); err != nil || len(got) != 0 {
		t.Errorf("GetDecisionsKeyed empty = %+v, %v", got, err)
	}
	if _, err := s.GetDecisionsKeyed(ctx, []DecisionKey{ka, {mustCoord(t, "npm:x"), "rs"}}, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetDecisionsKeyed without version: err = %v, want ErrInvalid", err)
	}

	// A single put round-trips findings, and replaces them.
	single := Decision{Coordinates: a, RuleSetHash: "rs", Verdict: "allow", DryRunFindings: []string{"only"},
		DecidedAt: t0, ExpiresAt: t0.Add(2 * time.Hour)}
	if err := s.PutDecision(ctx, single); err != nil {
		t.Fatal(err)
	}
	if one, err := s.GetDecision(ctx, a, "rs", t0); err != nil || !reflect.DeepEqual(one, want(single)) {
		t.Fatalf("GetDecision after PutDecision = %+v, %v; want %+v", one, err, want(single))
	}

	// Within one batch the later of two equal keys wins.
	first := Decision{Coordinates: b, RuleSetHash: "rs", Verdict: "deny", Rule: "r1", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	second := Decision{Coordinates: b, RuleSetHash: "rs", Verdict: "allow", DryRunFindings: []string{"r2"}, DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if err := s.PutDecisions(ctx, []Decision{first, second}); err != nil {
		t.Fatal(err)
	}
	if one, err := s.GetDecision(ctx, b, "rs", t0); err != nil || !reflect.DeepEqual(one, want(second)) {
		t.Fatalf("duplicate key in batch: %+v, %v; want %+v", one, err, want(second))
	}

	// One invalid decision writes nothing.
	fresh := mustCoord(t, "npm:fresh@1.0.0")
	err = s.PutDecisions(ctx, []Decision{
		{Coordinates: fresh, RuleSetHash: "rs", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		{Coordinates: fresh, RuleSetHash: "rs2", Verdict: "allow", DryRunFindings: []string{""}, DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)},
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("PutDecisions with an empty finding: err = %v, want ErrInvalid", err)
	}
	if _, err := s.GetDecision(ctx, fresh, "rs", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("an invalid batch wrote its valid decision: %v", err)
	}
	bad := Decision{Coordinates: fresh, RuleSetHash: "rs", Verdict: "allow", DryRunFindings: []string{"a\x00"}, DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if err := s.PutDecision(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("PutDecision with a NUL finding: err = %v, want ErrInvalid", err)
	}
	if err := s.PutDecisions(ctx, nil); err != nil {
		t.Errorf("PutDecisions(nil) = %v", err)
	}

	// A batch large enough to show the lookup is not per-key limited.
	many := make([]Decision, 0, 2000)
	keys := make([]coord.Coordinates, 0, 2000)
	for i := range 2000 {
		k := coord.Coordinates{Ecosystem: "npm", Name: "big", Version: fmt.Sprintf("1.0.%d", i)}
		keys = append(keys, k)
		many = append(many, Decision{Coordinates: k, RuleSetHash: "rs", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)})
	}
	if err := s.PutDecisions(ctx, many); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetDecisions(ctx, keys, "rs", t0); err != nil || len(got) != len(keys) {
		t.Fatalf("GetDecisions of %d = %d, %v", len(keys), len(got), err)
	}
}

func testMalicious(t *testing.T, s Store) {
	ctx := context.Background()
	if got, err := s.MaliciousFor(ctx, "npm", "evil"); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("no records: %#v, %v; want empty non-nil slice", got, err)
	}
	v1 := []MaliciousRecord{
		{Ecosystem: "npm", Name: "evil", ID: "MAL-2026-2", Summary: "Malicious code in evil (npm)", Modified: t0,
			Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}}}}},
		{Ecosystem: "npm", Name: "evil", ID: "MAL-2026-1", Versions: []string{"1.0.0", "1.0.1"}},
		{Ecosystem: "npm", Name: "@scope/bad", ID: "MAL-2026-1", Versions: []string{"2.0.0"}},
	}
	if err := s.ReplaceMalicious(ctx, "npm", v1, FeedState{Ecosystem: "npm", ETag: `"e1"`, LastAttempt: t0, LastSuccess: t0, Records: 99}); err != nil {
		t.Fatal(err)
	}
	pypi := []MaliciousRecord{{Ecosystem: "PyPI", Name: "evil", ID: "MAL-2026-9", Versions: []string{"0.1"}}}
	if err := s.ReplaceMalicious(ctx, "PyPI", pypi, FeedState{Ecosystem: "PyPI", LastSuccess: t0}); err != nil {
		t.Fatal(err)
	}

	got, err := s.MaliciousFor(ctx, "npm", "evil")
	if err != nil {
		t.Fatal(err)
	}
	want := []MaliciousRecord{
		{Ecosystem: "npm", Name: "evil", ID: "MAL-2026-1", Versions: []string{"1.0.0", "1.0.1"}, Ranges: []Range{}},
		{Ecosystem: "npm", Name: "evil", ID: "MAL-2026-2", Summary: "Malicious code in evil (npm)", Modified: us(t0),
			Versions: []string{}, Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}}}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MaliciousFor(npm, evil) =\n%+v\nwant\n%+v", got, want)
	}
	st, err := s.GetFeedState(ctx, "npm")
	if err != nil || st.Records != 3 || st.ETag != `"e1"` {
		t.Fatalf("feed state = %+v, %v; want Records 3 (the stored count, not the caller's)", st, err)
	}

	// Replacing npm drops records absent from the new set and leaves PyPI.
	v2 := []MaliciousRecord{{Ecosystem: "npm", Name: "evil", ID: "MAL-2026-3"}}
	if err := s.ReplaceMalicious(ctx, "npm", v2, FeedState{Ecosystem: "npm", LastSuccess: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.MaliciousFor(ctx, "npm", "@scope/bad"); len(got) != 0 {
		t.Errorf("stale record survived replace: %+v", got)
	}
	if got, _ := s.MaliciousFor(ctx, "npm", "evil"); len(got) != 1 || got[0].ID != "MAL-2026-3" {
		t.Errorf("after replace: %+v", got)
	}
	if got, _ := s.MaliciousFor(ctx, "PyPI", "evil"); len(got) != 1 {
		t.Errorf("other ecosystem affected by replace: %+v", got)
	}

	// An invalid replacement changes nothing.
	bad := []struct {
		name    string
		records []MaliciousRecord
		state   FeedState
	}{
		{"wrong record ecosystem", []MaliciousRecord{{Ecosystem: "PyPI", Name: "x", ID: "MAL-1"}}, FeedState{Ecosystem: "npm"}},
		{"record without ID", []MaliciousRecord{{Ecosystem: "npm", Name: "x"}}, FeedState{Ecosystem: "npm"}},
		{"wrong state ecosystem", nil, FeedState{Ecosystem: "PyPI"}},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.ReplaceMalicious(ctx, "npm", tt.records, tt.state); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if got, _ := s.MaliciousFor(ctx, "npm", "evil"); len(got) != 1 {
				t.Fatalf("invalid replace changed data: %+v", got)
			}
		})
	}

	// Replacing with nothing empties the ecosystem.
	if err := s.ReplaceMalicious(ctx, "npm", nil, FeedState{Ecosystem: "npm"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.MaliciousFor(ctx, "npm", "evil"); len(got) != 0 {
		t.Errorf("empty replace kept %+v", got)
	}
}

func testFeedState(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetFeedState(ctx, "npm"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing feed: err = %v", err)
	}
	// A failure before any success: no records, LastSuccess zero.
	fail := FeedState{Ecosystem: "npm", LastAttempt: t0, LastError: "dial tcp: timeout", Records: 5}
	if err := s.PutFeedState(ctx, fail); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetFeedState(ctx, "npm")
	want := FeedState{Ecosystem: "npm", LastAttempt: us(t0), LastError: "dial tcp: timeout"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after failure: %+v, %v; want %+v", got, err, want)
	}

	recs := []MaliciousRecord{{Ecosystem: "npm", Name: "a", ID: "MAL-1"}, {Ecosystem: "npm", Name: "b", ID: "MAL-2"}}
	ok := FeedState{Ecosystem: "npm", ETag: `"e"`, LastModified: "Fri, 20 Nov 2026 10:00:00 GMT", LastAttempt: t0.Add(time.Hour), LastSuccess: t0.Add(time.Hour)}
	if err := s.ReplaceMalicious(ctx, "npm", recs, ok); err != nil {
		t.Fatal(err)
	}
	// A later failure keeps validators, last success and record count.
	later := FeedState{Ecosystem: "npm", ETag: ok.ETag, LastModified: ok.LastModified,
		LastAttempt: t0.Add(2 * time.Hour), LastSuccess: ok.LastSuccess, LastError: "HTTP 503"}
	if err := s.PutFeedState(ctx, later); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetFeedState(ctx, "npm")
	want = later
	want.LastAttempt, want.LastSuccess, want.Records = us(later.LastAttempt), us(later.LastSuccess), 2
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after later failure: %+v, %v; want %+v", got, err, want)
	}
	if got, _ := s.MaliciousFor(ctx, "npm", "a"); len(got) != 1 {
		t.Errorf("feed failure dropped records: %+v", got)
	}
	if err := s.PutFeedState(ctx, FeedState{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty feed state: err = %v", err)
	}
}

func testAudit(t *testing.T, s Store) {
	ctx := context.Background()
	if got, err := s.ListAudit(ctx, AuditFilter{}); err != nil || len(got) != 0 {
		t.Fatalf("empty log: %+v, %v", got, err)
	}
	events := []AuditEvent{
		{Time: t0, Repo: "npm", Action: ActionDecision, Coordinates: mustCoord(t, "npm:evil@1.0.0"),
			Decision: "deny", Rule: "osv", Reason: "MAL-2026-1", ClientIP: "10.0.0.5", Principal: "ci", OwnerUserID: 7},
		{Time: t0.Add(time.Second), Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:express@4.21.2"), ClientIP: "::1", Principal: "anonymous"},
		{Time: t0.Add(2 * time.Second), Repo: "pypi", Action: ActionDecision, Coordinates: mustCoord(t, "pypi:requests@2.32.3"),
			Decision: "deny", Rule: "min-age", Reason: "too new", DryRun: true},
		{Time: t0.Add(3 * time.Second), Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:express")},
	}
	var ids []int64
	for i, e := range events {
		e.ID = 999 // ignored
		id, err := s.AppendAudit(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) > 0 && id <= ids[len(ids)-1] {
			t.Fatalf("IDs not increasing: %v then %d", ids, id)
		}
		ids = append(ids, id)
		events[i].ID = id
		events[i].Time = us(e.Time)
	}

	tests := []struct {
		name string
		f    AuditFilter
		want []AuditEvent
	}{
		{"all", AuditFilter{}, events},
		{"after id", AuditFilter{AfterID: ids[1]}, events[2:]},
		{"since", AuditFilter{Since: t0.Add(2 * time.Second)}, events[2:]},
		{"repo", AuditFilter{Repo: "npm"}, []AuditEvent{events[0], events[1], events[3]}},
		{"limit", AuditFilter{Limit: 2}, events[:2]},
		{"combined", AuditFilter{AfterID: ids[0], Repo: "npm", Limit: 1}, events[1:2]},
		{"none", AuditFilter{AfterID: ids[3]}, []AuditEvent{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.ListAudit(ctx, tt.f)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ListAudit(%+v) =\n%+v, %v\nwant\n%+v", tt.f, got, err, tt.want)
			}
		})
	}

	bad := []AuditEvent{
		{Action: ActionServe, Coordinates: mustCoord(t, "npm:x")},
		{Time: t0, Coordinates: mustCoord(t, "npm:x")},
		{Time: t0, Action: ActionServe},
		{Time: t0, Action: ActionServe, Coordinates: mustCoord(t, "npm:x"), OwnerUserID: -1},
	}
	for i, e := range bad {
		if _, err := s.AppendAudit(ctx, e); !errors.Is(err, ErrInvalid) {
			t.Errorf("bad event %d: err = %v", i, err)
		}
	}
}

func testAuditBatch(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.AppendAudit(ctx, AuditEvent{Time: t0, Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:first@1.0.0")}); err != nil {
		t.Fatal(err)
	}
	events := []AuditEvent{
		{ID: 77, Time: t0.Add(time.Second), Repo: "npm", Action: ActionDecision, Coordinates: mustCoord(t, "npm:evil@1.0.0"),
			Decision: "deny", Rule: "osv", Reason: "MAL-2026-1", ClientIP: "10.0.0.5"},
		{Time: t0.Add(2 * time.Second), Repo: "pypi", Action: ActionDecision, Coordinates: mustCoord(t, "pypi:requests@2.32.3"),
			Decision: "allow", Rule: "age", Reason: "dry run", DryRun: true, ClientIP: "::1", Principal: "build-bot", OwnerUserID: 1 << 40},
		{Time: t0.Add(3 * time.Second), Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:express")},
	}
	if err := s.AppendAuditBatch(ctx, events); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil || len(got) != 4 {
		t.Fatalf("ListAudit = %+v, %v; want 4 events", got, err)
	}
	for i, e := range events {
		g := got[i+1]
		if g.ID <= got[i].ID {
			t.Errorf("event %d: ID %d not after %d", i, g.ID, got[i].ID)
		}
		e.ID, e.Time = g.ID, us(e.Time)
		if !reflect.DeepEqual(g, e) {
			t.Errorf("event %d =\n%+v\nwant\n%+v", i, g, e)
		}
	}

	// One invalid event writes nothing.
	err = s.AppendAuditBatch(ctx, []AuditEvent{
		{Time: t0, Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:ok@1.0.0")},
		{Time: t0, Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:ok@1.0.0"), Reason: "\x00"},
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid batch: err = %v, want ErrInvalid", err)
	}
	if got, err := s.ListAudit(ctx, AuditFilter{AfterID: got[3].ID}); err != nil || len(got) != 0 {
		t.Errorf("an invalid batch wrote rows: %+v, %v", got, err)
	}
	if err := s.AppendAuditBatch(ctx, nil); err != nil {
		t.Errorf("AppendAuditBatch(nil) = %v", err)
	}
}

// testConcurrent runs writers and readers of every kind at once, more of
// them than the test pool has connections. Under -race it checks the store's
// own synchronisation, and that upserts racing on the same keys never fail.
func testConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const workers, perWorker = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	for w := range workers {
		wg.Go(func() {
			for i := range perWorker {
				c := coord.Coordinates{Ecosystem: "npm", Name: fmt.Sprintf("p%d", w), Version: fmt.Sprintf("1.0.%d", i)}
				if _, err := s.AppendAudit(ctx, AuditEvent{Time: t0, Repo: "npm", Action: ActionServe, Coordinates: c}); err != nil {
					errs <- err
					return
				}
				if err := s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: "rs", Verdict: "allow", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)}); err != nil {
					errs <- err
					return
				}
				if err := s.PutDocument(ctx, Document{Repo: "npm", Key: c.String(), FetchedAt: t0, Digest: blob.Sum([]byte(c.String()))}); err != nil {
					errs <- err
					return
				}
				// Every worker upserts this one key, so the upserts race.
				if err := s.PutDocument(ctx, Document{Repo: "npm", Key: "/shared", FetchedAt: t0, Digest: blob.Sum([]byte(c.String()))}); err != nil {
					errs <- err
					return
				}
			}
		})
		wg.Go(func() {
			for i := range perWorker {
				if _, err := s.ListAudit(ctx, AuditFilter{Limit: 10}); err != nil {
					errs <- err
					return
				}
				c := coord.Coordinates{Ecosystem: "npm", Name: fmt.Sprintf("p%d", w), Version: fmt.Sprintf("1.0.%d", i)}
				if _, err := s.GetDecision(ctx, c, "rs", t0); err != nil && !errors.Is(err, ErrNotFound) {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	got, err := s.ListAudit(ctx, AuditFilter{Limit: workers * perWorker * 2})
	if err != nil || len(got) != workers*perWorker {
		t.Fatalf("audit rows = %d, %v; want %d", len(got), err, workers*perWorker)
	}
}

// testUnstorable checks strings Postgres text cannot hold: writes fail with
// ErrInvalid and change nothing, lookups find nothing, and the verbatim
// header fields, which are bytes, round-trip whatever they contain.
func testUnstorable(t *testing.T, s Store) {
	ctx := context.Background()
	d := blob.Sum([]byte("x"))
	c := mustCoord(t, "npm:a@1.0.0")
	writes := []struct {
		name string
		err  error
	}{
		{"document key NUL", s.PutDocument(ctx, Document{Repo: "r", Key: "a\x00b", FetchedAt: t0, Digest: d})},
		{"document repo invalid UTF-8", s.PutDocument(ctx, Document{Repo: "\xff", Key: "k", FetchedAt: t0, Digest: d})},
		{"artifact filename", s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "r", Coordinates: c, Filename: "f\xfe"}, Digest: d})},
		{"artifact upstream URL", s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "r", Coordinates: c, Filename: "f"}, Digest: d, UpstreamURL: "u\x00"})},
		{"decision reason", s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: "rs", Verdict: "deny", Reason: "\x00", DecidedAt: t0, ExpiresAt: t0.Add(time.Hour)})},
		{"malicious version", s.ReplaceMalicious(ctx, "npm", []MaliciousRecord{{Ecosystem: "npm", Name: "a", ID: "MAL-1", Versions: []string{"1\x00"}}}, FeedState{Ecosystem: "npm"})},
		{"malicious range event", s.ReplaceMalicious(ctx, "npm", []MaliciousRecord{{Ecosystem: "npm", Name: "a", ID: "MAL-1",
			Ranges: []Range{{Type: "SEMVER", Events: []Event{{Fixed: "\xff"}}}}}}, FeedState{Ecosystem: "npm"})},
		{"feed last error", s.PutFeedState(ctx, FeedState{Ecosystem: "npm", LastError: "bad \xff byte"})},
		{"audit reason", func() error {
			_, err := s.AppendAudit(ctx, AuditEvent{Time: t0, Action: ActionServe, Coordinates: c, Reason: "\x00"})
			return err
		}()},
	}
	for _, w := range writes {
		if !errors.Is(w.err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", w.name, w.err)
		}
	}
	if _, err := s.GetDocument(ctx, "r", "a\x00b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetDocument with NUL key: err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteDocument(ctx, "r", "a\x00b"); err != nil {
		t.Errorf("DeleteDocument with NUL key: %v", err)
	}
	if _, err := s.GetDecision(ctx, c, "rs\x00", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetDecision with NUL rule set: err = %v, want ErrNotFound", err)
	}
	if got, err := s.MaliciousFor(ctx, "npm", "\xff"); err != nil || len(got) != 0 {
		t.Errorf("MaliciousFor invalid name = %+v, %v", got, err)
	}
	if _, err := s.GetFeedState(ctx, "\x00"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetFeedState with NUL: err = %v, want ErrNotFound", err)
	}
	if got, err := s.ListAudit(ctx, AuditFilter{Repo: "\xff"}); err != nil || len(got) != 0 {
		t.Errorf("ListAudit invalid repo = %+v, %v", got, err)
	}
	if _, err := s.GetFeedState(ctx, "npm"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an invalid write stored a feed state: %v", err)
	}

	doc := Document{Repo: "r", Key: "k", ETag: "W/\"\xff\x00\"", LastModified: "\x00", ContentType: "text/\xfe",
		FetchedAt: t0, Digest: d, Size: 1}
	if err := s.PutDocument(ctx, doc); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDocument(ctx, "r", "k")
	doc.FetchedAt = us(doc.FetchedAt)
	if err != nil || !reflect.DeepEqual(got, doc) {
		t.Fatalf("binary header round trip: %+v, %v; want %+v", got, err, doc)
	}
	st := FeedState{Ecosystem: "npm", ETag: "\xff", LastModified: "\x00"}
	if err := s.PutFeedState(ctx, st); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetFeedState(ctx, "npm"); err != nil || got != st {
		t.Fatalf("binary feed validators round trip: %+v, %v; want %+v", got, err, st)
	}
}

// testLocker checks TryLock's exclusion. Two calls on one store use two
// pooled connections, that is two sessions, so they exclude each other as
// two replicas would.
func testLocker(t *testing.T, s Store) {
	ctx := context.Background()
	unlock, ok, err := s.TryLock(ctx, LockOSVSync)
	if err != nil || !ok || unlock == nil {
		t.Fatalf("first TryLock = %v, %v", ok, err)
	}
	if u, ok, err := s.TryLock(ctx, LockOSVSync); err != nil || ok || u != nil {
		t.Fatalf("second TryLock while held = %v, %v; want not ok", ok, err)
	}
	other, ok, err := s.TryLock(ctx, LockDecisionGC)
	if err != nil || !ok {
		t.Fatalf("TryLock of another name = %v, %v", ok, err)
	}
	other()
	unlock()
	unlock() // idempotent
	again, ok, err := s.TryLock(ctx, LockOSVSync)
	if err != nil || !ok {
		t.Fatalf("TryLock after unlock = %v, %v", ok, err)
	}
	again()
	if _, _, err := s.TryLock(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty lock name: err = %v, want ErrInvalid", err)
	}
}
