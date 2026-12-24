package meta

import "testing"

// ReleaseConformance is the release suite, for TestPostgresReleases and, from
// package meta_test, TestInMemoryReleases.
var ReleaseConformance = map[string]func(t *testing.T, s Store){
	"Record":            testReleaseRecord,
	"Refused":           testReleaseRefused,
	"ConcurrentCreate":  testReleaseConcurrentCreate,
	"List":              testReleaseList,
	"Promote":           testReleasePromote,
	"AllOrNothing":      testReleaseAllOrNothing,
	"SharedImage":       testReleaseSharedImage,
	"Pins":              testReleasePinned,
	"PromoteConcurrent": testReleasePromoteConcurrent,
}
