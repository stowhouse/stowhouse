package meta

import "testing"

// BuildConformance is the build record suite, for TestPostgresBuilds and,
// from package meta_test, TestInMemoryBuilds.
var BuildConformance = map[string]func(t *testing.T, s Store){
	"Record":        testBuildRecord,
	"Details":       testBuildDetails,
	"Refused":       testBuildRefused,
	"State":         testBuildState,
	"Image":         testBuildImage,
	"Claim":         testBuildClaim,
	"Concurrent":    testBuildConcurrent,
	"List":          testBuildList,
	"RecentUnits":   testBuildRecentUnits,
	"Retention":     testBuildRetention,
	"RetentionOCI":  testBuildRetentionOCI,
	"RetentionRace": testBuildRetentionRace,
}
