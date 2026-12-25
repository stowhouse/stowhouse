package meta

import "testing"

// QueryConformance is the suite of the query language, for
// TestPostgresQueries and, from package meta_test, TestInMemoryQueries.
var QueryConformance = map[string]func(t *testing.T, s Store){
	"Artifacts": testQueryArtifacts,
	"Builds":    testQueryBuilds,
	"Pages":     testQueryPages,
	"Hostile":   testQueryHostile,
	"Refused":   testQueryRefused,
}
