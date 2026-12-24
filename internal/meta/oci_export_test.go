package meta

import "testing"

// OCIConformance exposes the oci content tests the way HostedConformance
// does, for the in-memory store server and format handler tests use.
var OCIConformance = map[string]func(t *testing.T, s Store){
	"OCI":           testOCI,
	"OCIValidation": testOCIValidation,
	"OCIConcurrent": testOCIConcurrent,
	"OCITags":       testOCITags,

	"OCITagsConcurrent": testOCITagsConcurrent,

	"OCIUploads":          testOCIUploads,
	"OCIClaims":           testOCIClaims,
	"OCIClaimConcurrent":  testOCIClaimConcurrent,
	"OCIClaimReport":      testOCIClaimReport,
	"OCIUploadValidation": testOCIUploadValidation,
	"OCIUploadConcurrent": testOCIUploadConcurrent,
	"OCIDelete":           testOCIDelete,
	"OCIDeleteConcurrent": testOCIDeleteConcurrent,
	"OCIReferrers":        testOCIReferrers,
	"OCIIndexes":          testOCIIndexes,
	"OCICatalogNames":     testOCICatalogNames,
}
