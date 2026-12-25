package meta

import "testing"

// SBOMConformance exposes the SBOM tests the way HostedConformance does,
// for the in-memory store the sbom package and server tests use.
var SBOMConformance = map[string]func(t *testing.T, s Store){
	"SBOMs":           testSBOMs,
	"SBOMValidation":  testSBOMValidation,
	"SBOMConcurrent":  testSBOMConcurrent,
	"SBOMCap":         testSBOMCap,
	"SBOMUpstream":    testSBOMUpstream,
	"SBOMIndex":       testSBOMIndex,
	"ComponentSearch": testComponentSearch,
	"LicenceReport":   testLicenceReport,
}

// InspectionConformance exposes the content inspection tests the same way.
var InspectionConformance = map[string]func(t *testing.T, s Store){
	"Inspections":          testInspections,
	"InspectionValidation": testInspectionValidation,
	"SecretFindings":       testSecretFindings,
}

// ScanConformance exposes the scan result tests the same way.
var ScanConformance = map[string]func(t *testing.T, s Store){
	"Scans":                 testScans,
	"VEX":                   testVEX,
	"VEXValidation":         testVEXValidation,
	"ScanValidation":        testScanValidation,
	"ScanQueue":             testScanQueue,
	"ScanGenerationVisible": testScanGenerationVisible,
	"ScanConcurrent":        testScanConcurrent,
	"ScanFindings":          testScanFindings,
	"RescanRequest":         testRescanRequest,
	"PromoteRefusalCount":   testPromoteRefusalCount,
}
