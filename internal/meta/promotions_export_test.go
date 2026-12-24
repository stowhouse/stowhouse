package meta

import "testing"

// PromotionConformance exposes the promotion tests the way
// HostedConformance does, for the in-memory store the promotion service's
// and the server's tests use.
var PromotionConformance = map[string]func(t *testing.T, s Store){
	"Promotions":          testPromotions,
	"PromotionMove":       testPromotionMove,
	"PromotionProperties": testPromotionProperties,
	"PromotionConflicts":  testPromotionConflicts,
	"PromotionValidation": testPromotionValidation,
	"PromotionConcurrent": testPromotionConcurrent,
	"PromotionJudgedRow":  testPromotionJudgedRow,
	"PromotionForget":     testPromotionForget,
	"PromotionDistTags":   testPromotionDistTags,

	"PromotionCached":        testPromotionCached,
	"PromotionCachedChanged": testPromotionCachedChanged,

	"PromotionFile":           testPromotionFile,
	"PromotionFileMove":       testPromotionFileMove,
	"PromotionFileChanged":    testPromotionFileChanged,
	"PromotionFileConcurrent": testPromotionFileConcurrent,

	"PromotionOCI":              testPromotionOCI,
	"PromotionOCISourceChanged": testPromotionOCISourceChanged,
	"PromotionOCITargetChanged": testPromotionOCITargetChanged,
	"PromotionOCIValidation":    testPromotionOCIValidation,
	"PromotionOCIForget":        testPromotionOCIForget,
	"PromotionOCIQuota":         testPromotionOCIQuota,
	"PromotionOCIUse":           testPromotionOCIUse,
	"PromotionOCICached":        testPromotionOCICached,
}
