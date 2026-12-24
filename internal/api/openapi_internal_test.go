package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/usage"
	"github.com/stowhouse/stowhouse/internal/vex"
)

func loadSpec(t *testing.T) *Spec {
	t.Helper()
	s, err := LoadSpec()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestOpenAPIStructs holds every named request and response struct of the
// admin API to its component schema, field for field: a field added to a
// struct without documenting it, or a property documented that no field
// carries, fails here.
func TestOpenAPIStructs(t *testing.T) {
	s := loadSpec(t)
	for name, typ := range map[string]any{
		"Error":                      errorJSON{},
		"Me":                         meJSON{},
		"VulnerabilityWaiver":        waiverJSON{},
		"VulnerabilityVEX":           vexJSON{},
		"VEXDocumentSummary":         vex.SummaryJSON{},
		"VersionVEXDocument":         vexDocumentJSON{},
		"VEXStatement":               meta.VEXStatement{},
		"VersionVEX":                 versionVEXJSON{},
		"Repository":                 repositoryJSON{},
		"LimitedRepository":          limitedRepositoryJSON{},
		"Rule":                       ruleJSON{},
		"FederationRule":             federationJSON{},
		"Token":                      tokenJSON{},
		"CreatedToken":               createdTokenJSON{},
		"TokenRequest":               tokenRequestJSON{},
		"Change":                     changeJSON{},
		"ChangeDetail":               changeDetailJSON{},
		"DiffLine":                   diffLineJSON{},
		"ChangeEntry":                changeEntryJSON{},
		"Artifact":                   artifactJSON{},
		"AuditEvent":                 eventJSON{},
		"Version":                    versionJSON{},
		"Feed":                       feedJSON{},
		"SearchResult":               searchResultJSON{},
		"Asset":                      assetJSON{},
		"AssetsPage":                 assetsPageJSON{},
		"HostedFile":                 hostedFileJSON{},
		"HostedVersion":              hostedVersionJSON{},
		"HostedClaim":                hostedClaimJSON{},
		"CacheInvalidated":           cacheInvalidatedJSON{},
		"HeldName":                   heldNameJSON{},
		"SBOMComponent":              componentJSON{},
		"Scan":                       scanJSON{},
		"ScanFinding":                meta.ScanFinding{},
		"GCRun":                      gcRunJSON{},
		"Job":                        jobJSON{},
		"Webhook":                    webhookJSON{},
		"WebhookDelivery":            webhookDeliveryJSON{},
		"RetentionRun":               retentionRunJSON{},
		"RetentionItem":              retentionItemJSON{},
		"RetentionSummary":           meta.RetentionSummary{},
		"RetentionRepoSummary":       meta.RetentionRepoSummary{},
		"Setting":                    Setting{},
		"ClientConfig":               ClientConfig{},
		"ClientConfigSnippet":        clientconfig.Snippet{},
		"UsageEntry":                 usage.Entry{},
		"UsageReport":                usage.Report{},
		"UsageCorrection":            usage.Correction{},
		"SBOMSummary":                sbom.SummaryJSON{},
		"RepositorySBOM":             repositorySBOMJSON{},
		"SBOMCoverage":               sbomCoverageJSON{},
		"ComponentMatch":             componentMatchJSON{},
		"ComponentsPage":             componentsPageJSON{},
		"LicencePolicy":              licencePolicyJSON{},
		"Licence":                    licenceJSON{},
		"LicencesPage":               licencesPageJSON{},
		"LicensedComponent":          licensedJSON{},
		"LicensedComponentsPage":     licensedPageJSON{},
		"VulnerabilityGate":          gateJSON{},
		"VulnerabilityComponent":     findingComponentJSON{},
		"VulnerabilityFinding":       findingJSON{},
		"VulnerabilitiesPage":        findingsPageJSON{},
		"SeverityCount":              severityCountJSON{},
		"ProxiedVulnerability":       proxiedFindingJSON{},
		"ProxiedVersion":             proxiedVersionJSON{},
		"VulnerabilityFeed":          vulnerabilityFeedJSON{},
		"ProxiedVulnerabilitiesPage": proxiedPageJSON{},
		"BlockedPromotions":          blockedPromotionsJSON{},
		"Rescan":                     rescanJSON{},
		"VulnerabilitySummary":       vulnerabilitySummaryJSON{},
		"RoleBinding":                roleBindingJSON{},
		"RoleBindingRequest":         roleBindingRequestJSON{},
		"RoleBindingRoleChange":      roleBindingRoleJSON{},
		"Approval":                   approvalJSON{},
		"ApprovalRequest":            approvalRequestJSON{},
		"SBOM": struct {
			sbom.SummaryJSON
			Components []componentJSON `json:"components"`
			Scans      []scanJSON      `json:"scans"`
		}{},
	} {
		sc, ok := s.Schema(name)
		if !ok {
			t.Errorf("no component schema %s", name)
			continue
		}
		for _, e := range s.CheckGo(reflect.TypeOf(typ), sc, "json", name) {
			t.Error(e)
		}
	}
}

// TestOpenAPIConfigSchemas holds the specifications the API takes and
// returns to the configuration structs they decode into, by their YAML
// field names: a configuration field added without documenting it fails
// here. A rule's type-specific parameter block is the schema's
// additionalProperties.
func TestOpenAPIConfigSchemas(t *testing.T) {
	s := loadSpec(t)
	for name, typ := range map[string]any{
		"RepositorySpec":     config.Repository{},
		"RuleSpec":           config.Rule{},
		"FederationRuleSpec": config.FederationRule{},
	} {
		sc, ok := s.Schema(name)
		if !ok {
			t.Errorf("no component schema %s", name)
			continue
		}
		for _, e := range s.CheckGo(reflect.TypeOf(typ), sc, "yaml", name) {
			t.Error(e)
		}
	}
}

// TestOpenAPIErrorCodes checks that the Error schema lists every code.
func TestOpenAPIErrorCodes(t *testing.T) {
	s := loadSpec(t)
	sc, _ := s.Schema("Error")
	desc, _ := mapOf(mapOf(sc["properties"])["code"])["description"].(string)
	listed := strings.FieldsFunc(desc, func(r rune) bool { return r == ',' || r == '.' || r == ':' || r == ' ' || r == '\n' })
	for _, c := range []string{CodeInvalid, CodeUnauthenticated, CodeForbidden, CodeCSRF, CodeNotFound, CodeNoSuchEndpoint,
		CodeConflict, CodeExists, CodeReadOnly, CodeDisabled, CodeInUse, CodeMemberMismatch, CodeVersionedFile, CodeBusy,
		CodeUnsupported, CodeStale, CodeTooLarge, CodeUnsupportedMediaType, CodePreconditionRequired, CodeRateLimited, CodeInternal} {
		if !slices.Contains(listed, c) {
			t.Errorf("code %q is not listed in the Error schema", c)
		}
	}
}

// TestOpenAPIDocument checks the document itself: OpenAPI 3.1 with a
// semantic version, unique operation IDs, path parameters that match
// their templates, references that resolve, and schemas that use only the
// keywords the contract tests' validator implements.
func TestOpenAPIDocument(t *testing.T) {
	s := loadSpec(t)
	if v, _ := s.doc["openapi"].(string); !strings.HasPrefix(v, "3.1.") {
		t.Errorf("openapi = %q, want 3.1.x", v)
	}
	if v, _ := mapOf(s.doc["info"])["version"].(string); !semver.MatchString(v) {
		t.Errorf("info.version = %q, want a semantic version", v)
	}
	ids := map[string]string{}
	for _, key := range s.Operations() {
		op, _ := s.Operation(key)
		id, _ := op["operationId"].(string)
		if prev, dup := ids[id]; dup || id == "" {
			t.Errorf("%s: operationId %q (also %s)", key, id, prev)
		}
		ids[id] = key
		_, path, _ := strings.Cut(key, " ")
		want := pathParams.FindAllStringSubmatch(path, -1)
		got := s.PathParameters(key)
		if len(want) != len(got) {
			t.Errorf("%s: path parameters %v, template has %d", key, got, len(want))
		}
		for _, w := range want {
			if !slices.Contains(got, w[1]) {
				t.Errorf("%s: path parameter %q is not declared", key, w[1])
			}
		}
		if len(mapOf(op["responses"])) == 0 {
			t.Errorf("%s: no responses", key)
		}
	}
	walk(s.doc, "$", func(at string, m map[string]any) {
		if ref, ok := m["$ref"].(string); ok && len(s.Resolve(m)) == 0 {
			t.Errorf("%s: $ref %q does not resolve", at, ref)
		}
	})
	var schemas []any
	for _, sc := range mapOf(mapOf(s.doc["components"])["schemas"]) {
		schemas = append(schemas, sc)
	}
	walk(s.doc["paths"], "paths", func(_ string, m map[string]any) {
		if sc, ok := m["schema"]; ok {
			schemas = append(schemas, sc)
		}
	})
	walk(mapOf(s.doc["components"])["responses"], "responses", func(_ string, m map[string]any) {
		if sc, ok := m["schema"]; ok {
			schemas = append(schemas, sc)
		}
	})
	for _, sc := range schemas {
		checkKeywords(t, sc)
	}
}

var (
	semver     = regexp.MustCompile(`^\d+\.\d+\.\d+(-dev)?$`)
	pathParams = regexp.MustCompile(`\{([^}]+)\}`)
)

// checkKeywords fails on a schema keyword the validator does not know.
func checkKeywords(t *testing.T, schema any) {
	t.Helper()
	m := mapOf(schema)
	for k, v := range m {
		switch {
		case slices.Contains(annotationKeywords, k):
		case k == "properties":
			for _, p := range mapOf(v) {
				checkKeywords(t, p)
			}
		case k == "items", k == "additionalProperties":
			if _, ok := v.(bool); !ok {
				checkKeywords(t, v)
			}
		case k == "anyOf":
			for _, alt := range sliceOf(v) {
				checkKeywords(t, alt)
			}
		case slices.Contains(validationKeywords, k):
		default:
			t.Errorf("schema keyword %q is not implemented by the contract validator: %v", k, m)
		}
	}
}

// walk calls fn on every mapping under v.
func walk(v any, at string, fn func(at string, m map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		fn(at, x)
		for _, k := range sortedKeys(x) {
			walk(x[k], at+"."+k, fn)
		}
	case []any:
		for i, e := range x {
			walk(e, fmt.Sprintf("%s[%d]", at, i), fn)
		}
	}
}

// TestValidate checks the contract validator on each keyword, so that a
// response passing it means what the tests take it to mean.
func TestValidate(t *testing.T) {
	s := &Spec{doc: map[string]any{"components": map[string]any{"schemas": map[string]any{
		"Thing": map[string]any{"type": "object", "required": []any{"id"}, "properties": map[string]any{
			"id":   map[string]any{"type": "integer"},
			"tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"kind": map[string]any{"type": "string", "enum": []any{"a", "b"}},
			"note": map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}},
			"pair": map[string]any{"type": "array", "minItems": 1, "maxItems": 2},
		}},
		"Open":  map[string]any{"type": "object", "additionalProperties": true, "properties": map[string]any{"x": map[string]any{"type": "number"}}},
		"Map":   map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "integer"}},
		"Shut":  map[string]any{"type": "object", "additionalProperties": false},
		"Maybe": map[string]any{"type": []any{"array", "null"}},
		"One":   map[string]any{"enum": []any{1, "a", true}},
	}}}}
	ref := func(n string) any { return map[string]any{"$ref": "#/components/schemas/" + n} }
	for _, tc := range []struct {
		name   string
		schema string
		value  string
		errs   int
	}{
		{"valid", "Thing", `{"id": 1, "tags": ["x"], "kind": "a", "note": null}`, 0},
		{"missing required", "Thing", `{}`, 1},
		{"wrong type", "Thing", `{"id": "1"}`, 1},
		{"not an integer", "Thing", `{"id": 1.5}`, 1},
		{"undocumented property", "Thing", `{"id": 1, "extra": true}`, 1},
		{"item of the wrong type", "Thing", `{"id": 1, "tags": [1, "y", 2]}`, 2},
		{"not in enum", "Thing", `{"id": 1, "kind": "c"}`, 1},
		{"no anyOf alternative", "Thing", `{"id": 1, "note": 3}`, 1},
		{"array of a length in bounds", "Thing", `{"id": 1, "pair": [1, 2]}`, 0},
		{"too short an array", "Thing", `{"id": 1, "pair": []}`, 1},
		{"too long an array", "Thing", `{"id": 1, "pair": [1, 2, 3]}`, 1},
		{"open object", "Open", `{"x": 1.5, "y": "anything"}`, 0},
		{"integer is a number", "Open", `{"x": 2}`, 0},
		{"map values", "Map", `{"a": 1, "b": "2"}`, 1},
		{"closed object", "Shut", `{"a": 1}`, 1},
		{"nullable array", "Maybe", `null`, 0},
		{"not an array", "Maybe", `{}`, 1},
		{"integer enum", "One", `1`, 0},
		{"string enum", "One", `"a"`, 0},
		{"boolean enum", "One", `true`, 0},
		{"string is not the integer", "One", `"1"`, 1},
		{"string is not the boolean", "One", `"true"`, 1},
		{"other integer", "One", `2`, 1},
	} {
		var v any
		if err := json.Unmarshal([]byte(tc.value), &v); err != nil {
			t.Fatal(err)
		}
		if errs := s.Validate(ref(tc.schema), v, "$"); len(errs) != tc.errs {
			t.Errorf("%s: %d errors %v, want %d", tc.name, len(errs), errs, tc.errs)
		}
	}
}

// TestCheckGo checks the struct checker finds each kind of mismatch.
func TestCheckGo(t *testing.T) {
	s := &Spec{doc: map[string]any{}}
	type inner struct {
		N int `json:"n"`
	}
	type thing struct {
		ID    int64            `json:"id"`
		Name  string           `json:"name,omitempty"`
		Tags  []string         `json:"tags"`
		Inner *inner           `json:"inner"`
		Count map[string]int64 `json:"count"`
		Skip  string           `json:"-"`
		inner
	}
	obj := func(props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props}
	}
	good := obj(map[string]any{
		"id": map[string]any{"type": "integer"}, "name": map[string]any{"type": "string"},
		"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"inner": map[string]any{"anyOf": []any{obj(map[string]any{"n": map[string]any{"type": "integer"}}), map[string]any{"type": "null"}}},
		"count": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "integer"}},
		"n":     map[string]any{"type": "integer"},
	})
	if errs := s.CheckGo(reflect.TypeFor[thing](), good, "json", "thing"); len(errs) != 0 {
		t.Errorf("matching schema: %v", errs)
	}
	bad := obj(map[string]any{
		"id": map[string]any{"type": "string"}, "tags": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
		"inner": obj(map[string]any{}), "count": map[string]any{"type": "object"}, "n": map[string]any{"type": "integer"},
		"ghost": map[string]any{"type": "string"},
	})
	errs := s.CheckGo(reflect.TypeFor[thing](), bad, "json", "thing")
	for _, want := range []string{`thing.id: Go int64`, `field "name"`, `thing.tags[]: Go string`, `thing.inner: field "n"`,
		`thing.count: a map needs additionalProperties`, `property "ghost" is no field`} {
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, want) }) {
			t.Errorf("mismatching schema: no error containing %q in %v", want, errs)
		}
	}
}

// TestOpenAPIDocumentForbidden checks the document is refused to an
// identity whose role may not read (one no sign-in or token yields today).
func TestOpenAPIDocumentForbidden(t *testing.T) {
	h := &Handler{log: slog.New(slog.DiscardHandler)}
	rec := httptest.NewRecorder()
	h.openAPIDocument(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, OpenAPIPath, nil),
		session.Identity{Principal: "x", Role: "nobody"})
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "openapi:") {
		t.Errorf("document for an unknown role = %d %q, want 403", rec.Code, rec.Body.String())
	}
}

// TestCheckCatchAll checks what a request no route takes may answer.
func TestCheckCatchAll(t *testing.T) {
	s := loadSpec(t)
	const js = "application/json; charset=utf-8"
	for _, tc := range []struct {
		name   string
		status int
		ct     string
		body   string
		ok     bool
	}{
		{"catch-all", 404, js, `{"error":"no such endpoint or method","code":"no_such_endpoint"}`, true},
		{"refused before", 401, js, `{"error":"not signed in","code":"unauthenticated"}`, true},
		{"another 404", 404, js, `{"error":"x","code":"not_found"}`, false},
		{"not an Error", 404, js, `{"message":"x"}`, false},
		{"not JSON", 404, "text/plain", `no`, false},
		{"broken JSON", 404, js, `{`, false},
		{"another status", 500, js, `{"error":"x","code":"internal"}`, false},
	} {
		if err := s.CheckCatchAll(tc.status, tc.ct, []byte(tc.body)); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok %t", tc.name, err, tc.ok)
		}
	}
}

// TestDefaultCode checks the code of every status a problem may carry
// without one of its own.
func TestDefaultCode(t *testing.T) {
	for status, want := range map[int]string{
		400: CodeInvalid, 401: CodeUnauthenticated, 403: CodeForbidden, 404: CodeNotFound, 409: CodeConflict,
		412: CodeStale, 413: CodeTooLarge, 415: CodeUnsupportedMediaType, 428: CodePreconditionRequired,
		429: CodeRateLimited, 500: CodeInternal, 503: CodeInternal,
	} {
		if got := DefaultCode(status); got != want {
			t.Errorf("DefaultCode(%d) = %q, want %q", status, got, want)
		}
	}
}
