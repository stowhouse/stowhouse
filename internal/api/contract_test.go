package api

// The machinery of the admin API contract tests (ADR 0046): the OpenAPI
// document parsed, a validator for the subset of JSON Schema it uses, and
// a checker that holds Go structs to its schemas. It is in an internal
// test file so that both these tests and the external ones
// (contract_external_test.go) use it.

import (
	"encoding/json"
	"fmt"
	"mime"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// Spec is the parsed OpenAPI document.
type Spec struct {
	doc map[string]any
}

// LoadSpec parses the embedded document.
func LoadSpec() (*Spec, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(openAPI, &doc); err != nil {
		return nil, fmt.Errorf("openapi.yaml: %w", err)
	}
	return &Spec{doc: doc}, nil
}

// ReadSpec returns the embedded document parsed once for the whole test
// binary, for callers that only read it: parsing it again for every
// response a route helper checks took a quarter of this package's CPU
// time. A test that changes the document calls LoadSpec for its own.
var ReadSpec = sync.OnceValues(LoadSpec)

// methods are the operation keys of a path item.
var methods = []string{"get", "put", "post", "delete", "patch", "head", "options", "trace"}

// Operations returns every operation as "METHOD /path/{param}", sorted.
func (s *Spec) Operations() []string {
	var out []string
	for path, item := range mapOf(s.doc["paths"]) {
		for _, m := range methods {
			if _, ok := mapOf(item)[m]; ok {
				out = append(out, strings.ToUpper(m)+" "+path)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Operation returns the operation key names ("GET /api/v1/me").
func (s *Spec) Operation(key string) (map[string]any, bool) {
	method, path, ok := strings.Cut(key, " ")
	if !ok {
		return nil, false
	}
	op, ok := mapOf(mapOf(s.doc["paths"])[path])[strings.ToLower(method)].(map[string]any)
	return op, ok
}

// PathParameters returns the path parameters an operation declares, its
// own and its path item's.
func (s *Spec) PathParameters(key string) []string {
	_, path, _ := strings.Cut(key, " ")
	op, _ := s.Operation(key)
	var out []string
	for _, ps := range []any{mapOf(mapOf(s.doc["paths"])[path])["parameters"], op["parameters"]} {
		for _, p := range sliceOf(ps) {
			p := s.Resolve(p)
			if p["in"] == "path" {
				out = append(out, fmt.Sprint(p["name"]))
			}
		}
	}
	return out
}

// Resolve follows a local $ref ("#/components/schemas/X") to its target.
func (s *Spec) Resolve(v any) map[string]any {
	m := mapOf(v)
	for range 16 {
		ref, ok := m["$ref"].(string)
		if !ok {
			return m
		}
		var cur any = s.doc
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cur = mapOf(cur)[part]
		}
		m = mapOf(cur)
	}
	return m
}

// Schema returns the component schema name.
func (s *Spec) Schema(name string) (map[string]any, bool) {
	m, ok := mapOf(mapOf(s.doc["components"])["schemas"])[name].(map[string]any)
	return m, ok
}

// CheckResponse checks a response to operation key: its status is
// documented, its media type is one the status documents, and a JSON body
// is valid against the schema.
func (s *Spec) CheckResponse(key string, status int, contentType string, body []byte) error {
	op, ok := s.Operation(key)
	if !ok {
		return fmt.Errorf("%s is not documented", key)
	}
	resp, ok := mapOf(op["responses"])[strconv.Itoa(status)]
	if !ok {
		return fmt.Errorf("%s answered %d, which it does not document", key, status)
	}
	content := mapOf(s.Resolve(resp)["content"])
	if len(content) == 0 {
		if len(body) > 0 {
			return fmt.Errorf("%s %d documents no body, got %q", key, status, body)
		}
		return nil
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return fmt.Errorf("%s %d: Content-Type %q: %w", key, status, contentType, err)
	}
	media, ok := content[mt]
	if !ok {
		return fmt.Errorf("%s %d: Content-Type %q is not documented", key, status, mt)
	}
	if mt != "application/json" {
		return nil
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("%s %d: body is not JSON: %w", key, status, err)
	}
	if errs := s.Validate(mapOf(media)["schema"], v, "$"); len(errs) > 0 {
		return fmt.Errorf("%s %d: %s", key, status, strings.Join(errs, "; "))
	}
	return nil
}

// CheckCatchAll checks the answer to a request no route took: an Error,
// and for an identified caller (past authentication) a 404 with code
// no_such_endpoint, the one answer the catch-all gives.
func (s *Spec) CheckCatchAll(status int, contentType string, body []byte) error {
	if mt, _, _ := mime.ParseMediaType(contentType); mt != "application/json" {
		return fmt.Errorf("no route: %d %q, want JSON", status, contentType)
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("no route: body is not JSON: %w", err)
	}
	if errs := s.Validate(map[string]any{"$ref": "#/components/schemas/Error"}, v, "$"); len(errs) > 0 {
		return fmt.Errorf("no route: %s", strings.Join(errs, "; "))
	}
	switch code := mapOf(v)["code"]; status {
	case 401, 403, 429:
		// Refused by authentication before the catch-all.
	case 404:
		if code != CodeNoSuchEndpoint {
			return fmt.Errorf("no route: code %v, want %s", code, CodeNoSuchEndpoint)
		}
	default:
		return fmt.Errorf("no route: status %d, want 404", status)
	}
	return nil
}

// Keywords the validator implements, and annotations it may ignore. A
// schema with any other keyword fails TestOpenAPIDocument, so that no
// constraint is silently left unchecked.
var (
	validationKeywords = []string{"$ref", "type", "properties", "required", "additionalProperties", "items", "minItems", "maxItems", "enum", "anyOf"}
	annotationKeywords = []string{"description", "format", "examples", "default", "title"}
)

// Validate validates the JSON value v (as encoding/json decodes into any)
// against schema, returning a message per violation located from at. An
// object schema with properties and no additionalProperties is closed: a
// property it does not list is a violation, so a field a handler adds
// without documenting it fails the test. (Clients must still ignore
// unknown fields; the closure is the test's, not the contract's.)
func (s *Spec) Validate(schema, v any, at string) []string {
	sc := s.Resolve(schema)
	if alts, ok := sc["anyOf"]; ok {
		var all []string
		for _, alt := range sliceOf(alts) {
			errs := s.Validate(alt, v, at)
			if len(errs) == 0 {
				return nil
			}
			all = append(all, errs...)
		}
		return []string{at + ": matches no alternative of anyOf (" + strings.Join(all, "; ") + ")"}
	}
	if t, ok := sc["type"]; ok && !typeMatches(t, v) {
		return []string{fmt.Sprintf("%s: %s is not of type %v", at, jsonType(v), t)}
	}
	if enum, ok := sc["enum"]; ok && !slices.ContainsFunc(sliceOf(enum), func(e any) bool { return enumEqual(e, v) }) {
		return []string{fmt.Sprintf("%s: %v is not one of %v", at, v, enum)}
	}
	var errs []string
	switch x := v.(type) {
	case map[string]any:
		props := mapOf(sc["properties"])
		for _, r := range sliceOf(sc["required"]) {
			if _, ok := x[fmt.Sprint(r)]; !ok {
				errs = append(errs, fmt.Sprintf("%s: required property %q is missing", at, r))
			}
		}
		addl, hasAddl := sc["additionalProperties"]
		for _, k := range sortedKeys(x) {
			switch p, ok := props[k]; {
			case ok:
				errs = append(errs, s.Validate(p, x[k], at+"."+k)...)
			case hasAddl && addl == false, !hasAddl && len(props) > 0:
				errs = append(errs, fmt.Sprintf("%s: property %q is not documented", at, k))
			case hasAddl && addl != true:
				errs = append(errs, s.Validate(addl, x[k], at+"."+k)...)
			}
		}
	case []any:
		if n, ok := sc["minItems"].(int); ok && len(x) < n {
			errs = append(errs, fmt.Sprintf("%s: %d items are fewer than %d", at, len(x), n))
		}
		if n, ok := sc["maxItems"].(int); ok && len(x) > n {
			errs = append(errs, fmt.Sprintf("%s: %d items are more than %d", at, len(x), n))
		}
		if items, ok := sc["items"]; ok {
			for i, e := range x {
				errs = append(errs, s.Validate(items, e, fmt.Sprintf("%s[%d]", at, i))...)
			}
		}
	}
	return errs
}

// enumEqual compares an enum entry (as YAML decodes it) with a JSON value
// (as encoding/json decodes it) by JSON type and value: "1" is not 1.
func enumEqual(e, v any) bool {
	switch x := e.(type) {
	case int:
		f, ok := v.(float64)
		return ok && f == float64(x)
	case float64:
		f, ok := v.(float64)
		return ok && f == x
	case nil:
		return v == nil
	}
	return e == v
}

func typeMatches(t, v any) bool {
	want := []string{}
	if ts, ok := t.([]any); ok {
		for _, x := range ts {
			want = append(want, fmt.Sprint(x))
		}
	} else {
		want = append(want, fmt.Sprint(t))
	}
	got := jsonType(v)
	return slices.Contains(want, got) || (got == "integer" && slices.Contains(want, "number"))
}

// jsonType is the JSON Schema type of v; a whole number is "integer".
func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if x == float64(int64(x)) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

// CheckGo holds the Go type t to schema: tag is the struct tag that names
// its fields ("json" for API structs, "yaml" for configuration ones).
// Every field must be a property and every property a field, with a
// compatible type, recursively. It returns a message per mismatch.
func (s *Spec) CheckGo(t reflect.Type, schema any, tag, at string) []string {
	return s.checkGo(t, schema, tag, at, true)
}

var (
	timeType        = reflect.TypeFor[time.Time]()
	rawMessageType  = reflect.TypeFor[json.RawMessage]()
	yamlUnmarshaler = reflect.TypeFor[yaml.Unmarshaler]()
)

func (s *Spec) checkGo(t reflect.Type, schema any, tag, at string, root bool) []string {
	sc := s.Resolve(schema)
	if alts, ok := sc["anyOf"]; ok {
		// t must match one alternative that is not null (a nullable
		// type, or a value with more than one form).
		var first []string
		for _, alt := range sliceOf(alts) {
			if s.Resolve(alt)["type"] == "null" {
				continue
			}
			errs := s.checkGo(t, alt, tag, at, root)
			if len(errs) == 0 {
				return nil
			}
			if first == nil {
				first = errs
			}
		}
		return first
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	types := typesOf(sc["type"])
	need := func(want ...string) []string {
		for _, w := range want {
			if slices.Contains(types, w) {
				return nil
			}
		}
		return []string{fmt.Sprintf("%s: Go %s, schema type %v (want %v)", at, t, sc["type"], want)}
	}
	switch {
	case t == rawMessageType || t.Kind() == reflect.Interface:
		return nil
	case t == timeType:
		return need("string")
	case tag == "yaml" && !root && t.Kind() != reflect.Struct && t.Kind() != reflect.Slice && reflect.PointerTo(t).Implements(yamlUnmarshaler):
		// A scalar with its own syntax (a duration, a byte size). A
		// struct or list with its own decoder (defaults, a parameter
		// block, a single value for a list) still has its shape.
		return need("string", "integer")
	case tag == "yaml" && !root && t.Kind() == reflect.Struct && reflect.PointerTo(t).Implements(yamlUnmarshaler) && !hasTagged(t, tag):
		// A struct with a form of its own and no field names (a scalar
		// or a list): its schema is the decoder's to define.
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if errs := need("object"); errs != nil {
			return errs
		}
		fields := goFields(t, tag)
		props := mapOf(sc["properties"])
		var errs []string
		for _, name := range sortedKeys(fields) {
			p, ok := props[name]
			if !ok {
				errs = append(errs, fmt.Sprintf("%s: field %q (%s) is not a schema property", at, name, fields[name]))
				continue
			}
			errs = append(errs, s.checkGo(fields[name], p, tag, at+"."+name, false)...)
		}
		for _, name := range sortedKeys(props) {
			if _, ok := fields[name]; !ok {
				errs = append(errs, fmt.Sprintf("%s: schema property %q is no field of %s", at, name, t))
			}
		}
		return errs
	case reflect.Slice, reflect.Array:
		if errs := need("array"); errs != nil {
			return errs
		}
		return s.checkGo(t.Elem(), sc["items"], tag, at+"[]", false)
	case reflect.Map:
		if errs := need("object"); errs != nil {
			return errs
		}
		addl, ok := sc["additionalProperties"].(map[string]any)
		if !ok {
			return []string{at + ": a map needs additionalProperties with a schema"}
		}
		return s.checkGo(t.Elem(), addl, tag, at+"{}", false)
	case reflect.String:
		return need("string")
	case reflect.Bool:
		return need("boolean")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return need("integer")
	case reflect.Float32, reflect.Float64:
		return need("number")
	}
	return []string{fmt.Sprintf("%s: Go %s has no schema mapping", at, t)}
}

// goFields returns t's encoded fields by name under tag, embedded and
// inlined structs flattened.
func goFields(t reflect.Type, tag string) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get(tag), ",")
		inline := (f.Anonymous && name == "") || strings.Contains(opts, "inline")
		switch {
		case name == "-", !f.IsExported() && !f.Anonymous:
		case inline:
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			for k, v := range goFields(ft, tag) {
				out[k] = v
			}
		case name == "" && tag == "yaml":
			out[strings.ToLower(f.Name)] = f.Type
		case name == "":
			out[f.Name] = f.Type
		default:
			out[name] = f.Type
		}
	}
	return out
}

// hasTagged reports whether the struct t names any field with tag.
func hasTagged(t reflect.Type, tag string) bool {
	for i := range t.NumField() {
		if _, ok := t.Field(i).Tag.Lookup(tag); ok {
			return true
		}
	}
	return false
}

func typesOf(t any) []string {
	if ts, ok := t.([]any); ok {
		out := make([]string, len(ts))
		for i, x := range ts {
			out[i] = fmt.Sprint(x)
		}
		return out
	}
	if t == nil {
		return nil
	}
	return []string{fmt.Sprint(t)}
}

func mapOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func sliceOf(v any) []any {
	s, _ := v.([]any)
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
