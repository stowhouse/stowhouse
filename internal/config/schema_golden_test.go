package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// TestSchemaGolden pins the whole configuration schema: every key the
// strict loader accepts, its Go type, and the value it has when the
// file omits it. From v1.0 the schema is frozen (ADR 0061), so any
// difference from testdata/schema.golden fails this test until the change
// is made on purpose: read the freeze rule in the ADR (a key may be added
// with a default that keeps the old behaviour; none may be removed,
// renamed, retyped or given a new default without a deprecation), then
// rewrite the record with `go test ./internal/config -run TestSchemaGolden -update`.
func TestSchemaGolden(t *testing.T) {
	got := renderSchema(t)
	path := filepath.Join("testdata", "schema.golden")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil { //nolint:gosec // A test record.
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // A test record.
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the configuration schema differs from testdata/schema.golden (the schema is frozen, ADR 0061).\n"+
			"If the change is deliberate and allowed by the freeze rule, rerun with -update and review the diff.\n%s",
			lineDiff(string(want), got))
	}
}

// lineDiff lists the lines only in want (-) and only in got (+).
func lineDiff(want, got string) string {
	set := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, l := range strings.Split(s, "\n") {
			m[l] = true
		}
		return m
	}
	w, g := set(want), set(got)
	var b strings.Builder
	for _, l := range strings.Split(want, "\n") {
		if !g[l] {
			fmt.Fprintf(&b, "- %s\n", l)
		}
	}
	for _, l := range strings.Split(got, "\n") {
		if !w[l] {
			fmt.Fprintf(&b, "+ %s\n", l)
		}
	}
	return b.String()
}

const hostedSample = `file_definitions_enabled: true
version: 1
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: h, format: npm, type: hosted}
  - {name: m, format: maven, type: hosted}
`

func renderSchema(t *testing.T) string {
	t.Helper()
	var lines []string
	walkSchema(reflect.TypeOf(Config{}), "", nil, &lines)
	for _, s := range []struct{ name, yaml string }{{"proxy", minimal}, {"hosted", hostedSample}} {
		cfg := mustParse(t, s.yaml)
		walkDefaults(reflect.ValueOf(cfg).Elem(), "", "default ", &lines)
	}
	sort.Strings(lines)
	lines = slices.Compact(lines)
	return strings.Join(lines, "\n") + "\n"
}

// yamlKey returns the key yaml.v3 uses for f, and whether the field is a
// key at all.
func yamlKey(f reflect.StructField) (key string, inline, ok bool) {
	if !f.IsExported() {
		return "", false, false
	}
	tag := f.Tag.Get("yaml")
	name, opts, _ := strings.Cut(tag, ",")
	if name == "-" {
		return "", false, false
	}
	for _, o := range strings.Split(opts, ",") {
		if o == "inline" {
			return "", true, true
		}
	}
	if name == "" {
		name = strings.ToLower(f.Name)
	}
	return name, false, true
}

func typeName(t reflect.Type) string {
	if t == reflect.TypeOf(Duration(0)) {
		return "duration"
	}
	if t.Kind() == reflect.Struct || t.Name() == "" {
		return t.Kind().String()
	}
	return t.String()
}

func walkSchema(t reflect.Type, path string, stack []reflect.Type, out *[]string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		e := t.Elem()
		for e.Kind() == reflect.Pointer {
			e = e.Elem()
		}
		*out = append(*out, fmt.Sprintf("key %s list of %s", pathOrRoot(path), typeName(e)))
		walkSchema(e, path+"[]", stack, out)
		return
	case reflect.Map:
		*out = append(*out, fmt.Sprintf("key %s map %s to %s", pathOrRoot(path), typeName(t.Key()), typeName(t.Elem())))
		walkSchema(t.Elem(), path+"{}", stack, out)
		return
	case reflect.Struct:
		if t == reflect.TypeOf(Duration(0)) {
			break
		}
		if slicesContains(stack, t) {
			return
		}
		stack = append(stack[:len(stack):len(stack)], t)
		for i := range t.NumField() {
			f := t.Field(i)
			key, inline, ok := yamlKey(f)
			if !ok {
				continue
			}
			if inline {
				walkSchema(f.Type, path, stack, out)
				continue
			}
			p := key
			if path != "" {
				p = path + "." + key
			}
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			switch ft.Kind() {
			case reflect.Struct:
				if ft != reflect.TypeOf(Duration(0)) {
					*out = append(*out, fmt.Sprintf("key %s block", p))
				} else {
					*out = append(*out, fmt.Sprintf("key %s duration", p))
				}
			case reflect.Slice, reflect.Map:
				// walkSchema adds the line.
			default:
				*out = append(*out, fmt.Sprintf("key %s %s", p, typeName(ft)))
			}
			if ft.Kind() == reflect.Struct && ft != reflect.TypeOf(Duration(0)) || ft.Kind() == reflect.Slice || ft.Kind() == reflect.Map {
				walkSchema(ft, p, stack, out)
			}
		}
		return
	}
}

func pathOrRoot(p string) string {
	if p == "" {
		return "(root)"
	}
	return p
}

func slicesContains(s []reflect.Type, t reflect.Type) bool {
	for _, x := range s {
		if x == t {
			return true
		}
	}
	return false
}

// walkDefaults records the non-zero value of each scalar after Parse.
// Values set by the sample file itself (names, paths) are in the sample, so
// a change to a sample shows up here too; keep the samples small.
func walkDefaults(v reflect.Value, path, prefix string, out *[]string) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(Duration(0)) {
			break
		}
		t := v.Type()
		for i := range t.NumField() {
			key, inline, ok := yamlKey(t.Field(i))
			if !ok {
				continue
			}
			p := path
			if !inline {
				p = key
				if path != "" {
					p = path + "." + key
				}
			}
			walkDefaults(v.Field(i), p, prefix, out)
		}
		return
	case reflect.Slice:
		for i := range v.Len() {
			walkDefaults(v.Index(i), fmt.Sprintf("%s[%d]", path, i), prefix, out)
		}
		return
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		for _, k := range keys {
			walkDefaults(v.MapIndex(k), fmt.Sprintf("%s{%v}", path, k), prefix, out)
		}
		return
	}
	if v.IsZero() {
		return
	}
	// What the sample files themselves say is not a default.
	for _, own := range []string{"].name", "].format", "].type", "].upstream.url", "storage.blob.fs.path"} {
		if strings.HasSuffix(path, own) {
			return
		}
	}
	var s string
	if d, ok := v.Interface().(Duration); ok {
		s = d.String()
	} else {
		s = fmt.Sprintf("%v", v.Interface())
	}
	*out = append(*out, fmt.Sprintf("%s%s = %s", prefix, path, s))
}
