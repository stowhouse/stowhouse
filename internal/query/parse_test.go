package query

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func cmpText(field string, op meta.QueryOp, vs ...string) meta.QueryExpr {
	e := meta.QueryExpr{Kind: meta.QueryCompare, Op: op}
	e.Field, e.Key, _ = strings.Cut(field, ".")
	for _, v := range vs {
		e.Values = append(e.Values, meta.QueryValue{Text: v})
	}
	return e
}

func cmpInt(field string, op meta.QueryOp, n int64) meta.QueryExpr {
	return meta.QueryExpr{Kind: meta.QueryCompare, Field: field, Op: op, Values: []meta.QueryValue{{Int: n}}}
}

func cmpTime(field string, op meta.QueryOp, at time.Time) meta.QueryExpr {
	return meta.QueryExpr{Kind: meta.QueryCompare, Field: field, Op: op, Values: []meta.QueryValue{{Time: at}}}
}

func and(es ...meta.QueryExpr) meta.QueryExpr { return meta.QueryExpr{Kind: meta.QueryAnd, Args: es} }
func or(es ...meta.QueryExpr) meta.QueryExpr  { return meta.QueryExpr{Kind: meta.QueryOr, Args: es} }
func not(e meta.QueryExpr) meta.QueryExpr {
	return meta.QueryExpr{Kind: meta.QueryNot, Args: []meta.QueryExpr{e}}
}
func in(scope string, e meta.QueryExpr) meta.QueryExpr {
	return meta.QueryExpr{Kind: meta.QueryScope, Scope: scope, Args: []meta.QueryExpr{e}}
}

func TestParse(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		entity, text string
		want         meta.QueryExpr
	}{
		{"artifacts", `repository = "libs"`, cmpText("repository", meta.QueryEq, "libs")},
		{"artifacts", `repository = libs`, cmpText("repository", meta.QueryEq, "libs")},
		{"artifacts", `repository='libs'`, cmpText("repository", meta.QueryEq, "libs")},
		{"artifacts", `package != @acme/widget`, cmpText("package", meta.QueryNe, "@acme/widget")},
		{"artifacts", `version >= 1.0.0 and version < 2`, and(cmpText("version", meta.QueryGe, "1.0.0"), cmpText("version", meta.QueryLt, "2"))},
		{"artifacts", `path ~ "*.tgz" AND path !~ docs/*`, and(cmpText("path", meta.QueryMatch, "*.tgz"), cmpText("path", meta.QueryNotMatch, "docs/*"))},
		{"artifacts", `size > 10mb`, cmpInt("size", meta.QueryGt, 10<<20)},
		{"artifacts", `size <= 1024`, cmpInt("size", meta.QueryLe, 1024)},
		{"artifacts", `size = 2KB or size = 3gb or size = 5b`, or(cmpInt("size", meta.QueryEq, 2<<10), cmpInt("size", meta.QueryEq, 3<<30), cmpInt("size", meta.QueryEq, 5))},
		{"artifacts", `downloads = 0`, cmpInt("downloads", meta.QueryEq, 0)},
		{"artifacts", `published older than 30d`, cmpTime("published", meta.QueryLt, now.Add(-30*day))},
		{"artifacts", `last_download NEWER THAN 12h`, cmpTime("last_download", meta.QueryGt, now.Add(-12*time.Hour))},
		{"artifacts", `published older than 2w`, cmpTime("published", meta.QueryLt, now.Add(-14*day))},
		{"artifacts", `published < 2026-01-31`, cmpTime("published", meta.QueryLt, time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC))},
		{"artifacts", `published >= "2026-01-31T12:00:00+02:00"`, cmpTime("published", meta.QueryGe, time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC))},
		{"artifacts", `sha256 = SHA256:` + strings.Repeat("AB", 32), cmpText("sha256", meta.QueryEq, strings.Repeat("ab", 32))},
		{"artifacts", `properties.team = core`, cmpText("properties.team", meta.QueryEq, "core")},
		{"artifacts", `properties.build.id-2 exists`, cmpText("properties.build.id-2", meta.QueryExists)},
		{"artifacts", `format in (npm, "pypi" , 'go')`, cmpText("format", meta.QueryIn, "npm", "pypi", "go")},
		{"artifacts", `format not in (npm)`, not(cmpText("format", meta.QueryIn, "npm"))},
		{"artifacts", `not publisher exists`, not(cmpText("publisher", meta.QueryExists))},
		{"artifacts", `not not publisher exists`, not(not(cmpText("publisher", meta.QueryExists)))},
		{"artifacts", `a = 1`, meta.QueryExpr{}},
		{"artifacts", `package = a or package = b and size > 1`, or(cmpText("package", meta.QueryEq, "a"), and(cmpText("package", meta.QueryEq, "b"), cmpInt("size", meta.QueryGt, 1)))},
		{"artifacts", `(package = a or package = b) and size > 1`, and(or(cmpText("package", meta.QueryEq, "a"), cmpText("package", meta.QueryEq, "b")), cmpInt("size", meta.QueryGt, 1))},
		{"artifacts", `not (package = a and size > 1)`, not(and(cmpText("package", meta.QueryEq, "a"), cmpInt("size", meta.QueryGt, 1)))},
		{"artifacts", `package = a and (package = b and package = c)`, and(cmpText("package", meta.QueryEq, "a"), and(cmpText("package", meta.QueryEq, "b"), cmpText("package", meta.QueryEq, "c")))},
		{"artifacts", `build(name = web and number = 7)`, in("build", and(cmpText("name", meta.QueryEq, "web"), cmpText("number", meta.QueryEq, "7")))},
		{"artifacts", `not build(recorded newer than 90d)`, not(in("build", cmpTime("recorded", meta.QueryGt, now.Add(-90*day))))},
		{"artifacts", `used_by(branch = main)`, in("used_by", cmpText("branch", meta.QueryEq, "main"))},
		{"artifacts", `package = "say \"hi\" \\ there"`, cmpText("package", meta.QueryEq, `say "hi" \ there`)},
		{"artifacts", `path ~ "a\*b"`, cmpText("path", meta.QueryMatch, `a\*b`)},
		{"artifacts", `package = "and"`, cmpText("package", meta.QueryEq, "and")},
		{"artifacts", `package = "naïve/ß"`, cmpText("package", meta.QueryEq, "naïve/ß")},
		{"artifacts", "package\t=\na", cmpText("package", meta.QueryEq, "a")},
		{"builds", `dependency(package = "org.apache.logging.log4j:log4j-core" and version = 2.14.1)`,
			in("dependency", and(cmpText("package", meta.QueryEq, "org.apache.logging.log4j:log4j-core"), cmpText("version", meta.QueryEq, "2.14.1")))},
		{"builds", `env.CI = true and duration > 10m and artifact(repository = libs)`, and(cmpText("env.CI", meta.QueryEq, "true"), cmpInt("duration", meta.QueryGt, 600), in("artifact", cmpText("repository", meta.QueryEq, "libs")))},
		{"builds", `duration < 90`, cmpInt("duration", meta.QueryLt, 90)},
	} {
		got, err := Parse(tc.entity, tc.text, now)
		if tc.want.Kind == 0 {
			if err == nil {
				t.Errorf("Parse(%q) = %+v, want an error", tc.text, got)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(*got, tc.want) {
			t.Errorf("Parse(%q)\n got %+v, %v\nwant %+v", tc.text, got, err, tc.want)
			continue
		}
		again, err := Parse(tc.entity, Format(tc.entity, got), now)
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Errorf("Format(%q) = %q, which reads as %+v, %v", tc.text, Format(tc.entity, got), again, err)
		}
	}
	for _, text := range []string{"", "  ", "\n\t"} {
		if got, err := Parse("artifacts", text, now); got != nil || err != nil {
			t.Errorf("Parse(%q) = %+v, %v; want no condition", text, got, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	long := strings.Repeat("package = a or ", meta.MaxQueryNodes) + "package = a"
	deep := strings.Repeat("not ", meta.MaxQueryDepth) + "package = a"
	many := "package in (" + strings.Repeat("a, ", meta.MaxQueryValues) + "a)"
	for _, tc := range []struct {
		entity, text, want string
		invalid            bool
	}{
		{"artifacts", `package`, "after package comes", false},
		{"artifacts", `package =`, "compared with a value", false},
		{"artifacts", `= a`, "starts with a field", false},
		{"artifacts", `package = a package = b`, `join conditions with "and" or "or"`, false},
		{"artifacts", `package = a and`, "starts with a field", false},
		{"artifacts", `(package = a`, "is not closed", false},
		{"artifacts", `package = a)`, "unexpected", false},
		{"artifacts", `package = "a`, "does not end", false},
		{"artifacts", `package == a`, "compared with a value", false},
		{"artifacts", `package ! a`, `"!" is followed`, false},
		{"artifacts", `package = a; DROP TABLE builds`, "unexpected character", false},
		{"artifacts", `package = a -- x`, "join conditions", false},
		{"artifacts", `package LIKE a`, "after package comes", false},
		{"artifacts", `name = a`, `unknown field "name"`, false},
		{"artifacts", `x.created_by = a`, `unknown field "x"`, false},
		{"artifacts", `size) OR (1=1 = 3`, "after size comes", false},
		{"artifacts", `branch = main`, "unknown field", false},
		{"artifacts", `dependency(package = a)`, "have no relation", false},
		{"artifacts", `build(build(name = a))`, "have no relation", false},
		{"artifacts", `build(size > 1)`, `unknown field "size"`, false},
		{"artifacts", `sleep(1)`, "have no relation", false},
		{"artifacts", `size = big`, "whole number", false},
		{"artifacts", `size = "10"`, "whole number", false},
		{"artifacts", `size = -1`, "whole number", false},
		{"artifacts", `size = 99999999999999999999`, "whole number", false},
		{"artifacts", `size = 9999999999gb`, "whole number", false},
		{"artifacts", `downloads = 1kb`, "whole number", false},
		{"artifacts", `size ~ 1*`, "whole number", false},
		{"artifacts", `size ~ 1`, "does not take", true},
		{"artifacts", `sha256 = abc`, "SHA-256", true},
		{"artifacts", `sha256 < ` + strings.Repeat("a", 64), "does not take", true},
		{"artifacts", `published = yesterday`, "compared with a time", false},
		{"artifacts", `published older than soon`, "an age is", false},
		{"artifacts", `published older than 30`, "an age is", false},
		{"artifacts", `published older than 99999999999d`, "an age is", false},
		{"artifacts", `published older 30d`, `write "older than"`, false},
		{"artifacts", `size older than 30d`, "is not a time", false},
		{"artifacts", `published in (2026-01-01)`, "does not take", true},
		{"artifacts", `package = ""`, "empty text", false},
		{"artifacts", `package in ()`, "compared with a value", false},
		{"artifacts", `package in (a b)`, `divided by ","`, false},
		{"artifacts", `package in a`, "in parentheses", false},
		{"artifacts", many, "at most", false},
		{"artifacts", `properties = a`, "property key", true},
		{"artifacts", `properties.a=b = c`, "join conditions", false},
		{"artifacts", `properties.-x = c`, "property key", true},
		{"artifacts", `package.x = c`, "has no keys", true},
		{"artifacts", long, "more than", false},
		{"artifacts", deep, "nested more than", true},
		{"artifacts", strings.Repeat("(", 200) + "package = a" + strings.Repeat(")", 200), "nested more than", false},
		{"artifacts", strings.Repeat("a", MaxTextBytes+1), "at most", false},
		{"artifacts", "package = a\x00", "without NUL", false},
		{"artifacts", "package = \xff", "UTF-8", false},
		{"users", `name = a`, "unknown entity", true},
		{"builds", `size > 1`, "unknown field", false},
		{"builds", `env = a`, "needs a key", true},
		{"builds", `build(name = a)`, "have no relation", false},
	} {
		got, err := Parse(tc.entity, tc.text, now)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Parse(%.60q) = %+v, %v; want an error with %q", tc.text, got, err, tc.want)
			continue
		}
		if isInvalid := errors.Is(err, meta.ErrInvalid); isInvalid != tc.invalid || !isInvalid && !errors.Is(err, ErrSyntax) {
			t.Errorf("Parse(%.60q): %v is of the wrong kind", tc.text, err)
		}
	}
}

// FuzzParse: whatever the text, the parser returns, and what it accepts is
// a tree the store runs, which Format writes back as text of the same
// meaning.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		`repository = "libs" and size > 10mb and published older than 30d`,
		`properties.team in (core, web) and not build(name exists)`,
		`dependency(package = "left-pad" and version ~ "1.*")`,
		`not (a = 1 or b != 2) and c ~ "x\*" or used_by(branch = main)`,
		`sha256 = ` + strings.Repeat("ab", 32),
		`package = "\"" or package = '\\' or path !~ ?`,
		`'; DROP TABLE hosted_files; --`,
		`((((((((((package = a))))))))))`,
		`size = 1kb and duration < 3h and env.A_B = "x y"`,
		"package\x00= a", "\xff\xfe", `package in (a,,b)`, `published newer than 1w`,
	} {
		f.Add(seed, true)
		f.Add(seed, false)
	}
	f.Fuzz(func(t *testing.T, text string, artifacts bool) {
		entity := meta.QueryBuilds
		if artifacts {
			entity = meta.QueryArtifacts
		}
		e, err := Parse(entity, text, now)
		if err != nil {
			if !errors.Is(err, ErrSyntax) && !errors.Is(err, meta.ErrInvalid) {
				t.Fatalf("Parse(%q): an error of neither kind: %v", text, err)
			}
			return
		}
		if e == nil {
			return
		}
		if err := (meta.Query{Entity: entity, Where: e}).Validate(); err != nil {
			t.Fatalf("Parse(%q) made a tree the store refuses: %v", text, err)
		}
		written := Format(entity, e)
		again, err := Parse(entity, written, now)
		if err != nil || !reflect.DeepEqual(again, e) {
			t.Fatalf("Parse(%q) = %+v\nFormat = %q\nwhich reads as %+v, %v", text, e, written, again, err)
		}
	})
}
