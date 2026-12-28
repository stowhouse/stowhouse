package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

func TestPostgresQueries(t *testing.T) {
	testDSN(t)
	for name, fn := range QueryConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

// Constructors of conditions, as internal/query's parser makes them.
func qText(field string, op QueryOp, vs ...string) QueryExpr {
	e := QueryExpr{Kind: QueryCompare, Field: field, Op: op}
	e.Field, e.Key, _ = strings.Cut(field, ".")
	for _, v := range vs {
		e.Values = append(e.Values, QueryValue{Text: v})
	}
	return e
}

func qInt(field string, op QueryOp, vs ...int64) QueryExpr {
	e := QueryExpr{Kind: QueryCompare, Field: field, Op: op}
	for _, v := range vs {
		e.Values = append(e.Values, QueryValue{Int: v})
	}
	return e
}

func qTime(field string, op QueryOp, at time.Time) QueryExpr {
	return QueryExpr{Kind: QueryCompare, Field: field, Op: op, Values: []QueryValue{{Time: at}}}
}

func qAnd(es ...QueryExpr) QueryExpr { return QueryExpr{Kind: QueryAnd, Args: es} }
func qOr(es ...QueryExpr) QueryExpr  { return QueryExpr{Kind: QueryOr, Args: es} }
func qNot(e QueryExpr) QueryExpr     { return QueryExpr{Kind: QueryNot, Args: []QueryExpr{e}} }
func qIn(scope string, e QueryExpr) QueryExpr {
	return QueryExpr{Kind: QueryScope, Scope: scope, Args: []QueryExpr{e}}
}

// queryRepos are the repositories of the world a caller reads, all whole
// but those named in part.
func queryRepos(part ...string) []QueryRepo {
	out := []QueryRepo{
		{SBOMRepo: SBOMRepo{Name: "gen", Ecosystem: "generic", Content: SBOMContentHosted}},
		{SBOMRepo: SBOMRepo{Name: "npm", Ecosystem: "npm", Content: SBOMContentHosted}},
		{SBOMRepo: SBOMRepo{Name: "npm-up", Ecosystem: "npm", Content: SBOMContentCached}},
	}
	for i := range out {
		out[i].Whole = !slices.Contains(part, out[i].Name)
	}
	return out
}

// queryWorld fills s: two hosted repositories and a proxy a caller reads,
// one it does not ("secret"), and builds of each.
func queryWorld(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	w := assetWorld{t, s}
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	retPublish(t, s, "npm", "web", "1.1.0", t0.Add(time.Hour), nil)
	retPublish(t, s, "npm", "lib", "2.0.0", t0.Add(2*time.Hour), nil)
	retPublish(t, s, "secret", "hidden", "9.9.9", t0, nil)
	putGeneric(t, s, "dist/app.zip", "zip")
	putGeneric(t, s, "docs/read_me.txt", "a longer text")
	putGeneric(t, s, "docs/100%.txt", "percent")
	pad := w.cache("npm-up", "npm:left-pad@1.0.0", "left-pad-1.0.0.tgz", "pad", t0.Add(3*time.Hour))
	for _, p := range []struct{ repo, name, version, k, v string }{
		{"npm", "lib", "2.0.0", "team", "core"}, {"npm", "web", "1.1.0", "env", "prod"}, {"npm", "web", "1.1.0", "team", "web"},
		{"gen", "docs/read_me.txt", "", "kind", "doc"}, {"secret", "hidden", "9.9.9", "team", "core"},
	} {
		if _, err := s.ChangeHostedProperties(ctx, p.repo, p.name, p.version, PropertyChange{Set: Properties{p.k: p.v}}); err != nil {
			t.Fatal(err)
		}
	}
	mustTouch(t, s, 1, AccessTouch{Repo: "npm", Name: "web", Version: "1.0.0", At: t0.Add(5 * time.Hour), Downloads: 5, DownloadedAt: t0.Add(5 * time.Hour)})
	log4j := BuildDependency{Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Scope: "compile"}
	padDep := BuildDependency{Repo: "npm-up", Name: "left-pad", Version: "1.0.0", Digest: pad.Digest, Scope: "prod", Module: "ui"}
	b1 := newBuild("web", "1", npmArtifact("npm", "web", "1.0.0"))
	b1.BuildDetails = BuildDetails{FinishedAt: t0.Add(90 * time.Second), Branch: "main", VCSURL: "https://git.example/web", AgentName: "jenkins", AgentVersion: "2.4",
		Environment: map[string]string{"CI": "true"}, Dependencies: []BuildDependency{log4j, padDep}}
	b1.CreatedAt = t0.Add(time.Hour)
	putBuild(t, s, b1)
	a2 := npmArtifact("npm", "web", "1.1.0")
	a2.Module = "ui"
	b2 := newBuild("web", "2", a2, genArtifact("dist/app.zip"))
	b2.StartedAt, b2.Revision = time.Time{}, "def"
	b2.BuildDetails = BuildDetails{Branch: "release", Dependencies: []BuildDependency{padDep}}
	b2.CreatedAt = t0.Add(2 * time.Hour)
	putBuild(t, s, b2)
	b3 := newBuild("hidden", "1", npmArtifact("secret", "hidden", "9.9.9"))
	b3.BuildDetails = BuildDetails{Dependencies: []BuildDependency{log4j, padDep, {Repo: "secret", Name: "inner", Version: "1"}}}
	b3.CreatedAt = t0.Add(3 * time.Hour)
	putBuild(t, s, b3)
}

func queryLines(as []QueryArtifact) []string {
	out := []string{}
	for _, a := range as {
		out = append(out, a.Repo+"/"+a.Path)
	}
	return out
}

const (
	qWeb10 = "npm/web/-/web-1.0.0.tgz"
	qWeb11 = "npm/web/-/web-1.1.0.tgz"
	qLib   = "npm/lib/-/lib-2.0.0.tgz"
	qZip   = "gen/dist/app.zip"
	qRead  = "gen/docs/read_me.txt"
	qPct   = "gen/docs/100%.txt"
	qPad   = "npm-up/left-pad-1.0.0.tgz"
)

func testQueryArtifacts(t *testing.T, s Store) {
	ctx := context.Background()
	queryWorld(t, s)
	padDigest := blob.Sum([]byte("pad")).Hex()
	for _, tc := range []struct {
		name  string
		where *QueryExpr
		part  []string
		want  []string
	}{
		{name: "everything, never another repository's", want: []string{qZip, qPct, qRead, qLib, qWeb10, qWeb11, qPad}},
		{name: "repository", where: new(qText("repository", QueryEq, "npm")), want: []string{qLib, qWeb10, qWeb11}},
		{name: "a repository not asked for", where: new(qText("repository", QueryEq, "secret")), want: []string{}},
		{name: "in", where: new(qText("package", QueryIn, "lib", "left-pad", "nothing")), want: []string{qLib, qPad}},
		{name: "format and type", where: new(qAnd(qText("format", QueryEq, "npm"), qText("type", QueryEq, "proxy"))), want: []string{qPad}},
		{name: "type hosted", where: new(qAnd(qText("type", QueryNe, "proxy"), qText("format", QueryEq, "generic"))), want: []string{qZip, qPct, qRead}},
		{name: "version range by bytes", where: new(qText("version", QueryGe, "1.1.0")), want: []string{qLib, qWeb11}},
		{name: "no version", where: new(qNot(qText("version", QueryExists))), want: []string{qZip, qPct, qRead}},
		{name: "!= skips what has no value", where: new(qText("version", QueryNe, "1.0.0")), want: []string{qLib, qWeb11}},
		{name: "not = keeps it", where: new(qAnd(qNot(qText("version", QueryEq, "1.0.0")), qText("type", QueryEq, "hosted"))), want: []string{qZip, qPct, qRead, qLib, qWeb11}},
		{name: "size", where: new(qAnd(qInt("size", QueryGt, 3), qInt("size", QueryLe, 13))), want: []string{qPct, qRead, qLib, qWeb10, qWeb11}},
		{name: "size in", where: new(qInt("size", QueryIn, 3, 7)), want: []string{qZip, qPct, qPad}},
		{name: "sha256", where: new(qText("sha256", QueryEq, padDigest)), want: []string{qPad}},
		{name: "sha256 in", where: new(qText("sha256", QueryIn, padDigest, blob.Sum([]byte("zip")).Hex())), want: []string{qZip, qPad}},
		{name: "published", where: new(qAnd(qTime("published", QueryGt, t0), qTime("published", QueryLt, t0.Add(3*time.Hour)))), want: []string{qLib, qWeb11}},
		{name: "publisher", where: new(qText("publisher", QueryEq, "ci")), want: []string{qZip, qPct, qRead, qLib, qWeb10, qWeb11}},
		{name: "no publisher", where: new(qNot(qText("publisher", QueryExists))), want: []string{qPad}},
		{name: "downloads", where: new(qInt("downloads", QueryGe, 5)), want: []string{qWeb10}},
		{name: "never downloaded", where: new(qAnd(qInt("downloads", QueryEq, 0), qNot(qText("last_download", QueryExists)), qText("repository", QueryEq, "npm"))), want: []string{qLib, qWeb11}},
		{name: "last download", where: new(qTime("last_download", QueryGt, t0)), want: []string{qWeb10}},
		{name: "property", where: new(qText("properties.team", QueryEq, "core")), want: []string{qLib}},
		{name: "property of a file", where: new(qText("properties.kind", QueryEq, "doc")), want: []string{qRead}},
		{name: "property exists", where: new(qText("properties.team", QueryExists)), want: []string{qLib, qWeb11}},
		{name: "property match", where: new(qText("properties.team", QueryMatch, "c?r*")), want: []string{qLib}},
		{name: "property not", where: new(qAnd(qNot(qText("properties.team", QueryEq, "core")), qText("repository", QueryEq, "npm"))), want: []string{qWeb10, qWeb11}},
		{name: "two properties", where: new(qAnd(qText("properties.team", QueryEq, "web"), qText("properties.env", QueryEq, "prod"))), want: []string{qWeb11}},
		{name: "glob", where: new(qText("path", QueryMatch, "docs/*")), want: []string{qPct, qRead}},
		{name: "glob takes % and _ as they are", where: new(qText("path", QueryMatch, "docs/100%*")), want: []string{qPct}},
		{name: "glob one character", where: new(qText("path", QueryMatch, "docs/read?me.txt")), want: []string{qRead}},
		{name: "glob underscore is no wildcard", where: new(qText("path", QueryMatch, "docs/1_0%.txt")), want: []string{}},
		{name: "glob escaped star", where: new(qText("path", QueryMatch, `docs/\*`)), want: []string{}},
		{name: "not glob", where: new(qAnd(qText("path", QueryNotMatch, "*.txt"), qText("repository", QueryEq, "gen"))), want: []string{qZip}},
		{name: "or", where: new(qOr(qText("package", QueryEq, "lib"), qInt("size", QueryEq, 3))), want: []string{qZip, qLib, qPad}},
		{name: "recorded by a build", where: new(qIn("build", qText("name", QueryEq, "web"))), want: []string{qZip, qWeb10, qWeb11}},
		{name: "one build's name and number", where: new(qIn("build", qAnd(qText("name", QueryEq, "web"), qText("number", QueryEq, "2")))), want: []string{qZip, qWeb11}},
		{name: "by branch", where: new(qIn("build", qText("branch", QueryEq, "main"))), want: []string{qWeb10}},
		{name: "in no build", where: new(qAnd(qNot(qIn("build", qText("name", QueryExists))), qText("type", QueryEq, "hosted"))), want: []string{qPct, qRead, qLib}},
		{name: "in no build lately", where: new(qAnd(qNot(qIn("build", qTime("recorded", QueryGt, t0.Add(90*time.Minute)))), qText("repository", QueryEq, "npm"))), want: []string{qLib, qWeb10}},
		{name: "used by a build", where: new(qIn("used_by", qText("name", QueryEq, "web"))), want: []string{qPad}},
		{name: "used by a build the caller does not see", where: new(qIn("used_by", qText("name", QueryEq, "hidden"))), want: []string{}},
		{name: "used by, when the build's repository is read in part", where: new(qIn("used_by", qText("name", QueryExists))), part: []string{"npm", "gen"}, want: []string{}},
		{name: "recorded by, in a repository read in part", where: new(qIn("build", qText("number", QueryEq, "1"))), part: []string{"npm"}, want: []string{qWeb10}},
	} {
		q := Query{Entity: QueryArtifacts, Where: tc.where, Repos: queryRepos(tc.part...)}
		got, err := s.QueryArtifacts(ctx, q)
		if err != nil || !slices.Equal(queryLines(got), tc.want) {
			t.Errorf("%s:\n got %v, %v\nwant %v", tc.name, queryLines(got), err, tc.want)
		}
	}

	got, err := s.QueryArtifacts(ctx, Query{Entity: QueryArtifacts, Where: new(qText("package", QueryEq, "web")), Repos: queryRepos(), WithBuilds: true, Sort: "downloads", Desc: true})
	if err != nil || len(got) != 2 {
		t.Fatalf("web = %+v, %v", got, err)
	}
	a := got[0]
	if a.Repo != "npm" || a.Ecosystem != "npm" || a.Content != SBOMContentHosted || a.Name != "web" || a.Version != "1.0.0" || a.Size != 11 ||
		a.Digest != blob.Sum([]byte("npmweb1.0.0")) || !a.CreatedAt.Equal(us(t0)) || a.CreatedBy != "ci" || a.Downloads != 5 ||
		!a.LastDownload.Equal(us(t0.Add(5*time.Hour))) || a.Properties != nil || !slices.Equal(a.Builds, []QueryBuildRef{{"web", "1"}}) {
		t.Errorf("web 1.0.0 = %+v", a)
	}
	if b := got[1]; b.Properties["env"] != "prod" || b.Downloads != 0 || !b.LastDownload.IsZero() || !slices.Equal(b.Builds, []QueryBuildRef{{"web", "2"}}) {
		t.Errorf("web 1.1.0 = %+v", b)
	}
	// With no repositories nothing is found: a caller that failed to
	// compute them fails closed.
	if got, err := s.QueryArtifacts(ctx, Query{Entity: QueryArtifacts}); err != nil || len(got) != 0 {
		t.Errorf("without repositories = %v, %v", queryLines(got), err)
	}
}

func buildLines(bs []Build) []string {
	out := []string{}
	for _, b := range bs {
		out = append(out, b.Name+"#"+b.Number)
	}
	return out
}

func testQueryBuilds(t *testing.T, s Store) {
	ctx := context.Background()
	queryWorld(t, s)
	log4j := qAnd(qText("package", QueryEq, "org.apache.logging.log4j:log4j-core"), qText("version", QueryEq, "2.14.1"))
	for _, tc := range []struct {
		name  string
		where *QueryExpr
		part  []string
		want  []string
	}{
		{name: "everything the caller sees, the latest first", want: []string{"web#2", "web#1"}},
		{name: "name and number", where: new(qAnd(qText("name", QueryEq, "web"), qText("number", QueryEq, "1"))), want: []string{"web#1"}},
		{name: "a build of another repository", where: new(qText("name", QueryEq, "hidden")), want: []string{}},
		{name: "which builds used log4j", where: new(qIn("dependency", log4j)), want: []string{"web#1"}},
		{name: "a dependency of a repository the caller does not read", where: new(qIn("dependency", qText("package", QueryEq, "inner"))), want: []string{}},
		{name: "dependency by digest and scope", where: new(qIn("dependency", qAnd(qText("sha256", QueryEq, blob.Sum([]byte("pad")).Hex()), qText("scope", QueryEq, "prod")))), want: []string{"web#2", "web#1"}},
		{name: "dependency without a digest", where: new(qIn("dependency", qNot(qText("sha256", QueryExists)))), want: []string{"web#1"}},
		{name: "dependency of a module", where: new(qIn("dependency", qAnd(qText("module", QueryEq, "ui"), qText("repository", QueryEq, "npm-up")))), want: []string{"web#2", "web#1"}},
		{name: "artifact", where: new(qIn("artifact", qAnd(qText("repository", QueryEq, "gen"), qText("package", QueryMatch, "dist/*")))), want: []string{"web#2"}},
		{name: "artifact of a module", where: new(qIn("artifact", qText("module", QueryEq, "ui"))), want: []string{"web#2"}},
		{name: "an artifact the caller does not read", where: new(qIn("artifact", qText("repository", QueryEq, "secret"))), want: []string{}},
		{name: "no artifact in a repository", where: new(qNot(qIn("artifact", qText("repository", QueryEq, "gen")))), want: []string{"web#1"}},
		{name: "branch", where: new(qText("branch", QueryIn, "main", "trunk")), want: []string{"web#1"}},
		{name: "no finish", where: new(qNot(qText("finished", QueryExists))), want: []string{"web#2"}},
		{name: "duration", where: new(qInt("duration", QueryGe, 90)), want: []string{"web#1"}},
		{name: "duration over", where: new(qInt("duration", QueryGt, 90)), want: []string{}},
		{name: "started", where: new(qTime("started", QueryLe, t0)), want: []string{"web#1"}},
		{name: "recorded", where: new(qTime("recorded", QueryGt, t0.Add(time.Hour))), want: []string{"web#2"}},
		{name: "revision", where: new(qText("revision", QueryNe, "abc")), want: []string{"web#2"}},
		{name: "agent", where: new(qAnd(qText("agent", QueryEq, "jenkins"), qText("agent_version", QueryMatch, "2.*"), qText("vcs_url", QueryMatch, "https://git.example/*"))), want: []string{"web#1"}},
		{name: "url", where: new(qText("url", QueryEq, "https://ci.example/1")), want: []string{"web#2", "web#1"}},
		{name: "environment", where: new(qText("env.CI", QueryEq, "true")), want: []string{"web#1"}},
		{name: "no environment", where: new(qNot(qText("env.CI", QueryExists))), want: []string{"web#2"}},
		{name: "a build seen through a repository read in part is not found", part: []string{"npm"}, want: []string{"web#2"}},
		{name: "nor matched by what is in it", where: new(qIn("artifact", qText("package", QueryEq, "web"))), part: []string{"npm"}, want: []string{}},
		{name: "nothing read whole", part: []string{"npm", "gen", "npm-up"}, want: []string{}},
	} {
		got, err := s.QueryBuilds(ctx, Query{Entity: QueryBuilds, Where: tc.where, Repos: queryRepos(tc.part...), Desc: true})
		if err != nil || !slices.Equal(buildLines(got), tc.want) {
			t.Errorf("%s:\n got %v, %v\nwant %v", tc.name, buildLines(got), err, tc.want)
		}
	}
	got, err := s.QueryBuilds(ctx, Query{Entity: QueryBuilds, Where: new(qText("number", QueryEq, "1")), Repos: queryRepos()})
	if err != nil || len(got) != 1 {
		t.Fatalf("web 1 = %+v, %v", got, err)
	}
	b := got[0]
	if b.Name != "web" || b.Branch != "main" || b.AgentName != "jenkins" || b.Environment["CI"] != "true" || !b.FinishedAt.Equal(us(t0.Add(90*time.Second))) ||
		len(b.Dependencies) != 0 || len(b.Artifacts) != 1 || b.Artifacts[0].Name != "web" || len(b.Artifacts[0].Files) != 0 {
		t.Errorf("web 1 = %+v", b)
	}
	for _, sort := range []string{"name", "started", "recorded"} {
		got, err := s.QueryBuilds(ctx, Query{Entity: QueryBuilds, Repos: queryRepos(), Sort: sort})
		// web 2 never started, which sorts first.
		want := map[string][]string{"name": {"web#1", "web#2"}, "started": {"web#2", "web#1"}, "recorded": {"web#1", "web#2"}}[sort]
		if err != nil || !slices.Equal(buildLines(got), want) {
			t.Errorf("by %s = %v, %v; want %v", sort, buildLines(got), err, want)
		}
	}
}

// testQueryPages reads every order in pages of every size, forwards and
// backwards, while files come and go: a page never repeats a record nor
// skips one that was there throughout.
func testQueryPages(t *testing.T, s Store) {
	ctx := context.Background()
	queryWorld(t, s)
	for i := range 7 {
		putGeneric(t, s, fmt.Sprintf("pages/%d.bin", i), strings.Repeat("x", i%3))
	}
	for _, sort := range []string{"", "repository", "package", "version", "path", "size", "published", "downloads", "last_download"} {
		for _, desc := range []bool{false, true} {
			q := Query{Entity: QueryArtifacts, Repos: queryRepos(), Sort: sort, Desc: desc, Limit: MaxQueryLimit}
			all, err := s.QueryArtifacts(ctx, q)
			if err != nil || len(all) != 14 {
				t.Fatalf("by %q: %d, %v", sort, len(all), err)
			}
			for _, size := range []int{1, 3, 14} {
				var paged []string
				q.Limit, q.After = size, nil
				for {
					page, err := s.QueryArtifacts(ctx, q)
					if err != nil || len(page) > size {
						t.Fatalf("by %q, pages of %d: %d, %v", sort, size, len(page), err)
					}
					paged = append(paged, queryLines(page)...)
					if len(page) < size {
						break
					}
					c := page[len(page)-1].Cursor(q.DefaultSort())
					q.After = &c
				}
				if !slices.Equal(paged, queryLines(all)) {
					t.Errorf("by %q desc %v, pages of %d:\n got %v\nwant %v", sort, desc, size, paged, queryLines(all))
				}
			}
		}
	}

	// A file deleted and one published between two pages.
	q := Query{Entity: QueryArtifacts, Repos: queryRepos(), Where: new(qText("path", QueryMatch, "pages/*")), Sort: "path", Limit: 3}
	first, err := s.QueryArtifacts(ctx, q)
	if err != nil || !slices.Equal(queryLines(first), []string{"gen/pages/0.bin", "gen/pages/1.bin", "gen/pages/2.bin"}) {
		t.Fatalf("first page = %v, %v", queryLines(first), err)
	}
	if _, err := s.DeleteHostedFile(ctx, "gen", "pages/1.bin"); err != nil {
		t.Fatal(err)
	}
	putGeneric(t, s, "pages/00.bin", "early")
	putGeneric(t, s, "pages/35.bin", "between")
	c := first[2].Cursor("path")
	q.After, q.Limit = &c, 10
	rest, err := s.QueryArtifacts(ctx, q)
	if want := []string{"gen/pages/3.bin", "gen/pages/35.bin", "gen/pages/4.bin", "gen/pages/5.bin", "gen/pages/6.bin"}; err != nil || !slices.Equal(queryLines(rest), want) {
		t.Errorf("the rest = %v, %v; want %v", queryLines(rest), err, want)
	}

	// Builds, by the order they were recorded in.
	bq := Query{Entity: QueryBuilds, Repos: queryRepos(), Limit: 1, Desc: true}
	var names []string
	for range 5 {
		page, err := s.QueryBuilds(ctx, bq)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, buildLines(page)...)
		if len(page) == 0 {
			break
		}
		c := QueryCursorOfBuild(page[0], bq.DefaultSort())
		bq.After = &c
	}
	if !slices.Equal(names, []string{"web#2", "web#1"}) {
		t.Errorf("builds in pages = %v", names)
	}
}

// testQueryHostile compares with text that would end a statement if it were
// ever part of one, and finds only what has exactly that text.
func testQueryHostile(t *testing.T, s Store) {
	ctx := context.Background()
	queryWorld(t, s)
	hostile := []string{
		`'; DROP TABLE hosted_files; --`, `" OR ""="`, `x' OR '1'='1`, `\`, `\\`, `%`, `_`, `$1`, `$$`, `{"team":"core"}`, `*`, `?`,
		`') UNION SELECT repo, 'x', 'x', name, version, path, digest, size, created_at, created_by, 0, NULL, NULL FROM hosted_files --`,
		"line\nbreak", `é\'`, `NULL`, `1; SELECT pg_sleep(10)`,
	}
	putGeneric(t, s, `odd/'; DROP TABLE hosted_files; --`, "odd")
	if _, err := s.ChangeHostedProperties(ctx, "gen", `odd/'; DROP TABLE hosted_files; --`, "", PropertyChange{Set: Properties{"note": `x' OR '1'='1`}}); err != nil {
		t.Fatal(err)
	}
	count := func(e QueryExpr) int {
		t.Helper()
		got, err := s.QueryArtifacts(ctx, Query{Entity: QueryArtifacts, Where: &e, Repos: queryRepos()})
		if err != nil {
			t.Fatalf("%+v: %v", e, err)
		}
		return len(got)
	}
	for _, h := range hostile {
		for _, field := range []string{"repository", "format", "type", "package", "version", "path", "publisher", "properties.note"} {
			want := 0
			switch {
			case field == "path" || field == "package":
				if h == `'; DROP TABLE hosted_files; --` {
					want = 0 // The file is at odd/...
				}
			case field == "properties.note" && h == `x' OR '1'='1`:
				want = 1
			}
			if got := count(qText(field, QueryEq, h)); got != want {
				t.Errorf("%s = %q found %d, want %d", field, h, got, want)
			}
			if got := count(qText(field, QueryIn, h, h)); got != want {
				t.Errorf("%s in (%q) found %d, want %d", field, h, got, want)
			}
		}
		for _, scope := range []string{"build", "used_by"} {
			if got := count(qIn(scope, qText("name", QueryEq, h))); got != 0 {
				t.Errorf("%s(name = %q) found %d", scope, h, got)
			}
		}
		bs, err := s.QueryBuilds(ctx, Query{Entity: QueryBuilds, Repos: queryRepos(), Where: new(qOr(qText("env.CI", QueryEq, h), qText("name", QueryMatch, h),
			qIn("dependency", qText("package", QueryEq, h)), qIn("artifact", qText("package", QueryEq, h))))})
		if wantAll := h == `*`; err != nil || (len(bs) != 0) != wantAll {
			t.Errorf("builds by %q = %v, %v", h, buildLines(bs), err)
		}
	}
	if got := count(qText("path", QueryEq, `odd/'; DROP TABLE hosted_files; --`)); got != 1 {
		t.Errorf("the file with the hostile name was found %d times", got)
	}
	if got := count(qText("path", QueryMatch, `odd/'; DROP TABLE*`)); got != 1 {
		t.Errorf("the file with the hostile name matched %d times", got)
	}
	// The tables are all there still.
	if got, err := s.QueryArtifacts(ctx, Query{Entity: QueryArtifacts, Repos: queryRepos()}); err != nil || len(got) != 8 {
		t.Errorf("afterwards: %d files, %v", len(got), err)
	}
	// A cursor is compared with, too.
	c := QueryCursor{Value: QueryValue{Text: `'; DROP TABLE builds; --`}, Repo: `'`, Name: `"`, Version: `\`, Path: `%`}
	if _, err := s.QueryArtifacts(ctx, Query{Entity: QueryArtifacts, Repos: queryRepos(), After: &c}); err != nil {
		t.Errorf("a hostile cursor: %v", err)
	}
	// And the name of a repository.
	repos := append(queryRepos(), QueryRepo{SBOMRepo: SBOMRepo{Name: `x'); DROP TABLE builds; --`, Ecosystem: `'`, Content: SBOMContentHosted}, Whole: true})
	if got, err := s.QueryBuilds(ctx, Query{Entity: QueryBuilds, Repos: repos}); err != nil || len(got) != 2 {
		t.Errorf("a hostile repository name: %v, %v", buildLines(got), err)
	}
}

// testQueryRefused gives stores trees no parser makes: a store checks what
// it is given, whoever made it.
func testQueryRefused(t *testing.T, s Store) {
	ctx := context.Background()
	deep := qText("package", QueryEq, "x")
	for range MaxQueryDepth {
		deep = qNot(deep)
	}
	var wide []QueryExpr
	for range MaxQueryNodes {
		wide = append(wide, qText("package", QueryEq, "x"))
	}
	many := make([]string, MaxQueryValues+1)
	for i := range many {
		many[i] = "v"
	}
	refused := map[string]Query{
		"entity":               {Entity: "users"},
		"entity injected":      {Entity: `artifacts; DROP TABLE builds`},
		"limit":                {Entity: QueryArtifacts, Limit: MaxQueryLimit + 1},
		"sort unknown":         {Entity: QueryArtifacts, Sort: `size; DROP TABLE builds`},
		"sort not sortable":    {Entity: QueryArtifacts, Sort: "sha256"},
		"sort of the other":    {Entity: QueryBuilds, Sort: "size"},
		"field unknown":        {Entity: QueryArtifacts, Where: new(qText(`size) OR (1=1`, QueryEq, "x"))},
		"field of a table":     {Entity: QueryArtifacts, Where: new(qText(`x.created_by`, QueryEq, "x"))},
		"field of the other":   {Entity: QueryArtifacts, Where: new(qText("branch", QueryEq, "x"))},
		"field of a relation":  {Entity: QueryBuilds, Where: new(qText("module", QueryEq, "x"))},
		"operator unknown":     {Entity: QueryArtifacts, Where: new(qText("package", `= 'x' OR 1=1 --`, "x"))},
		"operator ilike":       {Entity: QueryArtifacts, Where: new(qText("package", "ILIKE", "x"))},
		"operator of the type": {Entity: QueryArtifacts, Where: new(qInt("size", QueryMatch, 1))},
		"digest order":         {Entity: QueryArtifacts, Where: new(qText("sha256", QueryLt, strings.Repeat("a", 64)))},
		"digest value":         {Entity: QueryArtifacts, Where: new(qText("sha256", QueryEq, `' OR 1=1`))},
		"digest uppercase":     {Entity: QueryArtifacts, Where: new(qText("sha256", QueryEq, strings.Repeat("A", 64)))},
		"key hostile":          {Entity: QueryArtifacts, Where: new(qText(`properties.a' OR '1'='1`, QueryEq, "x"))},
		"key missing":          {Entity: QueryArtifacts, Where: new(qText("properties", QueryEq, "x"))},
		"key of a plain field": {Entity: QueryArtifacts, Where: new(qText("package.name", QueryEq, "x"))},
		"env key with NUL":     {Entity: QueryBuilds, Where: new(qText("env.A\x00B", QueryEq, "x"))},
		"value empty":          {Entity: QueryArtifacts, Where: new(qText("package", QueryEq, ""))},
		"value with NUL":       {Entity: QueryArtifacts, Where: new(qText("package", QueryEq, "a\x00b"))},
		"value not UTF-8":      {Entity: QueryArtifacts, Where: new(qText("package", QueryEq, "a\xffb"))},
		"value too long":       {Entity: QueryArtifacts, Where: new(qText("package", QueryEq, strings.Repeat("a", MaxQueryValueBytes+1)))},
		"no value":             {Entity: QueryArtifacts, Where: new(qText("package", QueryEq))},
		"two values":           {Entity: QueryArtifacts, Where: new(qText("package", QueryEq, "a", "b"))},
		"exists with a value":  {Entity: QueryArtifacts, Where: new(qText("package", QueryExists, "a"))},
		"in without values":    {Entity: QueryArtifacts, Where: new(qText("package", QueryIn))},
		"in with too many":     {Entity: QueryArtifacts, Where: new(qText("package", QueryIn, many...))},
		"time zero":            {Entity: QueryArtifacts, Where: new(qTime("published", QueryLt, time.Time{}))},
		"time out of range":    {Entity: QueryArtifacts, Where: new(qTime("published", QueryLt, time.Date(12000, 1, 1, 0, 0, 0, 0, time.UTC)))},
		"relation unknown":     {Entity: QueryArtifacts, Where: new(qIn(`build) OR (1=1`, qText("name", QueryEq, "x")))},
		"relation of other":    {Entity: QueryArtifacts, Where: new(qIn("dependency", qText("package", QueryEq, "x")))},
		"relation in relation": {Entity: QueryArtifacts, Where: new(qIn("build", qIn("build", qText("name", QueryEq, "x"))))},
		"relation, two args":   {Entity: QueryBuilds, Where: &QueryExpr{Kind: QueryScope, Scope: "artifact", Args: []QueryExpr{qText("package", QueryEq, "x"), qText("package", QueryEq, "y")}}},
		"and of one":           {Entity: QueryArtifacts, Where: new(qAnd(qText("package", QueryEq, "x")))},
		"not of two":           {Entity: QueryArtifacts, Where: &QueryExpr{Kind: QueryNot, Args: []QueryExpr{qText("package", QueryEq, "x"), qText("package", QueryEq, "y")}}},
		"node unknown":         {Entity: QueryArtifacts, Where: &QueryExpr{Kind: 99}},
		"too deep":             {Entity: QueryArtifacts, Where: &deep},
		"too many":             {Entity: QueryArtifacts, Where: new(qOr(wide...))},
		"cursor with NUL":      {Entity: QueryArtifacts, After: &QueryCursor{Name: "a\x00"}},
		"cursor time":          {Entity: QueryArtifacts, Sort: "published", After: &QueryCursor{Value: QueryValue{Time: time.Date(-5, 1, 1, 0, 0, 0, 0, time.UTC)}}},
	}
	for name, q := range refused {
		q.Repos = queryRepos()
		var err error
		if q.Entity == QueryBuilds {
			_, err = s.QueryBuilds(ctx, q)
		} else {
			_, err = s.QueryArtifacts(ctx, q)
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	// An entity given to the other method.
	if _, err := s.QueryArtifacts(ctx, Query{Entity: QueryBuilds}); !errors.Is(err, ErrInvalid) {
		t.Errorf("builds asked of QueryArtifacts: %v", err)
	}
	if _, err := s.QueryBuilds(ctx, Query{Entity: QueryArtifacts}); !errors.Is(err, ErrInvalid) {
		t.Errorf("artifacts asked of QueryBuilds: %v", err)
	}
}

// TestPostgresQueryTimeout gives a query up when it runs too long, and
// leaves the connection usable.
func TestPostgresQueryTimeout(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	q := Query{Entity: QueryArtifacts, Repos: queryRepos()}
	pg.searchTimeout = 50 * time.Millisecond
	// A lock the query waits for stands in for a long scan.
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE hosted_files IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.QueryArtifacts(ctx, q); !errors.Is(err, ErrQueryTimeout) {
		t.Errorf("a query that waits = %v, want ErrQueryTimeout", err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE builds IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.QueryBuilds(ctx, Query{Entity: QueryBuilds, Repos: queryRepos()}); !errors.Is(err, ErrQueryTimeout) {
		t.Errorf("a build query that waits = %v, want ErrQueryTimeout", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Nothing holds the next one up, but a busy machine may take 50 ms.
	pg.searchTimeout = assetSearchTimeout
	if got, err := pg.QueryArtifacts(ctx, q); err != nil || len(got) != 0 {
		t.Errorf("the next query = %v, %v", got, err)
	}
}

// TestQuerySQLHoldsNoValue reads the statements themselves: whatever a
// query compares with is a parameter, and the text is the model's.
func TestQuerySQLHoldsNoValue(t *testing.T) {
	const canary = "CANARY_7f3a"
	where := qAnd(qText("package", QueryEq, canary), qText("path", QueryMatch, canary+"*"), qText("properties."+canary, QueryEq, canary),
		qText("properties."+canary, QueryNe, canary), qText("version", QueryIn, canary, canary),
		qIn("build", qText("name", QueryEq, canary)), qNot(qIn("used_by", qText("branch", QueryNotMatch, canary))))
	q := Query{Entity: QueryArtifacts, Where: &where, Repos: []QueryRepo{{SBOMRepo: SBOMRepo{Name: canary, Ecosystem: canary, Content: SBOMContentHosted}, Whole: true}},
		After: &QueryCursor{Value: QueryValue{Text: canary}, Repo: canary, Name: canary, Version: canary, Path: canary}}
	if err := q.Validate(); err != nil {
		t.Fatal(err)
	}
	sql, args := queryArtifactsSQL(q)
	if strings.Contains(sql, canary) {
		t.Errorf("the statement holds a value:\n%s", sql)
	}
	if n := strings.Count(fmt.Sprint(args...), canary); n < 10 {
		t.Errorf("the values are not all arguments: %d of them in %v", n, args)
	}
	bw := qAnd(qText("name", QueryEq, canary), qText("env."+canary, QueryEq, canary), qIn("dependency", qText("package", QueryEq, canary)),
		qIn("artifact", qText("module", QueryMatch, canary)))
	bq := Query{Entity: QueryBuilds, Where: &bw, Repos: q.Repos, Sort: "name", After: &QueryCursor{Value: QueryValue{Text: canary}}}
	if err := bq.Validate(); err != nil {
		t.Fatal(err)
	}
	if sql, _ := queryBuildsSQL(bq); strings.Contains(sql, canary) {
		t.Errorf("the statement holds a value:\n%s", sql)
	}
}

func TestQueryGlob(t *testing.T) {
	for _, tc := range []struct {
		pattern, s string
		want       bool
	}{
		{"", "", true}, {"", "a", false}, {"*", "", true}, {"*", "anything/at all", true}, {"a*", "abc", true}, {"a*", "bac", false},
		{"*c", "abc", true}, {"*c", "abcd", false}, {"a*c", "ac", true}, {"a*c", "a/b/c", true}, {"a?c", "abc", true}, {"a?c", "ac", false},
		{"a?c", "aéc", true}, {"?", "é", true}, {"??", "é", false}, {`a\*c`, "a*c", true}, {`a\*c`, "abc", false}, {`a\?c`, "a?c", true},
		{`a\\c`, `a\c`, true}, {`a\`, `a\`, true}, {"a%c", "a%c", true}, {"a%c", "abc", false}, {"a_c", "abc", false}, {"a_c", "a_c", true},
		{"*a*a*a*b", strings.Repeat("a", 200), false}, {"**", "x", true}, {"a**b", "ab", true}, {"*.tgz", "web-1.0.0.tgz", true},
	} {
		if got := QueryGlob(tc.pattern, tc.s); got != tc.want {
			t.Errorf("QueryGlob(%q, %q) = %v, want %v", tc.pattern, tc.s, got, tc.want)
		}
	}
	for pattern, want := range map[string]string{`a*b?c`: `a%b_c`, `50%_`: `50\%\_`, `a\*b`: `a*b`, `a\\b`: `a\\b`, `a\%`: `a\%`, `a\`: `a\\`} {
		if got := queryLike(pattern); got != want {
			t.Errorf("queryLike(%q) = %q, want %q", pattern, got, want)
		}
	}
}
