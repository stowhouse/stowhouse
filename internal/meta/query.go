package meta

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// This file is the model of the query language (ADR 0145): what can be
// asked of which records, as a tree a store checks before it runs it. The
// text people write is parsed in internal/query; nothing here reads text
// as anything but a value to compare with.
//
// A store never builds SQL from a name in a tree: every field and operator
// is looked up in the tables below, which hold the only SQL there is, and
// every value travels as a parameter.

// The entities a query finds.
const (
	// QueryArtifacts are stored files: those of hosted repositories and
	// those proxies have cached. What is in the trash can is in neither.
	QueryArtifacts = "artifacts"
	// QueryBuilds are build records.
	QueryBuilds = "builds"
)

// QueryEntities lists every entity.
var QueryEntities = []string{QueryArtifacts, QueryBuilds}

// Bounds on one query.
const (
	// MaxQueryNodes is how many conditions and connectives a query has at
	// most, and MaxQueryDepth how deep they nest.
	MaxQueryNodes = 64
	MaxQueryDepth = 8
	// MaxQueryValues is how many values one "in" takes.
	MaxQueryValues = 100
	// MaxQueryValueBytes is the longest text compared with.
	MaxQueryValueBytes = 1024
	// DefaultQueryLimit and MaxQueryLimit bound a page.
	DefaultQueryLimit = 100
	MaxQueryLimit     = 1000
	// MaxQueryBuildRefs is how many builds an artifact is returned with.
	MaxQueryBuildRefs = 5
	// MaxQueryRepos is how many repositories one query reads.
	MaxQueryRepos = 10000
)

// ErrQueryTimeout is a query given up because it ran longer than the store
// lets one run.
var ErrQueryTimeout = errors.New("the query took too long")

// QueryType is the type of a field's values.
type QueryType uint8

// The types of fields.
const (
	// QueryText is compared by bytes; "" is no value.
	QueryText QueryType = iota + 1
	// QueryInt is a whole number.
	QueryInt
	// QueryTime is an instant, kept to the microsecond.
	QueryTime
	// QueryDigest is a SHA-256, written as 64 hexadecimal digits.
	QueryDigest
)

// QueryOp is a comparison.
type QueryOp string

// The comparisons. A field without a value fails every one of them but
// under a QueryNot.
const (
	QueryEq       QueryOp = "="
	QueryNe       QueryOp = "!="
	QueryLt       QueryOp = "<"
	QueryLe       QueryOp = "<="
	QueryGt       QueryOp = ">"
	QueryGe       QueryOp = ">="
	QueryMatch    QueryOp = "~"
	QueryNotMatch QueryOp = "!~"
	QueryIn       QueryOp = "in"
	QueryExists   QueryOp = "exists"
)

// queryOps are the comparisons each type takes.
var queryOps = map[QueryType][]QueryOp{
	QueryText:   {QueryEq, QueryNe, QueryLt, QueryLe, QueryGt, QueryGe, QueryMatch, QueryNotMatch, QueryIn, QueryExists},
	QueryInt:    {QueryEq, QueryNe, QueryLt, QueryLe, QueryGt, QueryGe, QueryIn, QueryExists},
	QueryTime:   {QueryEq, QueryNe, QueryLt, QueryLe, QueryGt, QueryGe, QueryExists},
	QueryDigest: {QueryEq, QueryNe, QueryIn, QueryExists},
}

// QueryKind is what a node of a query is.
type QueryKind uint8

// The kinds of nodes.
const (
	QueryAnd QueryKind = iota + 1
	QueryOr
	QueryNot
	// QueryScope holds for a record when its one argument holds for some
	// record related to it: a build that recorded an artifact, a
	// dependency of a build.
	QueryScope
	QueryCompare
)

// QueryValue is a value compared with, in the member its field's type
// names: Text for QueryText and, in lowercase hexadecimal, QueryDigest.
type QueryValue struct {
	Text string
	Int  int64
	Time time.Time
}

// QueryExpr is a node of a query.
type QueryExpr struct {
	Kind QueryKind
	// Args are what QueryAnd and QueryOr connect, two or more, and the one
	// thing QueryNot and QueryScope are about.
	Args []QueryExpr
	// Scope names the relation of a QueryScope.
	Scope string
	// Field is what a QueryCompare compares, Key the key of a field that
	// has many ("properties.team"), Op how, and Values with what: none for
	// QueryExists, one or more for QueryIn, else one.
	Field, Key string
	Op         QueryOp
	Values     []QueryValue
}

// QueryField is one field of a scope.
type QueryField struct {
	Name string
	Type QueryType
	// Keyed fields are asked by a key: "properties.<key>".
	Keyed bool
	// Sortable fields can order the answer.
	Sortable bool
	// Doc says what it is, for the listing of fields.
	Doc string
}

// queryScope is the fields of an entity or of a relation, and for an entity
// its relations: the name of each with the key of its queryScope.
type queryScope struct {
	fields []QueryField
	scopes map[string]string
}

const (
	queryScopeBuildRef   = "build reference"
	queryScopeArtifact   = "build artifact"
	queryScopeDependency = "build dependency"
)

// queryScopes is everything a query can name.
var queryScopes = map[string]queryScope{
	QueryArtifacts: {fields: []QueryField{
		{Name: "repository", Type: QueryText, Sortable: true, Doc: "the repository that holds the file"},
		{Name: "format", Type: QueryText, Doc: "the repository's format"},
		{Name: "type", Type: QueryText, Doc: `"hosted" or "proxy"`},
		{Name: "package", Type: QueryText, Sortable: true, Doc: "the package, or a generic file's path"},
		{Name: "version", Type: QueryText, Sortable: true, Doc: "the version; a file of none has no value"},
		{Name: "path", Type: QueryText, Sortable: true, Doc: "the file's path in a hosted repository, its file name in a proxy"},
		{Name: "size", Type: QueryInt, Sortable: true, Doc: "bytes"},
		{Name: "sha256", Type: QueryDigest, Doc: "the SHA-256 of the file"},
		{Name: "published", Type: QueryTime, Sortable: true, Doc: "when the repository stored the file"},
		{Name: "publisher", Type: QueryText, Doc: "who published it; hosted repositories only"},
		{Name: "downloads", Type: QueryInt, Sortable: true, Doc: "downloads counted of its version"},
		{Name: "last_download", Type: QueryTime, Sortable: true, Doc: "the last download counted of its version"},
		{Name: "properties", Type: QueryText, Keyed: true, Doc: "a custom property of its version: properties.<key>"},
	}, scopes: map[string]string{"build": queryScopeBuildRef, "used_by": queryScopeBuildRef}},
	queryScopeBuildRef: {fields: []QueryField{
		{Name: "name", Type: QueryText}, {Name: "number", Type: QueryText},
		{Name: "recorded", Type: QueryTime}, {Name: "started", Type: QueryTime}, {Name: "finished", Type: QueryTime},
		{Name: "revision", Type: QueryText}, {Name: "branch", Type: QueryText},
	}},
	QueryBuilds: {fields: []QueryField{
		{Name: "name", Type: QueryText, Sortable: true, Doc: "the build name"},
		{Name: "number", Type: QueryText, Doc: "the build number"},
		{Name: "recorded", Type: QueryTime, Sortable: true, Doc: "when the record was written"},
		{Name: "started", Type: QueryTime, Sortable: true, Doc: "when the CI run began"},
		{Name: "finished", Type: QueryTime, Doc: "when it ended"},
		{Name: "duration", Type: QueryInt, Doc: "seconds from start to end"},
		{Name: "revision", Type: QueryText, Doc: "the commit built"},
		{Name: "branch", Type: QueryText, Doc: "the branch built"},
		{Name: "url", Type: QueryText, Doc: "the page of the CI run"},
		{Name: "vcs_url", Type: QueryText, Doc: "the repository of the source"},
		{Name: "agent", Type: QueryText, Doc: "the CI system"},
		{Name: "agent_version", Type: QueryText, Doc: "its version"},
		{Name: "env", Type: QueryText, Keyed: true, Doc: "a recorded environment variable: env.<NAME>"},
	}, scopes: map[string]string{"artifact": queryScopeArtifact, "dependency": queryScopeDependency}},
	queryScopeArtifact: {fields: []QueryField{
		{Name: "repository", Type: QueryText}, {Name: "format", Type: QueryText}, {Name: "package", Type: QueryText},
		{Name: "version", Type: QueryText}, {Name: "tag", Type: QueryText}, {Name: "module", Type: QueryText},
	}},
	queryScopeDependency: {fields: []QueryField{
		{Name: "repository", Type: QueryText}, {Name: "package", Type: QueryText}, {Name: "version", Type: QueryText},
		{Name: "sha256", Type: QueryDigest}, {Name: "scope", Type: QueryText}, {Name: "module", Type: QueryText},
	}},
}

// QueryFields returns the fields of scope: an entity, or what
// QueryRelation returned. Nil for anything else. Do not change it.
func QueryFields(scope string) []QueryField { return queryScopes[scope].fields }

// QueryRelations returns the names of the relations of an entity, sorted.
func QueryRelations(entity string) []string {
	out := make([]string, 0, len(queryScopes[entity].scopes))
	for name := range queryScopes[entity].scopes {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// QueryRelation returns the scope of the relation name of an entity.
func QueryRelation(entity, name string) (scope string, ok bool) {
	scope, ok = queryScopes[entity].scopes[name]
	return scope, ok
}

// QueryFieldOf returns the field name of scope.
func QueryFieldOf(scope, name string) (QueryField, bool) {
	for _, f := range queryScopes[scope].fields {
		if f.Name == name {
			return f, true
		}
	}
	return QueryField{}, false
}

// QueryRepo is a repository a query reads.
type QueryRepo struct {
	SBOMRepo
	// Whole is whether the caller may read every path of it. Of a
	// repository read in part the artifacts are returned for the caller to
	// decide on each, and nothing of it counts where a decision cannot be
	// made on what is returned: in the relations and for which builds are
	// found.
	Whole bool
}

// QueryCursor is a position in the order of a query: that of a record with
// these fields, whether or not there is one.
type QueryCursor struct {
	// Value is the record's value of Query.Sort.
	Value QueryValue
	// Repo, Name, Version and Path are an artifact's; ID is a build's.
	Repo, Name, Version, Path string
	ID                        int64
}

// Query selects records of one entity.
type Query struct {
	Entity string
	// Where is the condition, nil for every record.
	Where *QueryExpr
	// Repos are the repositories read. With none nothing is found, so a
	// caller that failed to compute what its principal may read fails
	// closed.
	Repos []QueryRepo
	// Sort is a sortable field of the entity, "" meaning "repository" for
	// artifacts and "recorded" for builds; Desc reverses the order. Ties
	// are broken by an artifact's repository, package, version and path,
	// and by the order in which builds were recorded, so the order is
	// total. A record without a value of Sort sorts as one with 0, the
	// empty text, or 1970.
	Sort string
	Desc bool
	// After, when set, is where the page starts: just past it.
	After *QueryCursor
	// Limit caps the number returned; not positive means
	// DefaultQueryLimit.
	Limit int
	// WithBuilds asks for QueryArtifact.Builds.
	WithBuilds bool
}

// QueryBuildRef names a build.
type QueryBuildRef struct{ Name, Number string }

// QueryArtifact is one stored file as a query returns it.
type QueryArtifact struct {
	Repo, Ecosystem string
	// Content is how the repository holds it: SBOMContentHosted or
	// SBOMContentCached.
	Content string
	// Name, Version and Path are as in Asset; Version is "" for a file of
	// no version.
	Name, Version, Path string
	Digest              blob.Digest
	Size                int64
	CreatedAt           time.Time
	// CreatedBy is "" for what a proxy cached.
	CreatedBy string
	// Downloads and LastDownload are of the file's version (ADR 0081);
	// LastDownload is zero when none was counted.
	Downloads    int64
	LastDownload time.Time
	// Properties are those of the file's version, or its own when it has
	// no version; nil for none.
	Properties Properties
	// Builds are the builds that recorded exactly this file, the latest
	// first, at most MaxQueryBuildRefs; with Query.WithBuilds only.
	Builds []QueryBuildRef
}

// Cursor returns a's position in the order by sort.
func (a QueryArtifact) Cursor(sort string) QueryCursor {
	v, _ := a.QueryValue(sort, "")
	return QueryCursor{Value: sortValue(v), Repo: a.Repo, Name: a.Name, Version: a.Version, Path: a.Path}
}

// QueryCursorOfBuild returns b's position in the order by sort.
func QueryCursorOfBuild(b Build, sort string) QueryCursor {
	v, _ := QueryBuildRecord{Build: b}.QueryValue(sort, "")
	return QueryCursor{Value: sortValue(v), ID: b.ID}
}

// sortValue is v as it sorts: a missing time is 1970.
func sortValue(v QueryValue) QueryValue {
	if v.Time.IsZero() {
		v.Time = time.Unix(0, 0).UTC()
	}
	v.Time = toDB(v.Time)
	return v
}

// Queries runs queries (ADR 0145).
type Queries interface {
	// QueryArtifacts returns the artifacts q selects, in its order. An
	// invalid query fails with ErrInvalid (Query.Validate), and one that
	// runs too long with ErrQueryTimeout.
	QueryArtifacts(ctx context.Context, q Query) ([]QueryArtifact, error)
	// QueryBuilds returns the builds q selects, in its order, as
	// ListBuilds does and with their BuildDetails but the dependencies.
	// Only builds with an artifact in a repository read whole are found.
	QueryBuilds(ctx context.Context, q Query) ([]Build, error)
}

// DefaultSort returns the field q orders by.
func (q Query) DefaultSort() string {
	if q.Sort != "" {
		return q.Sort
	}
	if q.Entity == QueryBuilds {
		return "recorded"
	}
	return "repository"
}

// PageLimit returns the page size of q.
func (q Query) PageLimit() int {
	if q.Limit <= 0 {
		return DefaultQueryLimit
	}
	return q.Limit
}

// Validate checks that q is a query a store runs, and returns an error
// wrapping ErrInvalid. Stores call it; callers need not.
func (q Query) Validate() error {
	if !slices.Contains(QueryEntities, q.Entity) {
		return invalid("query: unknown entity %.40q", q.Entity)
	}
	if q.Limit > MaxQueryLimit {
		return invalid("query: the limit is at most %d", MaxQueryLimit)
	}
	if len(q.Repos) > MaxQueryRepos {
		return invalid("query: more than %d repositories", MaxQueryRepos)
	}
	if f, ok := QueryFieldOf(q.Entity, q.DefaultSort()); !ok || !f.Sortable {
		return invalid("query: %s cannot be ordered by %.40q", q.Entity, q.Sort)
	}
	if c := q.After; c != nil {
		if err := checkStorable("query", "cursor", c.Value.Text, "cursor", c.Repo, "cursor", c.Name, "cursor", c.Version, "cursor", c.Path); err != nil {
			return err
		}
		if !queryTimeOK(c.Value.Time) {
			return invalid("query: the cursor's time is out of range")
		}
	}
	if q.Where == nil {
		return nil
	}
	nodes := 0
	return q.Where.validate(q.Entity, q.Entity, 1, &nodes)
}

// queryTimeOK reports whether Postgres can hold t.
func queryTimeOK(t time.Time) bool { return t.IsZero() || t.Year() >= 1 && t.Year() <= 9999 }

func (e QueryExpr) validate(entity, scope string, depth int, nodes *int) error {
	if *nodes++; *nodes > MaxQueryNodes {
		return invalid("query: more than %d conditions", MaxQueryNodes)
	}
	if depth > MaxQueryDepth {
		return invalid("query: nested more than %d deep", MaxQueryDepth)
	}
	switch e.Kind {
	case QueryAnd, QueryOr:
		if len(e.Args) < 2 {
			return invalid("query: a connective needs two conditions")
		}
	case QueryNot:
		if len(e.Args) != 1 {
			return invalid("query: a negation is of one condition")
		}
	case QueryScope:
		inner, ok := QueryRelation(scope, e.Scope)
		if !ok || scope != entity {
			return invalid("query: %s have no relation %.40q", entity, e.Scope)
		}
		if len(e.Args) != 1 {
			return invalid("query: a relation takes one condition")
		}
		return e.Args[0].validate(entity, inner, depth+1, nodes)
	case QueryCompare:
		return e.validateCompare(scope)
	default:
		return invalid("query: unknown node")
	}
	for _, a := range e.Args {
		if err := a.validate(entity, scope, depth+1, nodes); err != nil {
			return err
		}
	}
	return nil
}

func (e QueryExpr) validateCompare(scope string) error {
	f, ok := QueryFieldOf(scope, e.Field)
	if !ok {
		return invalid("query: unknown field %.40q", e.Field)
	}
	if !slices.Contains(queryOps[f.Type], e.Op) {
		return invalid("query: %s does not take %.10q", f.Name, string(e.Op))
	}
	switch {
	case !f.Keyed && e.Key != "":
		return invalid("query: %s has no keys", f.Name)
	case f.Keyed && f.Name == "properties":
		if err := CheckPropertyKey(e.Key); err != nil {
			return err
		}
	case f.Keyed:
		if e.Key == "" || len(e.Key) > MaxBuildEnvironmentKey || !storable(e.Key) {
			return invalid("query: %s needs a key of 1 to %d bytes: %s.<key>", f.Name, MaxBuildEnvironmentKey, f.Name)
		}
	}
	switch n := len(e.Values); {
	case e.Op == QueryExists && n != 0, e.Op == QueryIn && (n == 0 || n > MaxQueryValues), e.Op != QueryExists && e.Op != QueryIn && n != 1:
		return invalid("query: %s %s: %d values, and \"in\" takes 1 to %d, \"exists\" none and anything else one", f.Name, e.Op, n, MaxQueryValues)
	}
	for _, v := range e.Values {
		switch f.Type {
		case QueryText:
			if v.Text == "" || len(v.Text) > MaxQueryValueBytes || !storable(v.Text) {
				return invalid("query: %s is compared with 1 to %d bytes of UTF-8 text without NUL; ask \"exists\" for whether it has a value", f.Name, MaxQueryValueBytes)
			}
		case QueryDigest:
			if d, err := blob.ParseHex(v.Text); err != nil || d.IsZero() {
				return invalid("query: %s is compared with a SHA-256 of 64 lowercase hexadecimal digits", f.Name)
			}
		case QueryTime:
			if v.Time.IsZero() || !queryTimeOK(v.Time) {
				return invalid("query: %s is compared with a time between the years 1 and 9999", f.Name)
			}
		case QueryInt:
		}
	}
	return nil
}

// QueryRecord is something a query is asked of.
type QueryRecord interface {
	// QueryValue returns the record's value of a field of its scope;
	// false when it has none.
	QueryValue(field, key string) (QueryValue, bool)
	// QueryRelated returns the records the relation name ties it to.
	QueryRelated(name string) []QueryRecord
}

// Matches reports whether e, a valid condition on records of scope, holds
// for r. It is what a store's SQL asks of Postgres; the conformance tests
// hold the two to the same answers.
func (e QueryExpr) Matches(scope string, r QueryRecord) bool {
	switch e.Kind {
	case QueryAnd:
		return !slices.ContainsFunc(e.Args, func(a QueryExpr) bool { return !a.Matches(scope, r) })
	case QueryOr:
		return slices.ContainsFunc(e.Args, func(a QueryExpr) bool { return a.Matches(scope, r) })
	case QueryNot:
		return len(e.Args) == 1 && !e.Args[0].Matches(scope, r)
	case QueryScope:
		inner, ok := QueryRelation(scope, e.Scope)
		return ok && len(e.Args) == 1 && slices.ContainsFunc(r.QueryRelated(e.Scope), func(o QueryRecord) bool { return e.Args[0].Matches(inner, o) })
	case QueryCompare:
		f, ok := QueryFieldOf(scope, e.Field)
		if !ok {
			return false
		}
		have, ok := r.QueryValue(e.Field, e.Key)
		if !ok || e.Op == QueryExists {
			return ok
		}
		if e.Op == QueryIn {
			return slices.ContainsFunc(e.Values, func(v QueryValue) bool { return compareQueryValues(f.Type, have, v) == 0 })
		}
		if len(e.Values) != 1 {
			return false
		}
		want := e.Values[0]
		switch c := compareQueryValues(f.Type, have, want); e.Op {
		case QueryEq:
			return c == 0
		case QueryNe:
			return c != 0
		case QueryLt:
			return c < 0
		case QueryLe:
			return c <= 0
		case QueryGt:
			return c > 0
		case QueryGe:
			return c >= 0
		case QueryMatch:
			return QueryGlob(want.Text, have.Text)
		case QueryNotMatch:
			return !QueryGlob(want.Text, have.Text)
		}
	}
	return false
}

func compareQueryValues(t QueryType, a, b QueryValue) int {
	switch t {
	case QueryInt:
		return cmp.Compare(a.Int, b.Int)
	case QueryTime:
		return toDB(a.Time).Compare(toDB(b.Time))
	}
	return strings.Compare(a.Text, b.Text)
}

// QueryGlob reports whether s matches pattern, in which "*" stands for any
// run of characters, "?" for one, and "\" makes the character after it
// stand for itself. Case matters. Its cost is bounded by the product of the
// two lengths.
func QueryGlob(pattern, s string) bool {
	type token struct {
		r        rune
		any, one bool
	}
	var toks []token
	for i := 0; i < len(pattern); {
		r, n := utf8.DecodeRuneInString(pattern[i:])
		i += n
		switch {
		case r == '\\' && i < len(pattern):
			r, n = utf8.DecodeRuneInString(pattern[i:])
			i += n
			toks = append(toks, token{r: r})
		case r == '*':
			if len(toks) == 0 || !toks[len(toks)-1].any {
				toks = append(toks, token{any: true})
			}
		case r == '?':
			toks = append(toks, token{one: true})
		default:
			toks = append(toks, token{r: r})
		}
	}
	text := []rune(s)
	// The classic two-pointer match: remember the last "*" and what it has
	// taken, and give it one more character whenever the rest fails.
	p, t, star, taken := 0, 0, -1, 0
	for t < len(text) {
		switch {
		case p < len(toks) && toks[p].any:
			star, taken = p, t
			p++
		case p < len(toks) && (toks[p].one || toks[p].r == text[t]):
			p++
			t++
		case star >= 0:
			taken++
			p, t = star+1, taken
		default:
			return false
		}
	}
	for p < len(toks) && toks[p].any {
		p++
	}
	return p == len(toks)
}

// queryLike is pattern as the LIKE pattern, with the escape "\", that
// matches what QueryGlob does.
func queryLike(pattern string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; {
		case c == '\\' && i+1 < len(pattern):
			i++
			if strings.IndexByte(`\%_`, pattern[i]) >= 0 {
				b.WriteByte('\\')
			}
			b.WriteByte(pattern[i])
		case c == '*':
			b.WriteByte('%')
		case c == '?':
			b.WriteByte('_')
		case c == '\\' || c == '%' || c == '_':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func textValue(s string) (QueryValue, bool) { return QueryValue{Text: s}, s != "" }

func timeValue(t time.Time) (QueryValue, bool) { return QueryValue{Time: t}, !t.IsZero() }

// QueryValue implements QueryRecord for the fields of QueryArtifacts.
func (a QueryArtifact) QueryValue(field, key string) (QueryValue, bool) {
	switch field {
	case "repository":
		return textValue(a.Repo)
	case "format":
		return textValue(a.Ecosystem)
	case "type":
		if a.Content == SBOMContentHosted {
			return textValue("hosted")
		}
		return textValue("proxy")
	case "package":
		return textValue(a.Name)
	case "version":
		return textValue(a.Version)
	case "path":
		return textValue(a.Path)
	case "size":
		return QueryValue{Int: a.Size}, true
	case "sha256":
		return textValue(a.Digest.Hex())
	case "published":
		return timeValue(a.CreatedAt)
	case "publisher":
		return textValue(a.CreatedBy)
	case "downloads":
		return QueryValue{Int: a.Downloads}, true
	case "last_download":
		return timeValue(a.LastDownload)
	case "properties":
		return textValue(a.Properties[key])
	}
	return QueryValue{}, false
}

// QueryArtifactRecord is an artifact with what its relations lead to: the
// builds that recorded exactly this file, and those that used its bytes
// among the builds the caller may see.
type QueryArtifactRecord struct {
	QueryArtifact
	Recorded, UsedBy []Build
}

// QueryRelated implements QueryRecord.
func (a QueryArtifactRecord) QueryRelated(name string) []QueryRecord {
	var bs []Build
	switch name {
	case "build":
		bs = a.Recorded
	case "used_by":
		bs = a.UsedBy
	}
	out := make([]QueryRecord, len(bs))
	for i, b := range bs {
		out[i] = QueryBuildRecord{Build: b}
	}
	return out
}

// QueryBuildRecord is a build with what its relations lead to: the
// artifacts and dependencies of it that count for the caller
// (QueryRepo.Whole).
type QueryBuildRecord struct {
	Build
	Visible []BuildArtifact
	Used    []BuildDependency
}

// QueryValue implements QueryRecord for the fields of QueryBuilds and of a
// build an artifact's relation leads to.
func (b QueryBuildRecord) QueryValue(field, key string) (QueryValue, bool) {
	switch field {
	case "name":
		return textValue(b.Name)
	case "number":
		return textValue(b.Number)
	case "recorded":
		return timeValue(b.CreatedAt)
	case "started":
		return timeValue(b.StartedAt)
	case "finished":
		return timeValue(b.FinishedAt)
	case "duration":
		if b.StartedAt.IsZero() || b.FinishedAt.IsZero() {
			return QueryValue{}, false
		}
		return QueryValue{Int: int64(toDB(b.FinishedAt).Sub(toDB(b.StartedAt)) / time.Second)}, true
	case "revision":
		return textValue(b.Revision)
	case "branch":
		return textValue(b.Branch)
	case "url":
		return textValue(b.URL)
	case "vcs_url":
		return textValue(b.VCSURL)
	case "agent":
		return textValue(b.AgentName)
	case "agent_version":
		return textValue(b.AgentVersion)
	case "env":
		return textValue(b.Environment[key])
	}
	return QueryValue{}, false
}

// QueryRelated implements QueryRecord.
func (b QueryBuildRecord) QueryRelated(name string) []QueryRecord {
	var out []QueryRecord
	switch name {
	case "artifact":
		for _, a := range b.Visible {
			out = append(out, queryBuildArtifact(a))
		}
	case "dependency":
		for _, d := range b.Used {
			out = append(out, queryBuildDependency(d))
		}
	}
	return out
}

type queryBuildArtifact BuildArtifact

func (a queryBuildArtifact) QueryValue(field, _ string) (QueryValue, bool) {
	switch field {
	case "repository":
		return textValue(a.Repo)
	case "format":
		return textValue(a.Ecosystem)
	case "package":
		return textValue(a.Name)
	case "version":
		return textValue(a.Version)
	case "tag":
		return textValue(a.Tag)
	case "module":
		return textValue(a.Module)
	}
	return QueryValue{}, false
}

func (queryBuildArtifact) QueryRelated(string) []QueryRecord { return nil }

type queryBuildDependency BuildDependency

func (d queryBuildDependency) QueryValue(field, _ string) (QueryValue, bool) {
	switch field {
	case "repository":
		return textValue(d.Repo)
	case "package":
		return textValue(d.Name)
	case "version":
		return textValue(d.Version)
	case "sha256":
		if d.Digest.IsZero() {
			return QueryValue{}, false
		}
		return textValue(d.Digest.Hex())
	case "scope":
		return textValue(d.Scope)
	case "module":
		return textValue(d.Module)
	}
	return QueryValue{}, false
}

func (queryBuildDependency) QueryRelated(string) []QueryRecord { return nil }

// CompareQueryCursors orders two positions of a query's order by the field
// sort of entity, before Query.Desc.
func CompareQueryCursors(entity, sort string, a, b QueryCursor) int {
	f, _ := QueryFieldOf(entity, sort)
	c := compareQueryValues(f.Type, sortValue(a.Value), sortValue(b.Value))
	if entity == QueryBuilds {
		return cmp.Or(c, cmp.Compare(a.ID, b.ID))
	}
	return cmp.Or(c, strings.Compare(a.Repo, b.Repo), strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.Path, b.Path))
}
