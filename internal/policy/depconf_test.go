package policy

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// fakeClaims is a ClaimSource holding claims per ecosystem and counting
// loads.
type fakeClaims struct {
	mu     sync.Mutex
	claims map[string][]meta.HostedClaim
	err    error
	loads  int
	gen    uint64
	// block, when set, holds every load until it is closed or the load's
	// context ends.
	block chan struct{}
	// blockOnce, when set, holds only the next load.
	blockOnce chan struct{}
}

func newFakeClaims() *fakeClaims { return &fakeClaims{claims: map[string][]meta.HostedClaim{}} }

// claim adds a claim without moving the generation, as another replica's
// publish would.
func (f *fakeClaims) claim(eco, repo, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims[eco] = append(f.claims[eco], meta.HostedClaim{Repo: repo, Name: name, ClaimedAt: t0, ClaimedBy: "ci"})
}

// claimHere adds a claim and moves the generation, as a publish through
// this process does.
func (f *fakeClaims) claimHere(eco, repo, name string) {
	f.claim(eco, repo, name)
	f.mu.Lock()
	f.gen++
	f.mu.Unlock()
}

func (f *fakeClaims) ClaimGeneration() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gen
}

func (f *fakeClaims) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeClaims) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loads
}

func (f *fakeClaims) HostedClaims(ctx context.Context, eco string) ([]meta.HostedClaim, error) {
	// The claims are read when the query starts, as a database snapshot
	// would be, and only then may the load block.
	f.mu.Lock()
	f.loads++
	block := f.block
	if f.blockOnce != nil {
		block, f.blockOnce = f.blockOnce, nil
	}
	err, out := f.err, slices.Clone(f.claims[eco])
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func depConfRule(onError string, p config.DependencyConfusion) config.Rule {
	return config.Rule{Name: "confusion", Type: config.RuleDependencyConfusion, OnError: onError, Params: &p}
}

func newDepConfEngine(t *testing.T, claims ClaimSource, clk *clock, ttl time.Duration, rule config.Rule) *Engine {
	t.Helper()
	o := Options{Repo: "proxy", Rules: []config.Rule{rule}, DecisionCacheTTL: ttl, Store: newFakeStore(), Now: clk.now}
	if claims != nil {
		o.Claims = claims
	}
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// newDockerHubEngine is newDepConfEngine for an oci proxy of Docker Hub.
func newDockerHubEngine(t *testing.T, claims ClaimSource, rule config.Rule) *Engine {
	t.Helper()
	o := Options{Repo: "proxy", Rules: []config.Rule{rule}, Store: newFakeStore(), Now: (&clock{t: t0}).now, DockerHub: true}
	if claims != nil {
		o.Claims = claims
	}
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func coords(eco, name string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: eco, Name: name, Version: "1.0.0"}
}

func TestNormalizeName(t *testing.T) {
	for _, tt := range []struct{ eco, name, want string }{
		{"pypi", "Acme_Lib", "acme-lib"},
		{"pypi", "acme.lib", "acme-lib"},
		{"pypi", "ACME--__..Lib", "acme-lib"},
		{"pypi", "acme-lib", "acme-lib"},
		{"cargo", "Serde_JSON", "serde-json"},
		{"cargo", "serde-json", "serde-json"},
		{"nuget", "Acme.Core_X", "acme.core_x"},
		{"npm", "@Acme/Tool_x", "@acme/tool_x"},
		{"npm", "JSONStream", "jsonstream"},
		{"npm", "@acme/tool", "@acme/tool"},
		{"go", "github.com/Acme/Tool", "github.com/Acme/Tool"},
		{"oci", "library/Alpine", "library/Alpine"},
		{"generic", "A_b", "A_b"},
	} {
		if got := normalizeName(tt.eco, tt.name); got != tt.want {
			t.Errorf("normalizeName(%q, %q) = %q, want %q", tt.eco, tt.name, got, tt.want)
		}
	}
}

func TestNameIndexSimilar(t *testing.T) {
	x := newNameIndex()
	for _, n := range []string{"acme-tool", "@acme/widget", "requests", "abc", "Foo-Bar", "foo-bar", "acme-tøøl"} {
		x.add(n)
	}
	for _, tt := range []struct {
		name string
		want []string
	}{
		{"acme-tool", nil},                         // the internal name itself
		{"acme-tol", []string{"acme-tool"}},        // a rune deleted
		{"acme-toool", []string{"acme-tool"}},      // a rune inserted
		{"acme-tooi", []string{"acme-tool"}},       // a rune substituted
		{"acme-otol", []string{"acme-tool"}},       // adjacent runes swapped
		{"Acme-Tool", []string{"acme-tool"}},       // a case variant
		{"acme.tool", []string{"acme-tool"}},       // npm punctuation
		{"acmetool", []string{"acme-tool"}},        // npm punctuation dropped
		{"@acme/widgte", []string{"@acme/widget"}}, // scoped
		{"@acne/widget", []string{"@acme/widget"}}, // the scope typo'd
		{"widget", nil},                            // another name entirely
		{"request", []string{"requests"}},
		{"reqeusts", []string{"requests"}},
		{"rqeuests", []string{"requests"}},
		{"requestss", []string{"requests"}},
		{"reqests", []string{"requests"}},
		{"abd", nil},                        // "abc" is too short to compare
		{"acme-tool-x", nil},                // two edits
		{"amce-tlool", nil},                 // two edits
		{"foo-baz", []string{"Foo-Bar"}},    // two internal names folding alike keep the smaller
		{"acme-tøl", []string{"acme-tøøl"}}, // multi-byte runes are one edit each
		{"acme-tool\xff", []string{"acme-tool"}},
		{"acme-tøol", []string{"acme-tool", "acme-tøøl"}}, // every match, sorted
	} {
		if got := x.similar(tt.name); !slices.Equal(got, tt.want) {
			t.Errorf("similar(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
	// A name far longer than every internal one costs no lookups, and an
	// internal name over maxSimilarRunes is not compared.
	if got := x.similar(strings.Repeat("a", 1<<20)); got != nil {
		t.Errorf("long name: %q", got)
	}
	long := strings.Repeat("b", maxSimilarRunes+1)
	x.add(long)
	if got := x.similar(long[1:]); got != nil || x.longest != len("@acme/widget") {
		t.Errorf("over-long internal name: %q, longest %d", got, x.longest)
	}
	var none *nameIndex
	if got := none.similar("acme-tol"); got != nil {
		t.Errorf("nil index: %q", got)
	}
	if got := newNameIndex().similar("acme-tol"); got != nil {
		t.Errorf("empty index: %q", got)
	}
}

// osaDistanceAtMostOne reports whether a and b are within optimal string
// alignment distance 1, rune by rune: the definition nameIndex implements,
// computed directly.
func osaDistanceAtMostOne(a, b string) bool {
	ra, rb := []rune(a), []rune(b)
	if len(ra) < len(rb) {
		ra, rb = rb, ra
	}
	switch len(ra) - len(rb) {
	case 0:
		var diff []int
		for i := range ra {
			if ra[i] != rb[i] {
				diff = append(diff, i)
			}
		}
		switch len(diff) {
		case 0, 1:
			return true
		case 2:
			i, j := diff[0], diff[1]
			return j == i+1 && ra[i] == rb[j] && ra[j] == rb[i]
		}
		return false
	case 1:
		i := 0
		for i < len(rb) && ra[i] == rb[i] {
			i++
		}
		return slices.Equal(ra[i+1:], rb[i:])
	}
	return false
}

func TestOSADistanceAtMostOne(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"abcd", "abcd", true}, {"abcd", "abce", true}, {"abcd", "abdc", true}, {"abcd", "abc", true},
		{"abcd", "xabcd", true}, {"abcd", "badc", false}, {"abcd", "ab", false}, {"abcd", "acbe", false},
		{"abcd", "adcb", false}, {"abcd", "axcy", false}, {"abc", "abxd", false},
	} {
		if got := osaDistanceAtMostOne(tt.a, tt.b); got != tt.want {
			t.Errorf("osa(%q, %q) = %v", tt.a, tt.b, got)
		}
	}
}

// FuzzNameIndex checks the index against the direct definition: an
// internal name b is reported for a exactly when b is long enough, a is not
// b, and the folded names are within distance 1. It also checks name
// normalization is idempotent and the index never panics on any input.
func FuzzNameIndex(f *testing.F) {
	for _, s := range [][2]string{
		{"acme-tol", "acme-tool"}, {"acme-otol", "acme-tool"}, {"Acme", "acme"}, {"", "abcd"},
		{"ab\xffcd", "abcd"}, {"@acme/x", "@acme/xy"}, {"ǅaaa", "ǆaaa"}, {"ẞxyz", "ßxyz"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, eco := range []string{"npm", "pypi", "cargo", "go"} {
			if n := normalizeName(eco, a); normalizeName(eco, n) != n {
				t.Errorf("normalizeName(%q, %q) = %q is not a fixed point", eco, a, n)
			}
		}
		x := newNameIndex()
		x.add(b)
		got := slices.Contains(x.similar(a), b)
		fb := foldName(b)
		runes := utf8.RuneCountInString(fb)
		want := runes >= minSimilarRunes && runes <= maxSimilarRunes && a != b && osaDistanceAtMostOne(foldName(a), fb)
		if got != want {
			t.Errorf("similar(%q) with internal %q: %v, want %v", a, b, got, want)
		}
	})
}

func TestDependencyConfusionPatterns(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	e := newDepConfEngine(t, nil, clk, 0, depConfRule(config.FailClosed, config.DependencyConfusion{
		InternalNames: []string{"@acme/*", "acme-*"}, SimilarToInternal: config.SimilarOff}))
	for _, tt := range []struct {
		c    coord.Coordinates
		want Verdict
		pat  string
	}{
		{coords("npm", "@acme/tool"), Deny, "@acme/*"},
		{coords("npm", "@acme/a/b"), Allow, ""},
		{coords("pypi", "Acme_Lib"), Deny, "acme-*"},
		{coords("pypi", "acme.lib"), Deny, "acme-*"},
		{coords("cargo", "acme_core"), Deny, "acme-*"},
		{coords("npm", "acme_core"), Allow, ""}, // npm keeps '_'
		{coords("npm", "left-pad"), Allow, ""},
	} {
		res, err := e.Evaluate(ctx, tt.c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != tt.want || (tt.pat != "" && !strings.Contains(res.Reason, fmt.Sprintf("pattern %q", tt.pat))) {
			t.Errorf("%s = %s (%s)", tt.c, res.Verdict, res.Reason)
		}
		// Without hosted_claims the allow reason does not mention claims.
		if tt.want == Allow && (!strings.Contains(res.Reason, "not an internal name") || strings.Contains(res.Reason, "claims it")) {
			t.Errorf("%s allow reason = %q", tt.c, res.Reason)
		}
	}
}

func TestDependencyConfusionHostedClaims(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.claim("npm", "npm-b", "tool")
	claims.claim("npm", "npm-a", "tool")
	claims.claim("npm", "npm-a", "tool") // a duplicate row is one repository
	claims.claim("npm", "npm-a", "@acme/widget")
	claims.claim("pypi", "pypi-int", "Acme.Lib") // normalized on load
	claims.claim("pypi", "pypi-int", "requests-internal")
	e := newDepConfEngine(t, claims, &clock{t: t0}, 0, depConfRule(config.FailClosed, config.DependencyConfusion{
		HostedClaims: true, SimilarToInternal: config.SimilarOff}))
	for _, tt := range []struct {
		c      coord.Coordinates
		want   Verdict
		reason string
	}{
		{coords("npm", "tool"), Deny, "claimed by hosted repositories npm-a, npm-b"},
		{coords("npm", "@acme/widget"), Deny, "claimed by hosted repository npm-a:"},
		{coords("pypi", "acme_lib"), Deny, "claimed by hosted repository pypi-int"},
		{coords("npm", "acme-lib"), Allow, "no hosted npm repository claims it"}, // claimed for PyPI only
		{coords("pypi", "tool"), Allow, "no hosted pypi repository claims it"},
		{coords("npm", "too"), Allow, ""}, // similarity is off
	} {
		res, err := e.Evaluate(ctx, tt.c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != tt.want || !strings.Contains(res.Reason, tt.reason) {
			t.Errorf("%s = %s (%s), want %s containing %q", tt.c, res.Verdict, res.Reason, tt.want, tt.reason)
		}
	}
	// One load per ecosystem, however many evaluations.
	if n := claims.count(); n != 2 {
		t.Errorf("claim loads = %d, want 2 (npm and pypi)", n)
	}
}

// TestDependencyConfusionOCIOfficialAlias: a Docker Hub proxy judges
// <proxy>/alpine as library/alpine, so the hosted claim of the
// one-component image name alpine refuses it (ADR 0041, as amended).
func TestDependencyConfusionOCIOfficialAlias(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.claim("oci", "images", "alpine")
	claims.claim("oci", "images", "acme/app")
	claims.claim("npm", "npm-int", "tool")
	e := newDockerHubEngine(t, claims, depConfRule(config.FailClosed, config.DependencyConfusion{
		HostedClaims: true, SimilarToInternal: config.SimilarOff}))
	for _, tt := range []struct {
		c    coord.Coordinates
		want Verdict
	}{
		{coords("oci", "library/alpine"), Deny},
		{coords("oci", "alpine"), Deny},
		{coords("oci", "acme/app"), Deny},
		{coords("oci", "library/acme/app"), Allow}, // not an official-image name
		{coords("oci", "library/busybox"), Allow},
		{coords("oci", "library/"), Allow},
		{coords("npm", "library/tool"), Allow}, // the alias is oci's only
	} {
		res, err := e.Evaluate(ctx, tt.c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != tt.want {
			t.Errorf("%s = %s (%s), want %s", tt.c, res.Verdict, res.Reason, tt.want)
		}
		if tt.want == Deny && !strings.Contains(res.Reason, "claimed by hosted repository images") {
			t.Errorf("%s: reason %q", tt.c, res.Reason)
		}
	}
}

// TestDependencyConfusionOCIOfficialAliasSimilar checks that the name a
// Docker Hub proxy judges an official image by is compared with the
// claimed names as the client asked for it: "library/alpinr" is one edit
// from a claimed "alpine".
func TestDependencyConfusionOCIOfficialAliasSimilar(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.claim("oci", "images", "alpine")
	claims.claim("npm", "npm-int", "tool")
	e := newDockerHubEngine(t, claims, depConfRule(config.FailClosed, config.DependencyConfusion{
		HostedClaims: true, SimilarToInternal: config.SimilarDeny, AllowSimilar: []string{"library/alpines"}}))
	for _, tt := range []struct {
		c    coord.Coordinates
		want Verdict
	}{
		{coords("oci", "library/alpinr"), Deny},
		{coords("oci", "alpinr"), Deny},
		{coords("oci", "library/alpines"), Allow}, // allow_similar names it as it is judged
		{coords("oci", "library/busybox"), Allow},
		{coords("oci", "acme/alpinr"), Allow}, // not an official-image name
		{coords("npm", "library/tol"), Allow}, // the alias is oci's only
	} {
		res, err := e.Evaluate(ctx, tt.c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != tt.want {
			t.Errorf("%s = %s (%s), want %s", tt.c, res.Verdict, res.Reason, tt.want)
		}
		if tt.want == Deny && !strings.Contains(res.Reason, `one edit from internal name "alpine" (claimed by hosted images)`) {
			t.Errorf("%s: reason %q", tt.c, res.Reason)
		}
	}
}

func TestDependencyConfusionSimilar(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.claim("npm", "npm-int", "acme-tool")
	for _, tt := range []struct {
		name   string
		p      config.DependencyConfusion
		c      coord.Coordinates
		want   Verdict
		reason string
	}{
		{"default holds", config.DependencyConfusion{HostedClaims: true}, coords("npm", "acme-tol"), Hold,
			`one edit from internal name "acme-tool" (claimed by hosted npm-int), a possible typosquat: held until an operator approves it in the held names queue or lists it in allow_similar`},
		{"deny", config.DependencyConfusion{HostedClaims: true, SimilarToInternal: config.SimilarDeny}, coords("npm", "acme-otol"), Deny, "typosquat: refused"},
		{"hold", config.DependencyConfusion{HostedClaims: true, SimilarToInternal: config.SimilarHold}, coords("npm", "Acme-Tol"), Hold, "typosquat"},
		{"off", config.DependencyConfusion{HostedClaims: true, SimilarToInternal: config.SimilarOff}, coords("npm", "acme-tol"), Allow, ""},
		{"allowed", config.DependencyConfusion{HostedClaims: true, AllowSimilar: []string{"acme-tol*"}}, coords("npm", "acme-tol"), Allow, ""},
		{"exact claim wins", config.DependencyConfusion{HostedClaims: true}, coords("npm", "acme-tool"), Deny, "claimed by"},
		{"literal internal name", config.DependencyConfusion{InternalNames: []string{"internal-sdk", "@acme/*"}}, coords("npm", "internal-sdkk"), Hold,
			`internal name "internal-sdk" (listed in internal_names)`},
		{"literal before claims", config.DependencyConfusion{InternalNames: []string{"acme-tool"}, HostedClaims: true}, coords("npm", "acme-tol"), Hold,
			"listed in internal_names"},
		{"wildcards are not compared", config.DependencyConfusion{InternalNames: []string{"acme-to*"}}, coords("npm", "acme-tl"), Allow, ""},
		{"too far", config.DependencyConfusion{HostedClaims: true}, coords("npm", "acme-tl"), Allow, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newDepConfEngine(t, claims, &clock{t: t0}, 0, depConfRule(config.FailClosed, tt.p))
			res, err := e.Evaluate(ctx, tt.c, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.want || !strings.Contains(res.Reason, tt.reason) || res.Refused() != (tt.want != Allow) {
				t.Errorf("%s = %s (%s), want %s containing %q", tt.c, res.Verdict, res.Reason, tt.want, tt.reason)
			}
		})
	}
}

// TestDependencyConfusionListing judges a listing of many versions with
// one claim load, and caches its decisions under a token naming the claim
// state of the name.
func TestDependencyConfusionListing(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.claim("npm", "npm-int", "tool")
	e := newDepConfEngine(t, claims, &clock{t: t0}, time.Hour, depConfRule(config.FailClosed, config.DependencyConfusion{HostedClaims: true}))
	var cs []coord.Coordinates
	for i := range 300 {
		cs = append(cs, npm("tool", fmt.Sprintf("1.0.%d", i)), npm("other", fmt.Sprintf("1.0.%d", i)))
	}
	res, err := e.EvaluateMany(ctx, cs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range res {
		if want := cs[i].Name == "tool"; r.Refused() != want {
			t.Fatalf("%s refused %v", cs[i], r.Refused())
		}
	}
	if n := claims.count(); n != 1 {
		t.Errorf("claim loads for a listing = %d, want 1", n)
	}
}

// TestDependencyConfusionNewClaim checks a claim made after a public
// version was allowed and cached refuses it once the claim set is
// reloaded, although the decision cache entry has not expired: the rule's
// state token for the name changes.
func TestDependencyConfusionNewClaim(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	claims := newFakeClaims()
	claims.claim("npm", "npm-int", "unrelated")
	e := newDepConfEngine(t, claims, clk, 24*time.Hour, depConfRule(config.FailClosed, config.DependencyConfusion{HostedClaims: true}))
	c := npm("tool", "1.0.0")
	if res, _ := e.Evaluate(ctx, c, nil); res.Verdict != Allow {
		t.Fatalf("before the claim = %+v", res)
	}
	if res, _ := e.Evaluate(ctx, c, nil); !res.FromCache {
		t.Fatalf("second evaluation not cached: %+v", res)
	}
	claims.claim("npm", "npm-int", "tool")
	clk.add(DefaultClaimSetTTL - time.Second)
	if res, _ := e.Evaluate(ctx, c, nil); res.Verdict != Allow || !res.FromCache {
		t.Fatalf("within the claim set TTL = %+v", res)
	}
	clk.add(2 * time.Second)
	res, _ := e.Evaluate(ctx, c, nil)
	if res.Verdict != Deny || res.FromCache {
		t.Fatalf("after the claim set reloaded = %+v", res)
	}
	// An unrelated new claim keeps the token of names it does not touch.
	other := npm("other", "1.0.0")
	if res, _ := e.Evaluate(ctx, other, nil); res.Verdict != Allow {
		t.Fatalf("other = %+v", res)
	}
	claims.claim("npm", "npm-int", "zzzz-unrelated")
	clk.add(DefaultClaimSetTTL + time.Second)
	if res, _ := e.Evaluate(ctx, other, nil); !res.FromCache {
		t.Errorf("an unrelated claim missed the cache: %+v", res)
	}
	// A clock that steps back reloads rather than trusting the entry.
	before := claims.count()
	clk.add(-time.Hour)
	if _, err := e.Evaluate(ctx, npm("new", "1.0.0"), nil); err != nil {
		t.Fatal(err)
	}
	if claims.count() != before+1 {
		t.Errorf("loads after the clock stepped back = %d, want %d", claims.count(), before+1)
	}
}

func TestDependencyConfusionClaimErrors(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.setErr(errors.New("store down"))
	c := npm("tool", "1.0.0")
	clk := &clock{t: t0}
	closed := newDepConfEngine(t, claims, clk, time.Hour, depConfRule(config.FailClosed, config.DependencyConfusion{HostedClaims: true}))
	res, err := closed.Evaluate(ctx, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != Deny || !strings.Contains(res.Reason, "could not decide") || !strings.Contains(res.Reason, "store down") || res.FromCache {
		t.Errorf("fail-closed = %+v", res)
	}
	open := newDepConfEngine(t, claims, &clock{t: t0}, time.Hour, depConfRule(config.FailOpen, config.DependencyConfusion{HostedClaims: true}))
	if res, _ := open.Evaluate(ctx, c, nil); res.Verdict != Allow {
		t.Errorf("fail-open = %+v", res)
	}
	// A failed load answers for claimErrorTTL without another query, then
	// the next evaluation retries and, once the store answers, decides.
	loads := claims.count()
	claims.setErr(nil)
	claims.claim("npm", "npm-int", "tool")
	if res, _ := closed.Evaluate(ctx, c, nil); !strings.Contains(res.Reason, "store down") || claims.count() != loads {
		t.Errorf("within the error TTL = %+v, loads %d -> %d", res, loads, claims.count())
	}
	clk.add(claimErrorTTL)
	if res, _ := closed.Evaluate(ctx, c, nil); res.Verdict != Deny || strings.Contains(res.Reason, "could not decide") {
		t.Errorf("after recovery = %+v", res)
	}
}

// TestDependencyConfusionClaimHere checks a claim written through this
// process (the source's generation moves) is refused by the next
// evaluation, with no wait for the claim set's TTL, and a release likewise
// takes effect at once.
func TestDependencyConfusionClaimHere(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	claims := newFakeClaims()
	e := newDepConfEngine(t, claims, clk, 24*time.Hour, depConfRule(config.FailClosed, config.DependencyConfusion{HostedClaims: true}))
	c := npm("acme-newtool", "1.0.0")
	if res, _ := e.Evaluate(ctx, c, nil); res.Verdict != Allow {
		t.Fatalf("before the publish = %+v", res)
	}
	claims.claimHere("npm", "npm-int", "acme-newtool")
	if res, _ := e.Evaluate(ctx, c, nil); res.Verdict != Deny || res.FromCache {
		t.Fatalf("right after the publish = %+v", res)
	}
	claims.mu.Lock()
	claims.claims["npm"], claims.gen = nil, claims.gen+1
	claims.mu.Unlock()
	if res, _ := e.Evaluate(ctx, c, nil); res.Verdict != Allow {
		t.Fatalf("right after the release = %+v", res)
	}
}

// TestClaimCacheSingleflight checks concurrent evaluations of one
// ecosystem share one load, that a waiter whose context ends returns
// without waiting for it, and that the load still completes for the rest.
func TestClaimCacheSingleflight(t *testing.T) {
	claims := newFakeClaims()
	claims.claim("npm", "npm-int", "tool")
	claims.block = make(chan struct{})
	cache := newClaimCache(claims, (&clock{t: t0}).now)

	short, cancel := context.WithCancel(context.Background())
	shortErr := make(chan error, 1)
	go func() {
		_, err := cache.get(short, "npm")
		shortErr <- err
	}()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if s, err := cache.get(context.Background(), "npm"); err != nil || len(s.repos["tool"]) != 1 {
				t.Errorf("get = %+v, %v", s, err)
			}
		})
	}
	cancel()
	if err := <-shortErr; !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled waiter = %v", err)
	}
	close(claims.block)
	wg.Wait()
	if n := claims.count(); n != 1 {
		t.Errorf("loads = %d, want 1", n)
	}
	// Other ecosystems load on their own.
	if _, err := cache.get(context.Background(), "pypi"); err != nil || claims.count() != 2 {
		t.Errorf("pypi load: %v, loads %d", err, claims.count())
	}
}

// TestClaimCacheGenerationRace checks an evaluation that reads a newer
// generation does not join a load started before the claim was written,
// and that the older load, finishing last, does not replace the newer
// claim set in the cache.
func TestClaimCacheGenerationRace(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	release := make(chan struct{})
	claims.blockOnce = release
	cache := newClaimCache(claims, (&clock{t: t0}).now)

	first := make(chan *claimSet, 1)
	go func() {
		s, err := cache.get(ctx, "npm")
		if err != nil {
			t.Error(err)
		}
		first <- s
	}()
	for claims.count() < 1 {
		runtime.Gosched()
	}
	// The first load has read the claims (none) and is held. A publish on
	// this replica claims a name and moves the generation.
	claims.claimHere("npm", "npm-int", "acme-newtool")
	s, err := cache.get(ctx, "npm")
	if err != nil || len(s.repos["acme-newtool"]) != 1 {
		t.Fatalf("evaluation after the claim = %+v, %v; want the claim", s, err)
	}
	close(release)
	if old := <-first; len(old.repos) != 0 {
		t.Errorf("the first evaluation's set = %+v, want the pre-claim one", old.repos)
	}
	// The older load finished last; the cache still answers with the
	// newer set, without another load.
	s, err = cache.get(ctx, "npm")
	if err != nil || len(s.repos["acme-newtool"]) != 1 || claims.count() != 2 {
		t.Errorf("after both loads = %+v, %v, loads %d; want the claim from 2 loads", s, err, claims.count())
	}
}

// TestDependencyConfusionNPMCase checks a case variant of an internal npm
// name is that name: denied by internal_names and hosted_claims, not
// merely held as similar.
func TestDependencyConfusionNPMCase(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.claim("npm", "npm-int", "JSONStream-Internal")
	e := newDepConfEngine(t, claims, &clock{t: t0}, 0, depConfRule(config.FailClosed, config.DependencyConfusion{
		InternalNames: []string{"@Acme/*"}, HostedClaims: true, AllowSimilar: []string{"Acme-Tol"}}))
	for _, tt := range []struct {
		c      coord.Coordinates
		want   Verdict
		reason string
	}{
		{coords("npm", "@acme/tool"), Deny, `pattern "@Acme/*"`},
		{coords("npm", "@ACME/Tool"), Deny, `pattern "@Acme/*"`},
		{coords("npm", "jsonstream-internal"), Deny, "claimed by hosted repository npm-int"},
		{coords("npm", "JSONSTREAM-INTERNAL"), Deny, "claimed by hosted repository npm-int"},
		{coords("npm", "jsonstream-internaI"), Hold, "typosquat"},
		{coords("go", "github.com/ACME/x"), Allow, ""}, // Go paths keep their case
	} {
		res, err := e.Evaluate(ctx, tt.c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != tt.want || !strings.Contains(res.Reason, tt.reason) {
			t.Errorf("%s = %s (%s), want %s containing %q", tt.c, res.Verdict, res.Reason, tt.want, tt.reason)
		}
	}
	if !matchName("npm", "Acme-Tol", "acme-tol") || matchName("go", "Acme", "acme") {
		t.Error("matchName folds case for the wrong ecosystems")
	}
}

func TestDependencyConfusionStages(t *testing.T) {
	ctx := context.Background()
	e := newDepConfEngine(t, nil, &clock{t: t0}, 0, depConfRule(config.FailClosed, config.DependencyConfusion{InternalNames: []string{"tool"}}))
	pub, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: npm("tool", "1.0.0")})
	if err != nil || pub.Verdict != Allow || len(pub.Rules) != 0 {
		t.Errorf("publish = %+v, %v; want the rule skipped", pub, err)
	}
	prom, err := e.EvaluatePromote(ctx, npm("tool", "1.0.0"), nil)
	if err != nil || prom.Verdict != Allow || len(prom.Rules) != 0 {
		t.Errorf("promote = %+v, %v; want the rule skipped", prom, err)
	}
	if e.stageKeyed {
		t.Error("an invariant rule keys decisions by stage")
	}
	// Without hosted claims the answer depends on the name alone.
	tok, err := e.rules[0].impl.StateToken(ctx, npm("tool", "1.0.0"))
	if err != nil || tok != "" {
		t.Errorf("StateToken = %q, %v", tok, err)
	}
}

func TestDependencyConfusionStateTokenError(t *testing.T) {
	claims := newFakeClaims()
	claims.setErr(errors.New("store down"))
	e := newDepConfEngine(t, claims, &clock{t: t0}, time.Hour, depConfRule(config.FailClosed, config.DependencyConfusion{HostedClaims: true}))
	if _, err := e.rules[0].impl.StateToken(context.Background(), npm("tool", "1.0.0")); err == nil || !strings.Contains(err.Error(), "store down") {
		t.Errorf("StateToken error = %v", err)
	}
}

func TestDependencyConfusionNew(t *testing.T) {
	base := Options{Repo: "proxy", Store: newFakeStore()}
	o := base
	o.Rules = []config.Rule{{Name: "dc", Type: config.RuleDependencyConfusion, OnError: config.FailClosed}}
	if _, err := New(o); err == nil || !strings.Contains(err.Error(), "parameter block is required") {
		t.Errorf("no block: %v", err)
	}
	o.Rules = []config.Rule{depConfRule(config.FailClosed, config.DependencyConfusion{HostedClaims: true})}
	if _, err := New(o); !errors.Is(err, ErrNoClaims) || !strings.Contains(err.Error(), `rule "confusion"`) {
		t.Errorf("hosted_claims without a source: %v", err)
	}
	o.Rules = []config.Rule{depConfRule(config.FailClosed, config.DependencyConfusion{InternalNames: []string{"x"}})}
	if _, err := New(o); err != nil {
		t.Errorf("patterns without a source: %v", err)
	}
}

// TestClaimCacheConcurrentLoads checks concurrent evaluations on a cold
// cache load the claims once.
func TestClaimCacheConcurrentLoads(t *testing.T) {
	claims := newFakeClaims()
	claims.claim("npm", "npm-int", "tool")
	cache := newClaimCache(claims, (&clock{t: t0}).now)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if s, err := cache.get(context.Background(), "npm"); err != nil || len(s.repos["tool"]) != 1 {
				t.Errorf("get = %+v, %v", s, err)
			}
		})
	}
	wg.Wait()
	if n := claims.count(); n != 1 {
		t.Errorf("loads = %d, want 1", n)
	}
}

// TestDependencyConfusionOCIAliasDockerHubOnly: "library/<name>" is the
// image "<name>" on Docker Hub and nowhere else. On a proxy of another
// registry a claimed or listed "<name>" leaves the unrelated
// "library/<name>" alone, exactly and for similarity; the names
// themselves are judged as on any proxy.
func TestDependencyConfusionOCIAliasDockerHubOnly(t *testing.T) {
	ctx := context.Background()
	claims := newFakeClaims()
	claims.claim("oci", "images", "alpine")
	rule := depConfRule(config.FailClosed, config.DependencyConfusion{InternalNames: []string{"internal-tool", "acme/**"},
		HostedClaims: true, SimilarToInternal: config.SimilarDeny})
	other := newDepConfEngine(t, claims, &clock{t: t0}, 0, rule)
	hub := newDockerHubEngine(t, claims, rule)
	if other.RuleSetHash() == hub.RuleSetHash() {
		t.Error("a proxy of Docker Hub and one of another registry share a rule set hash: they would share cached decisions")
	}
	for _, tt := range []struct {
		name      string
		hub, rest Verdict
	}{
		{"library/alpine", Deny, Allow},        // a claim, by the alias
		{"library/alpinr", Deny, Allow},        // one edit from a claim, by the alias
		{"library/internal-tool", Deny, Allow}, // listed, by the alias
		{"library/internal-tol", Deny, Allow},  // one edit from a listed name, by the alias
		{"alpine", Deny, Deny},
		{"alpinr", Deny, Deny},
		{"internal-tool", Deny, Deny},
		{"acme/app", Deny, Deny},
		{"library/acme/app", Allow, Allow}, // not an official-image name
		{"library/busybox", Allow, Allow},
	} {
		for _, e := range []struct {
			eng  *Engine
			want Verdict
			what string
		}{{hub, tt.hub, "Docker Hub"}, {other, tt.rest, "another registry"}} {
			res, err := e.eng.Evaluate(ctx, coords("oci", tt.name), nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != e.want {
				t.Errorf("%s on a proxy of %s = %s (%s), want %s", tt.name, e.what, res.Verdict, res.Reason, e.want)
			}
		}
	}
}

// TestDependencyConfusionOCIAliasInternalNames: on a proxy of Docker Hub
// the names and patterns of internal_names and allow_similar are compared
// with an official image's name as the client asks for it too, with or
// without hosted claims: listing "alpine" refuses <proxy>/alpine, which
// the proxy judges as "library/alpine".
func TestDependencyConfusionOCIAliasInternalNames(t *testing.T) {
	ctx := context.Background()
	e := newDockerHubEngine(t, nil, depConfRule(config.FailClosed, config.DependencyConfusion{
		InternalNames: []string{"basebox", "corp-*"}, SimilarToInternal: config.SimilarDeny, AllowSimilar: []string{"baseboxx"}}))
	for _, tt := range []struct {
		name   string
		want   Verdict
		reason string
	}{
		{"library/basebox", Deny, `name "library/basebox" ("basebox" on Docker Hub) matches internal name pattern "basebox"`},
		{"library/corp-builder", Deny, `matches internal name pattern "corp-*"`},
		{"library/basebux", Deny, `one edit from internal name "basebox" (listed in internal_names)`},
		{"library/baseboxx", Allow, ""}, // allow_similar, by the alias
		{"library/corp/builder", Allow, ""},
		{"vendor/basebox", Allow, ""},
		{"library/nginx", Allow, ""},
	} {
		res, err := e.Evaluate(ctx, coords("oci", tt.name), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != tt.want || !strings.Contains(res.Reason, tt.reason) {
			t.Errorf("%s = %s (%s), want %s containing %q", tt.name, res.Verdict, res.Reason, tt.want, tt.reason)
		}
	}
}

// privateClaims hides the claims of the repositories in hidden.
type privateClaims struct {
	*fakeClaims
	hidden map[string]bool
}

func (p privateClaims) ClaimHidden(_, repo string) bool { return p.hidden[repo] }

// TestDependencyConfusionHiddenClaims: a refusal does not name a repository
// ClaimPrivacy hides, nor an internal name only hidden ones claim, whether
// evaluated or answered from the decision cache after the setting changed.
func TestDependencyConfusionHiddenClaims(t *testing.T) {
	claims := privateClaims{newFakeClaims(), map[string]bool{}}
	claims.claim("npm", "secret-repo", "acme-tool")
	claims.claim("npm", "secret-repo", "acme-shared")
	claims.claim("npm", "public-repo", "acme-shared")
	e := newDepConfEngine(t, claims, &clock{t: t0}, time.Hour, depConfRule(config.FailClosed, config.DependencyConfusion{HostedClaims: true}))
	reason := func(name string) string {
		t.Helper()
		var r string
		for range 2 {
			res, err := e.Evaluate(t.Context(), coords("npm", name), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Refused() {
				t.Fatalf("%s was not refused: %+v", name, res)
			}
			if r != "" && r != res.Reason {
				t.Errorf("%s: %q, then %q from the cache", name, r, res.Reason)
			}
			r = res.Reason
		}
		return r
	}
	for _, name := range []string{"acme-tool", "acme-toool"} {
		if r := reason(name); !strings.Contains(r, "secret-repo") {
			t.Errorf("%s with nothing hidden: %q", name, r)
		}
	}
	claims.hidden["secret-repo"] = true
	for name, want := range map[string]string{
		"acme-tool":    "is claimed by a hosted repository:",
		"acme-toool":   "is one edit from an internal name (claimed by a hosted repository)",
		"acme-shared":  "is claimed by hosted repository public-repo:",
		"acme-sharedd": `one edit from internal name "acme-shared" (claimed by hosted public-repo)`,
	} {
		r := reason(name)
		if !strings.Contains(r, want) || strings.Contains(r, "secret-repo") || name == "acme-toool" && strings.Contains(r, "acme-tool\"") {
			t.Errorf("%s: %q, want %q and nothing hidden", name, r, want)
		}
	}
}
