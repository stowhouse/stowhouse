package evaluate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/policy"
)

type oneRepo struct{ h http.Handler }

func (o oneRepo) Repository(string) (Repository, bool) {
	return Repository{Config: config.Repository{Name: "npm", Format: config.FormatNPM, Type: "proxy"}, Handler: o.h}, true
}

func items(t *testing.T, coords ...string) []Item {
	t.Helper()
	var out []Item
	for _, c := range coords {
		i, err := ParseItem(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, i)
	}
	return out
}

// callers returns the callers with tokens of these names.
func callers(t *testing.T, names ...string) []Caller {
	t.Helper()
	cfg := &config.Config{}
	for _, n := range names {
		cfg.Auth.Tokens = append(cfg.Auth.Tokens, config.Token{Name: n, SHA256: auth.Hash("stw_" + n), Repositories: []string{"*"}, Scopes: []string{config.ScopeRead}})
	}
	a, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var out []Caller
	for _, n := range names {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, nil)
		r.Header.Set("Authorization", "Bearer stw_"+n)
		id, err := a.Authenticate(r)
		if err != nil || id.Name() != n {
			t.Fatalf("%s: %q, %v", n, id.Name(), err)
		}
		out = append(out, Caller{Identity: id})
	}
	return out
}

// One principal cannot take every slot: its request over MaxCallerRequests
// is refused while another's is evaluated.
func TestEvaluateCallerBound(t *testing.T) {
	who := callers(t, "greedy", "other")
	synctest.Test(t, func(t *testing.T) {
		s := New(oneRepo{http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })}, nil)
		req := Request{Repo: "npm", Items: items(t, "npm:a@1.0.0")}
		done := make(chan error)
		for range MaxCallerRequests {
			go func() {
				_, err := s.Evaluate(t.Context(), who[0], req)
				done <- err
			}()
		}
		synctest.Wait()
		if _, err := s.Evaluate(t.Context(), who[0], req); !errors.Is(err, ErrBusy) {
			t.Errorf("one more request of the principal: %v, want ErrBusy", err)
		}
		if _, err := s.Evaluate(t.Context(), who[1], req); err != nil {
			t.Errorf("a request of another principal: %v", err)
		}
		for range MaxCallerRequests {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
		if len(s.callers) != 0 || len(s.slots) != 0 {
			t.Errorf("%d principals and %d slots are still held", len(s.callers), len(s.slots))
		}
	})
}

// A 2xx without an evaluation is no answer: nothing was judged.
func TestEvaluateNothingJudged(t *testing.T) {
	s := New(oneRepo{http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}, nil)
	got, err := s.Evaluate(t.Context(), Caller{}, Request{Repo: "npm", Items: items(t, "npm:a@1.0.0")})
	if err != nil || got[0].Outcome != Unknown {
		t.Errorf("= %+v, %v; want unknown", got, err)
	}
}

// A request over MaxRequests waits a moment and is then refused, and one
// that uses up its time gets an answer for every version all the same.
func TestEvaluateBounds(t *testing.T) {
	who := callers(t, "a", "b")
	synctest.Test(t, func(t *testing.T) {
		// The upstream never answers: a handler ends when its context does.
		s := New(oneRepo{http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })}, nil)
		req := Request{Repo: "npm", Items: items(t, "npm:a@1.0.0", "npm:b@1.0.0", "npm:c@1.0.0", "npm:d@1.0.0", "npm:e@1.0.0", "npm:f@1.0.0")}
		type answer struct {
			res []Result
			err error
		}
		done := make(chan answer, MaxRequests)
		start := time.Now()
		for n := range MaxRequests {
			go func() {
				res, err := s.Evaluate(t.Context(), who[n%2], req)
				done <- answer{res, err}
			}()
		}
		synctest.Wait()
		if _, err := s.Evaluate(t.Context(), Caller{}, req); !errors.Is(err, ErrBusy) {
			t.Errorf("a request over the limit: %v, want ErrBusy", err)
		}
		if d := time.Since(start); d != slotWait {
			t.Errorf("it was refused after %s, want %s", d, slotWait)
		}
		for range MaxRequests {
			a := <-done
			if a.err != nil || len(a.res) != len(req.Items) {
				t.Fatalf("a request that ran out of time: %d results, %v", len(a.res), a.err)
			}
			for n, r := range a.res {
				if r.Outcome != Unknown || r.Reason != noTime || r.Coordinates != req.Items[n].String() || r.Rules == nil {
					t.Errorf("result %d = %+v, want unknown for lack of time", n, r)
				}
			}
		}
		if d := time.Since(start); d != Timeout {
			t.Errorf("the requests took %s, want %s", d, Timeout)
		}
	})
}

// A client that leaves ends the evaluation and frees its slot.
func TestEvaluateClientGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(oneRepo{http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })}, nil)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		if _, err := s.Evaluate(ctx, Caller{}, Request{Repo: "npm", Items: items(t, "npm:a@1.0.0")}); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
		if d := time.Since(start); d != time.Second || len(s.slots) != 0 {
			t.Errorf("ended after %s with %d slots taken", d, len(s.slots))
		}
	})
}

func FuzzParseItem(f *testing.F) {
	for _, s := range []string{"npm:@types/node@22.0.0", "maven:org.slf4j:slf4j-api@2.0.16#slf4j-api-2.0.16.jar", "oci:a/b@sha256:00",
		"apt:hello@2.10-3#pool/main/h/hello/hello_2.10-3_amd64.deb", "go:golang.org/x/net@v0.30.0", "pypi:x@1#../..", "rpm:a@1#%2e%2e/b.rpm"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		i, err := ParseItem(s)
		if err != nil {
			return
		}
		again, err := ParseItem(i.String())
		if err != nil || again != i {
			t.Fatalf("%q reads as %+v, which reads as %+v, %v", s, i, again, err)
		}
		if p, ok := i.path(); ok {
			u, err := url.Parse("http://stowhouse.invalid/repository/r/" + p)
			if err != nil {
				t.Fatalf("%q makes the path %q: %v", s, p, err)
			}
			if segs := strings.Split(u.Path, "/"); slices.Contains(segs, "..") || slices.Contains(segs, ".") {
				t.Fatalf("%q leaves the mount: %s", s, p)
			}
		}
	})
}

// A waiver that kept a finding from counting is named with the version and
// the rule, allowed or refused, once however many files it is for.
func TestVerdictNamesWaivers(t *testing.T) {
	rule := func(name string, v policy.Verdict, waivers ...string) policy.RuleResult {
		return policy.RuleResult{Rule: name, Outcome: v, Verdict: v, Waivers: waivers}
	}
	a := &asker{}
	allowed := policy.Result{Verdict: policy.Allow, Rules: []policy.RuleResult{rule("scan", policy.Allow, "w1", "w2"), rule("age", policy.Allow)}}
	refused := policy.Result{Verdict: policy.Deny, Rule: "scan", Rules: []policy.RuleResult{rule("scan", policy.Deny, "w2")}}
	if r := a.verdict(Allowed, []policy.Result{allowed, allowed}); !slices.Equal(r.Waivers, []string{"w1", "w2"}) || !slices.Equal(r.Rules[0].Waivers, []string{"w1", "w2"}) || r.Rules[1].Waivers != nil || r.Approvals != nil {
		t.Errorf("allowed = %+v", r)
	}
	if r := a.verdict(Refused, []policy.Result{refused}); !slices.Equal(r.Waivers, []string{"w2"}) || !slices.Equal(r.Rules[0].Waivers, []string{"w2"}) {
		t.Errorf("refused = %+v", r)
	}
}

// TestVerdictHidesWaivers: a caller who may not read every repository is not
// told which waiver applies, as with any other approval.
func TestVerdictHidesWaivers(t *testing.T) {
	a := &asker{c: Caller{Limited: true}}
	got := a.verdict(Allowed, []policy.Result{{Rules: []policy.RuleResult{{Rule: "vulns", Outcome: policy.Allow, Reason: "1 waived", Waivers: []string{"sec-7"}}}}})
	if len(got.Waivers) != 0 || len(got.Rules) != 1 || len(got.Rules[0].Waivers) != 0 {
		t.Errorf("= %+v, want no waiver named", got)
	}
}
