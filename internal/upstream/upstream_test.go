package upstream

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestResolveURL(t *testing.T) {
	tests := []struct {
		base, ref, want string
		wantErr         bool
	}{
		{base: "https://registry.npmjs.org", ref: "/express", want: "https://registry.npmjs.org/express"},
		{base: "https://registry.npmjs.org", ref: "express", want: "https://registry.npmjs.org/express"},
		{base: "https://registry.npmjs.org", ref: "/@types%2fnode", want: "https://registry.npmjs.org/@types%2fnode"},
		{base: "https://pypi.org/simple", ref: "/requests/", want: "https://pypi.org/simple/requests/"},
		{base: "https://pypi.org", ref: "/pypi/requests/json?x=1", want: "https://pypi.org/pypi/requests/json?x=1"},
		{base: "https://pypi.org", ref: "https://files.pythonhosted.org/packages/a/b.whl", want: "https://files.pythonhosted.org/packages/a/b.whl"},
		{base: "https://pypi.org", ref: "a:b/c", want: "https://pypi.org/a:b/c", wantErr: true},
		{base: "https://pypi.org", ref: "./a:b", want: "https://pypi.org/./a:b"},
		{base: "https://pypi.org", ref: "", wantErr: true},
		{base: "https://pypi.org", ref: "ftp://example.com/x", wantErr: true},
		{base: "https://pypi.org", ref: "file:///etc/passwd", wantErr: true},
		{base: "https://pypi.org", ref: "https://u@example.com/x", wantErr: true},
		{base: "https://pypi.org", ref: "https:///x", wantErr: true},
		{base: "https://pypi.org", ref: "/%zz", wantErr: true},
	}
	for _, tt := range tests {
		got, err := resolveURL(tt.base, tt.ref)
		if (err != nil) != tt.wantErr {
			t.Errorf("resolveURL(%q, %q) err = %v, wantErr %v", tt.base, tt.ref, err, tt.wantErr)
			continue
		}
		if err == nil && got != tt.want {
			t.Errorf("resolveURL(%q, %q) = %q, want %q", tt.base, tt.ref, got, tt.want)
		}
	}
}

func FuzzResolveURL(f *testing.F) {
	for _, s := range []string{"/express", "@types%2fnode", "https://files.pythonhosted.org/a.whl", "a:b", "http://u@h/", "//evil.example/x", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ref string) {
		got, err := resolveURL("https://registry.example", ref)
		if err != nil {
			return
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("resolved %q to unparsable %q: %v", ref, got, err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			t.Fatalf("resolved %q to %q", ref, got)
		}
		if !hasScheme(ref) && !strings.HasPrefix(got, "https://registry.example/") {
			t.Fatalf("relative %q escaped the base: %q", ref, got)
		}
	})
}

func TestNewValidates(t *testing.T) {
	good := testConfig()
	good.URL = "https://registry.example"
	opts := func(mut func(*Options)) Options {
		o := Options{Repo: "npm", Config: good, Blobs: nil, Meta: newFakeMeta()}
		o.Blobs = nopBlobs{}
		mut(&o)
		return o
	}
	tests := []struct {
		name string
		mut  func(*Options)
		ok   bool
	}{
		{"valid", func(*Options) {}, true},
		{"no repo", func(o *Options) { o.Repo = "" }, false},
		{"no blobs", func(o *Options) { o.Blobs = nil }, false},
		{"no meta", func(o *Options) { o.Meta = nil }, false},
		{"bad url", func(o *Options) { o.Config.URL = "registry.example" }, false},
		{"zero timeout", func(o *Options) { o.Config.Timeout = 0 }, false},
		{"zero threshold", func(o *Options) { o.Config.Breaker.FailureThreshold = 0 }, false},
		{"zero open_for", func(o *Options) { o.Config.Breaker.OpenFor = 0 }, false},
		{"negative ttl", func(o *Options) { o.Config.MetadataTTL = config.Duration(-time.Second) }, false},
	}
	for _, tt := range tests {
		c, err := New(opts(tt.mut))
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v", tt.name, err)
		}
		if err == nil && (c.userAgent != "stowhouse/dev" || c.Repo() != "npm") {
			t.Errorf("%s: user agent %q repo %q", tt.name, c.userAgent, c.Repo())
		}
	}
}

func TestStatusError(t *testing.T) {
	tests := []struct {
		code        int
		unavailable bool
	}{{500, true}, {503, true}, {429, true}, {403, false}, {400, false}}
	for _, tt := range tests {
		err := error(&StatusError{URL: "https://x", Code: tt.code})
		if errors.Is(err, ErrUnavailable) != tt.unavailable {
			t.Errorf("%d: Is(ErrUnavailable) = %v", tt.code, !tt.unavailable)
		}
	}
}

func TestBreaker(t *testing.T) {
	clk := &clock{t: t0}
	var changes []transition
	b := newBreaker(2, 10*time.Second, clk.Now, func(from, to BreakerState) {
		changes = append(changes, transition{from, to})
	})
	call := func(failed bool) error {
		done, err := b.acquire()
		if err != nil {
			return err
		}
		done(failed)
		done(!failed) // a second call is ignored
		return nil
	}
	steps := []struct {
		name    string
		advance time.Duration
		failed  bool
		wantErr bool
		want    BreakerState
	}{
		{name: "failure 1", failed: true, want: BreakerClosed},
		{name: "success resets", want: BreakerClosed},
		{name: "failure 1 again", failed: true, want: BreakerClosed},
		{name: "failure 2 opens", failed: true, want: BreakerOpen},
		{name: "refused while open", advance: 9 * time.Second, wantErr: true, want: BreakerOpen},
		{name: "probe fails", advance: time.Second, failed: true, want: BreakerOpen},
		{name: "refused again", advance: 5 * time.Second, wantErr: true, want: BreakerOpen},
		{name: "probe succeeds", advance: 5 * time.Second, want: BreakerClosed},
	}
	for _, s := range steps {
		clk.Advance(s.advance)
		err := call(s.failed)
		if (err != nil) != s.wantErr || (err != nil && !errors.Is(err, ErrBreakerOpen)) {
			t.Fatalf("%s: err %v", s.name, err)
		}
		if got := b.State(); got != s.want {
			t.Fatalf("%s: state %s, want %s", s.name, got, s.want)
		}
	}
	if len(changes) != 5 {
		t.Errorf("transitions %v", changes)
	}

	// Half-open admits one probe at a time; a request sent while closed that
	// finishes after the breaker opened changes nothing.
	b = newBreaker(1, time.Second, clk.Now, nil)
	late, _ := b.acquire()
	_ = call(true)
	late(false)
	if b.State() != BreakerOpen {
		t.Fatalf("late success closed the breaker")
	}
	clk.Advance(time.Second)
	probe, err := b.acquire()
	if err != nil || b.State() != BreakerHalfOpen {
		t.Fatalf("probe: %v %s", err, b.State())
	}
	if _, err := b.acquire(); !errors.Is(err, ErrBreakerOpen) {
		t.Fatalf("second request while probing: %v", err)
	}
	probe(false)
	if b.State() != BreakerClosed {
		t.Fatalf("after probe: %s", b.State())
	}
	if BreakerState(9).String() != "BreakerState(9)" || BreakerHalfOpen.String() != "half-open" {
		t.Error("String")
	}
}

func TestGroupPanicAndCancel(t *testing.T) {
	var g group[int]
	if _, _, err := g.do(context.Background(), "k", func(context.Context) (int, error) { panic("boom") }); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("panic: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	release := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		_, started, err := g.do(context.Background(), "k", func(ctx context.Context) (int, error) {
			<-release
			return 1, ctx.Err()
		})
		if !started || err != nil {
			t.Errorf("leader: started %v err %v", started, err)
		}
		close(finished)
	}()
	for {
		g.mu.Lock()
		n := len(g.calls)
		g.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if _, started, err := g.do(ctx, "k", nil); !errors.Is(err, context.Canceled) || started {
		t.Fatalf("cancelled follower: %v %v", started, err)
	}
	close(release)
	<-finished
}
