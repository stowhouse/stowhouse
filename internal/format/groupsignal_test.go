package format

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
)

func TestGroupSignals(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if GroupRead(r, "a") {
		t.Error("an unmarked request is a group read")
	}
	r = r.WithContext(auth.WithReadAuthorized(r.Context(), "a", "g"))
	if !GroupRead(r, "a") || GroupRead(r, "b") {
		t.Error("GroupRead does not follow the mark")
	}

	if GroupProbe(r, "a") {
		t.Error("a group read is a probe without the mark")
	}
	plain := httptest.NewRequestWithContext(WithGroupProbe(t.Context()), http.MethodHead, "/", nil)
	if GroupProbe(plain, "a") {
		t.Error("a request no group read-authorized is a probe")
	}
	pr := r.WithContext(WithGroupProbe(r.Context()))
	if !GroupProbe(pr, "a") || GroupProbe(pr, "b") {
		t.Error("GroupProbe does not follow the marks")
	}

	hdr := http.Header{}
	if Claimed(hdr) {
		t.Error("claimed without the header")
	}
	SetClaimed(hdr)
	if !Claimed(hdr) {
		t.Error("not claimed")
	}
	SetList(hdr, HeaderRefusedVersions, nil)
	if hdr.Get(HeaderRefusedVersions) != "" {
		t.Error("an empty list set the header")
	}
	SetList(hdr, HeaderRefusedVersions, []string{"1.0.0", "a,b", "x y"})
	SetList(hdr, HeaderRefusedFiles, []string{"f.whl"})
	SetList(hdr, HeaderRefusedPackages, []string{"numpy"})
	SetList(hdr, HeaderUpstreamPatterns, []string{"-acme-*"})
	got := List(hdr, HeaderRefusedVersions)
	if len(got) != 3 || !got["1.0.0"] || !got["a,b"] || !got["x y"] {
		t.Errorf("List = %v from %q", got, hdr.Get(HeaderRefusedVersions))
	}
	hdr.Add(HeaderRefusedVersions, "%zz,,ok")
	if got := List(hdr, HeaderRefusedVersions); got["%zz"] || !got["ok"] || got[""] {
		t.Errorf("malformed values: %v", got)
	}
	hdr.Set("X-Other", "1")
	StripInternalHeaders(hdr)
	if len(hdr) != 1 || hdr.Get("X-Other") != "1" {
		t.Errorf("after strip: %v", hdr)
	}
}

func TestMemoryBudget(t *testing.T) {
	var none *MemoryBudget
	if err := none.Acquire(t.Context(), 1<<40, 0); err != nil || none.Used() != 0 {
		t.Errorf("nil budget: %v", err)
	}
	none.Release(5)

	b := NewMemoryBudget(10)
	if err := b.Acquire(t.Context(), 0, 0); err != nil || b.Used() != 0 {
		t.Errorf("zero: %v %d", err, b.Used())
	}
	if err := b.Acquire(t.Context(), 11, time.Hour); !errors.Is(err, ErrMemoryBusy) {
		t.Errorf("more than the whole budget: %v", err)
	}
	if err := b.Acquire(t.Context(), 6, 0); err != nil {
		t.Fatal(err)
	}
	if err := b.Acquire(t.Context(), 5, 10*time.Millisecond); !errors.Is(err, ErrMemoryBusy) {
		t.Errorf("no room: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.Acquire(ctx, 5, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- b.Acquire(t.Context(), 5, 5*time.Second) }()
	time.Sleep(10 * time.Millisecond)
	b.Release(2) // still not enough room for 5: the waiter keeps waiting
	b.Release(4)
	if err := <-done; err != nil {
		t.Errorf("waiter: %v", err)
	}
	if b.Used() != 5 {
		t.Errorf("used %d, want 5", b.Used())
	}
	b.Release(0)
	b.Release(5)
	if b.Used() != 0 {
		t.Errorf("used %d, want 0", b.Used())
	}
}

// FuzzList round-trips SetList through List and checks List never panics
// on a header it did not write.
func FuzzList(f *testing.F) {
	f.Add("1.0.0", "a,b")
	f.Add("%zz", "")
	f.Fuzz(func(t *testing.T, a, raw string) {
		hdr := http.Header{}
		hdr.Set("X-Raw", raw)
		_ = List(hdr, "X-Raw")
		if a == "" {
			return
		}
		SetList(hdr, HeaderRefusedVersions, []string{a})
		if got := List(hdr, HeaderRefusedVersions); len(got) != 1 || !got[a] {
			t.Errorf("SetList(%q) read back as %v", a, got)
		}
	})
}
