package credcache

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestCache covers what the credential sources share: refresh inside the
// window, a survived failure reported once, no use past the expiry, and
// Drop by value and age.
func TestCache(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	n, survived := 0, 0
	var fail error
	c := New(Options[int]{
		Now: func() time.Time { return now },
		Fetch: func(context.Context) (int, time.Time, error) {
			if fail != nil {
				return 0, time.Time{}, fail
			}
			n++
			return n, now.Add(time.Hour), nil
		},
		OnError: func(error) { survived++ },
	})
	want := func(step string, v int) {
		t.Helper()
		if got, err := c.Get(t.Context()); err != nil || got != v {
			t.Fatalf("%s: Get = %d, %v, want %d", step, got, err, v)
		}
	}
	want("first", 1)
	now = now.Add(54 * time.Minute)
	want("before the window", 1)
	now = now.Add(2 * time.Minute)
	want("inside the window", 2)

	c.Drop(func(v int, age time.Duration) bool { return v == 2 && age >= time.Minute })
	want("too young to drop", 2)
	now = now.Add(time.Minute)
	c.Drop(func(v int, age time.Duration) bool { return v == 2 && age >= time.Minute })
	want("dropped", 3)

	fail = errors.New("down")
	now = now.Add(56 * time.Minute)
	want("a failed refresh", 3)
	if survived != 1 {
		t.Errorf("OnError was called %d times", survived)
	}
	now = now.Add(4 * time.Minute)
	if v, err := c.Get(t.Context()); !errors.Is(err, fail) {
		t.Errorf("past the expiry: Get = %d, %v", v, err)
	}
}

// TestGetWithExpiry: the expiry is that of the value returned.
func TestGetWithExpiry(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	c := New(Options[int]{
		Now:   func() time.Time { return now },
		Fetch: func(context.Context) (int, time.Time, error) { return 1, now.Add(time.Hour), nil },
	})
	first := now.Add(time.Hour)
	for _, step := range []struct {
		pass time.Duration
		want time.Time
	}{{0, first}, {30 * time.Minute, first}, {28 * time.Minute, first.Add(58 * time.Minute)}} {
		now = now.Add(step.pass)
		if _, expires, err := c.GetWithExpiry(t.Context()); err != nil || !expires.Equal(step.want) {
			t.Errorf("after %s: expiry %s, %v, want %s", step.pass, expires, err, step.want)
		}
	}
}
