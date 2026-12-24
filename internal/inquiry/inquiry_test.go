package inquiry

import (
	"errors"
	"testing"
)

// TestOnce: a value is loaded once for each key of an Inquiry, an error
// too, and by another Inquiry again.
func TestOnce(t *testing.T) {
	_, q := With(t.Context(), Options{})
	_, other := With(t.Context(), Options{})
	loads := 0
	fail := errors.New("down")
	load := func() (any, error) { loads++; return loads, fail }
	type key struct{ n int }
	for i, tt := range []struct {
		q    *Inquiry
		key  any
		want int
	}{{q, key{1}, 1}, {q, key{1}, 1}, {q, key{2}, 2}, {other, key{1}, 3}, {q, 1, 4}, {q, key{2}, 2}} {
		if v, err := tt.q.Once(tt.key, load); v != tt.want || !errors.Is(err, fail) {
			t.Errorf("%d: %v, %v; want %d", i, v, err, tt.want)
		}
	}
}
