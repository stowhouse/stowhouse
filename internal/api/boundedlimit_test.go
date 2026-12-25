package api

import (
	"math"
	"testing"
)

func TestBoundedLimit(t *testing.T) {
	for n, want := range map[int64]int{
		0:                 0,
		1:                 1,
		MaxPageLimit:      MaxPageLimit,
		MaxPageLimit + 1:  MaxPageLimit + 1,
		math.MaxInt32 + 2: MaxPageLimit + 1,
		math.MaxInt64:     MaxPageLimit + 1,
	} {
		if got := boundedLimit(n); got != want {
			t.Errorf("boundedLimit(%d) = %d, want %d", n, got, want)
		}
	}
}
