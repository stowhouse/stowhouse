package api

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestVEXBounds: a document that would cover too much is refused, before its
// findings are looked at, and a statement names only so many fixes.
func TestVEXBounds(t *testing.T) {
	b := &vexBuilder{waivers: &liveWaivers{}, trust: &vexTrust{}, examined: maxVEXExamined - 1}
	s := &Service{}
	if err := s.vexAdd(t.Context(), b, make([]vexFinding, 1)); err != nil {
		t.Errorf("at the bound: %v", err)
	}
	if err := s.vexAdd(t.Context(), b, make([]vexFinding, 1)); !errors.Is(err, errVEXTooLarge) {
		t.Errorf("past the bound: %v", err)
	}
	st := &vexStatement{waiver: &Waiver{ID: "w", Expires: time.Unix(0, 0)}, fixes: map[string]bool{}}
	if got := vexAction(st); got != "Risk accepted until 1970-01-01T00:00:00Z (waiver w)" {
		t.Errorf("action = %q", got)
	}
	for i := range maxVEXFixes + 2 {
		st.fixes[fmt.Sprintf("p%02d 1", i)] = true
	}
	if got := vexAction(st); !strings.HasSuffix(got, "(waiver w). Fixed in p00 1, p01 1, p02 1, p03 1, p04 1, p05 1, p06 1, p07 1, p08 1, p09 1 and 2 more") {
		t.Errorf("action = %q", got)
	}
}
