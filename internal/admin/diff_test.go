package admin

import (
	"slices"
	"strings"
	"testing"
)

func TestDiffLines(t *testing.T) {
	tests := []struct {
		name, a, b string
		want       []string // Op + Text per line
	}{
		{"both empty", "", "", []string{}},
		{"added", "", "x\ny", []string{"+x", "+y"}},
		{"removed", "x\ny", "", []string{"-x", "-y"}},
		{"same", "x\ny", "x\ny", []string{" x", " y"}},
		{"changed middle", "a\nb\nc", "a\nB\nc", []string{" a", "-b", "+B", " c"}},
		{"inserted", "a\nc", "a\nb\nc", []string{" a", "+b", " c"}},
		{"deleted", "a\nb\nc", "a\nc", []string{" a", "-b", " c"}},
		{"moved", "a\nb\nc", "b\nc\na", []string{"-a", " b", " c", "+a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := diffLines(tt.a, tt.b)
			got := make([]string, len(d))
			for i, l := range d {
				got[i] = l.Op + l.Text
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("diff = %q, want %q", got, tt.want)
			}
			checkDiff(t, d, tt.a, tt.b)
		})
	}
}

// TestDiffLinesLarge checks the guard: past maxDiffCells the diff is still
// a correct one.
func TestDiffLinesLarge(t *testing.T) {
	var a, b []string
	for i := range 3000 {
		a = append(a, strings.Repeat("a", i%7))
		b = append(b, strings.Repeat("b", i%5))
	}
	checkDiff(t, diffLines(strings.Join(a, "\n"), strings.Join(b, "\n")), strings.Join(a, "\n"), strings.Join(b, "\n"))
}

// checkDiff checks d turns a into b: its old side is a, its new side b.
func checkDiff(t *testing.T, d []DiffLine, a, b string) {
	t.Helper()
	var old, cur []string
	for _, l := range d {
		if l.Op != DiffAdded {
			old = append(old, l.Text)
		}
		if l.Op != DiffRemoved {
			cur = append(cur, l.Text)
		}
	}
	if strings.Join(old, "\n") != a || strings.Join(cur, "\n") != b {
		t.Errorf("diff does not turn the old text into the new one")
	}
}
