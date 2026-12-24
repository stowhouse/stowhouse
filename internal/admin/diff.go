package admin

import "strings"

// Diff line operations.
const (
	DiffSame    = " "
	DiffAdded   = "+"
	DiffRemoved = "-"
)

// DiffLine is one line of a line diff: a line both sides share, one only
// the new side has, or one only the old side has.
type DiffLine struct {
	// Op is DiffSame, DiffAdded or DiffRemoved.
	Op   string
	Text string
}

// maxDiffCells bounds the work of the LCS table. Specifications are small
// (the API caps bodies at 64 KiB), so this is only a guard: beyond it the
// diff removes every old line and adds every new one, which is still a
// correct diff, just not a minimal one.
const maxDiffCells = 4 << 20

// diffLines returns a minimal line diff turning a into b, by the longest
// common subsequence of their lines: the old side's lines (DiffSame and
// DiffRemoved) in order are a's, the new side's (DiffSame and DiffAdded)
// are b's. Where both sides change at one place, removals come before
// additions. An empty string has no lines.
func diffLines(a, b string) []DiffLine {
	x, y := splitLines(a), splitLines(b)
	out := make([]DiffLine, 0, max(len(x), len(y)))
	if len(x)*len(y) > maxDiffCells {
		for _, l := range x {
			out = append(out, DiffLine{DiffRemoved, l})
		}
		for _, l := range y {
			out = append(out, DiffLine{DiffAdded, l})
		}
		return out
	}
	// lcs[i][j] is the length of the LCS of x[i:] and y[j:].
	w := len(y) + 1
	lcs := make([]int, (len(x)+1)*w)
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i*w+j] = lcs[(i+1)*w+j+1] + 1
			} else {
				lcs[i*w+j] = max(lcs[(i+1)*w+j], lcs[i*w+j+1])
			}
		}
	}
	i, j := 0, 0
	for i < len(x) && j < len(y) {
		switch {
		case x[i] == y[j]:
			out = append(out, DiffLine{DiffSame, x[i]})
			i++
			j++
		case lcs[(i+1)*w+j] >= lcs[i*w+j+1]:
			out = append(out, DiffLine{DiffRemoved, x[i]})
			i++
		default:
			out = append(out, DiffLine{DiffAdded, y[j]})
			j++
		}
	}
	for ; i < len(x); i++ {
		out = append(out, DiffLine{DiffRemoved, x[i]})
	}
	for ; j < len(y); j++ {
		out = append(out, DiffLine{DiffAdded, y[j]})
	}
	return out
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
