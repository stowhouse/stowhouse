package rubygems

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/policy"
)

// benchVersions returns a versions file the size of rubygems.org's: 200,000
// gems, 1,900,000 versions and 25 MB. STOWHOUSE_BENCH_GEM_VERSIONS names a
// real one to read instead.
func benchVersions(b *testing.B) []byte {
	b.Helper()
	if file := os.Getenv("STOWHOUSE_BENCH_GEM_VERSIONS"); file != "" {
		text, err := os.ReadFile(file) //nolint:gosec // The benchmark's caller names it.
		if err != nil {
			b.Fatal(err)
		}
		return text
	}
	var out bytes.Buffer
	out.WriteString("created_at: 2026-12-01T00:00:04Z\n---\n")
	for i := range 200_000 {
		fmt.Fprintf(&out, "gem-%06d ", i)
		for v := range 9 {
			fmt.Fprintf(&out, "%d.%d.0,", v, i%10)
		}
		fmt.Fprintf(&out, "9.0 %032x\n", i)
	}
	return out.Bytes()
}

// BenchmarkVersions measures one build of the served versions file, with
// 5,000 gems that have refused versions, as OSV's records are.
func BenchmarkVersions(b *testing.B) {
	text := benchVersions(b)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		names, _, err := namesOf(bytes.NewReader(text))
		if err != nil {
			b.Fatal(err)
		}
		ask := map[string]bool{}
		for i := 0; i < len(names); i += len(names) / 5000 {
			ask[names[i]] = true
		}
		all, err := allVersions(bytes.NewReader(text), ask)
		if err != nil {
			b.Fatal(err)
		}
		refused := map[string]map[string]bool{}
		for name, v := range all {
			refused[name] = map[string]bool{v[0]: true}
		}
		f := &lister{excluded: func(string) bool { return false }, screened: &policy.Screened{Versions: refused}, seen: map[string][]string{}, had: counter{}}
		if _, err := makeCatalog([]io.Reader{bytes.NewReader(text)}, f.take); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDerived measures making the names and the marshalled indexes.
func BenchmarkDerived(b *testing.B) {
	c, err := makeCatalog([]io.Reader{bytes.NewReader(benchVersions(b))}, wholly)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.makeDerived(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRestrict measures what a reader of some gems costs each time.
func BenchmarkRestrict(b *testing.B) {
	c, err := makeCatalog([]io.Reader{bytes.NewReader(benchVersions(b))}, wholly)
	if err != nil {
		b.Fatal(err)
	}
	h := &HostedHandler{}
	h.restricted.Max = maxRestricted
	for b.Loop() {
		if _, err := c.restrict(context.Background(), &h.restricted, func(n string) bool { return strings.HasPrefix(n, "a") }); err != nil {
			b.Fatal(err)
		}
	}
}
