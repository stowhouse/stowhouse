package conda

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// benchRepodata returns a repodata.json.zst: the file the environment
// variable names (conda-forge's linux-64 has 842,000 records), or a
// generated one of 20,000 records.
func benchRepodata(b *testing.B) []byte {
	b.Helper()
	if p := os.Getenv("STOWHOUSE_BENCH_CONDA_REPODATA"); p != "" {
		raw, err := os.ReadFile(p) //nolint:gosec // Whoever runs the benchmark names the file.
		if err != nil {
			b.Fatal(err)
		}
		return raw
	}
	var doc strings.Builder
	doc.WriteString(`{"info":{"subdir":"linux-64"},"packages":{},"packages.conda":{`)
	for i := range 20_000 {
		if i > 0 {
			doc.WriteByte(',')
		}
		fmt.Fprintf(&doc, `"pkg%d-1.%d-0.conda":{"build":"0","build_number":0,"depends":["libgcc >=13","python >=3.11,<3.12.0a0"],"license":"MIT","md5":"%032x","name":"pkg%d","sha256":"%064x","size":%d,"subdir":"linux-64","timestamp":1700000000000,"version":"1.%d"}`,
			i/10, i%10, i, i/10, i, i, i%10)
	}
	doc.WriteString("}}")
	return fakeupstream.Zstd(b, []byte(doc.String()))
}

// BenchmarkRepodata reads a repodata.json into a catalog, writes it
// without every tenth record and looks a package up.
func BenchmarkRepodata(b *testing.B) {
	raw := benchRepodata(b)
	open := func() io.Reader {
		r, err := openDoc(bytes.NewReader(raw), true)
		if err != nil {
			b.Fatal(err)
		}
		return r
	}
	b.ReportAllocs()
	for b.Loop() {
		start := time.Now()
		cat, err := buildCatalog(open())
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms/catalog")
		keep := newBits(cat.ordinals)
		for i := range cat.ordinals {
			if i%10 != 0 {
				keep.set(i)
			}
		}
		start = time.Now()
		n := 0
		if err := cat.each(func(files []entry) error { n += len(files); return nil }); err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms/each")
		start = time.Now()
		s, err := newServed("linux-64", func(w *repodataWriter) error { return filterRepodata(open(), w, keep) })
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms/write")
		b.ReportMetric(float64(n), "records")
		b.ReportMetric(float64(cat.dropped), "dropped")
		b.ReportMetric(float64(s.size), "zst-bytes")
		b.ReportMetric(float64(s.openSize), "json-bytes")
		_ = s.f.Close()
		_ = cat.f.Close()
	}
}
