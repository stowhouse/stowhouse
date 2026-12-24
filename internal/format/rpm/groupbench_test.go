package rpm

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

// BenchmarkGroupMerge builds a group's snapshot from one member of 25,000
// packages (a Fedora updates repository), with and without the 6,000
// advisories (30 MiB) and 500 package groups about them, and reports the
// most heap a build held and what the snapshot keeps.
func BenchmarkGroupMerge(b *testing.B) {
	const packages, advisories = 25_000, 6_000
	pkgs := make([]rpmPkg, packages)
	for i := range pkgs {
		pkgs[i] = rpmPkg{fmt.Sprintf("pkg%d", i), "0", fmt.Sprintf("1.%d", i), "1.fc40"}
	}
	var updates, groups strings.Builder
	for i := range advisories {
		var own []rpmPkg
		for j := range 15 {
			own = append(own, pkgs[(i*15+j)%packages])
		}
		updates.WriteString(advisory(fmt.Sprintf("FEDORA-2026-%d", i), strings.Repeat(fmt.Sprintf("Update %d fixes a defect. ", i), 60), own...))
	}
	for i := range 500 {
		var own []string
		for j := range 40 {
			own = append(own, pkgs[(i*40+j)%packages].name)
		}
		groups.WriteString(compsGroup(fmt.Sprintf("group-%d", i), "Group", own...))
	}
	base := repo(pkgs...)
	for name, files := range map[string]map[string][]byte{
		"packages":            base,
		"packages_and_extras": withDocs(base, map[string]string{"updateinfo": "<updates>" + updates.String() + "</updates>", "group_gz": comps(groups.String())}),
	} {
		b.Run(name, func(b *testing.B) {
			m := &mergeMember{name: "p", proxy: true, files: files}
			f := newMergeGroup(b, "", m)
			peak, kept := uint64(0), uint64(0)
			for b.Loop() {
				f.h = groupOf(b, format.Member{Name: "p", Type: config.TypeProxy, Format: config.FormatRPM, Handler: m.fake})
				p, k := heapOf(func() {
					if rec := f.get(repomdFile); rec.Code != http.StatusOK {
						b.Fatalf("repomd.xml = %d: %s", rec.Code, rec.Body)
					}
				})
				peak, kept = max(peak, p), max(kept, k)
			}
			b.ReportMetric(float64(peak)/(1<<20), "peak-MiB")
			b.ReportMetric(float64(kept)/(1<<20), "kept-MiB")
			if name != "packages" {
				b.ReportMetric(float64(updates.Len())/(1<<20), "updateinfo-MiB")
			}
		})
	}
}

// heapOf returns the most heap in use over that before fn, sampled while fn
// runs, and what is left of it after.
func heapOf(fn func()) (peak, kept uint64) {
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	before := ms.HeapAlloc
	stop, done := make(chan struct{}), make(chan uint64)
	go func() {
		top := uint64(0)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			top = max(top, ms.HeapAlloc)
			select {
			case <-stop:
				done <- top
				return
			case <-tick.C:
			}
		}
	}()
	fn()
	close(stop)
	top := <-done
	runtime.GC()
	runtime.ReadMemStats(&ms)
	return top - min(top, before), ms.HeapAlloc - min(ms.HeapAlloc, before)
}
