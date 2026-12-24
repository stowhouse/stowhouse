package apt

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

// BenchmarkGroupMerge builds a group's snapshot from one member the size
// of Debian's main (64,000 binary and 38,000 source packages), with and
// without its Sources, and reports the most heap a build held and what the
// snapshot keeps.
func BenchmarkGroupMerge(b *testing.B) {
	sum := func(i int) string { return hexSum(fmt.Sprint(i)) }
	var packages, sources strings.Builder
	for i := range 64_000 {
		fmt.Fprintf(&packages, "Package: pkg%d\nVersion: 1.%d-1\nArchitecture: amd64\nMaintainer: Debian Maintainers <m%d@example.org>\nInstalled-Size: %d\nDepends: libc6 (>= 2.36), libpkg%d (= 1.%d-1), pkg%d-common\n"+
			"Description: package number %d does something\nDescription-md5: %.32s\nHomepage: https://www.example.org/%d\nTag: role::program, use::%d\nSection: misc\nPriority: optional\nFilename: pool/main/p/pkg%d/pkg%d_1.%d-1_amd64.deb\nSize: %d\nMD5sum: %.32s\nSHA256: %s\n\n",
			i, i, i%900, i, i, i, i, i, sum(i+1), i, i%90, i, i, i, i, sum(i+2), sum(i))
	}
	for i := range 38_000 {
		var md5, sha strings.Builder
		for j, f := range []string{"-1.dsc", ".orig.tar.xz", "-1.debian.tar.xz"} {
			fmt.Fprintf(&md5, " %.32s %d src%d_1.%d%s\n", sum(3*i+j), i, i, i, f)
			fmt.Fprintf(&sha, " %s %d src%d_1.%d%s\n", sum(3*i+j), i, i, i, f)
		}
		fmt.Fprintf(&sources, "Package: src%d\nBinary: pkg%d, pkg%d-common, libpkg%d\nVersion: 1.%d-1\nMaintainer: Debian Maintainers <m%d@example.org>\nBuild-Depends: debhelper-compat (= 13), libpkg%d-dev, pkg-config, python3:any\nArchitecture: any all\nStandards-Version: 4.6.2\nFormat: 3.0 (quilt)\nFiles:\n%s"+
			"Vcs-Browser: https://salsa.example.org/src%d\nVcs-Git: https://salsa.example.org/src%d.git\nChecksums-Sha256:\n%sHomepage: https://www.example.org/%d\nPackage-List: \n pkg%d deb misc optional arch=any\n libpkg%d deb libs optional arch=any\nTestsuite: autopkgtest\nDirectory: pool/main/s/src%d\nPriority: extra\nSection: misc\n\n",
			i, i, i, i, i, i%900, i, md5.String(), i, i, sha.String(), i, i, i, i)
	}
	for name, indexes := range map[string]map[string]string{
		"packages":            {mainPackages: packages.String()},
		"packages_and_source": {mainPackages: packages.String(), mainSources: sources.String()},
	} {
		b.Run(name, func(b *testing.B) {
			m := &mergeMember{name: "debian", proxy: true, indexes: indexes}
			g := newMergeGroup(b, "", m)
			peak, kept := uint64(0), uint64(0)
			for b.Loop() {
				g.remount(b, m)
				p, k := heapOf(func() {
					if code, body := g.get("dists/bookworm/InRelease"); code != http.StatusOK {
						b.Fatalf("InRelease = %d: %s", code, body)
					}
				})
				peak, kept = max(peak, p), max(kept, k)
			}
			b.ReportMetric(float64(peak)/(1<<20), "peak-MiB")
			b.ReportMetric(float64(kept)/(1<<20), "kept-MiB")
			b.ReportMetric(float64(len(indexes[mainSources]))/(1<<20), "sources-MiB")
		})
	}
}

// remount serves the group from a new handler, which has no snapshot.
func (g *mergeGroup) remount(t testing.TB, m *mergeMember) {
	t.Helper()
	g.h = g.build(testMembers{m.name: format.Member{Name: m.name, Type: config.TypeProxy, Format: config.FormatApt, Handler: m.fake}})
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
