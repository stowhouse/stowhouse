package inspect

import (
	"debug/buildinfo"
	"io"
	"regexp"
	"strings"
)

// goRelease is the version of a released Go toolchain as a binary records
// it.
var goRelease = regexp.MustCompile(`^go(\d+\.\d+)(\.\d+)?$`)

// maxGoModules bounds the modules read from one binary.
const maxGoModules = 10000

// goBinary reads the build information the Go toolchain writes into a
// binary (ELF, Mach-O or PE): the main module, when it has a version, every
// dependency (as replaced, when a replacement has a version) and the
// standard library at the toolchain's version. A file that is no Go binary
// holds none.
func goBinary(p string, r io.ReaderAt) (out []Component) {
	// debug/buildinfo and the object file readers under it take hostile
	// input, but a slice out of range in a format this rarely exercised is
	// not worth an inspection: the binary is then no Go binary.
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	info, err := buildinfo.Read(r)
	if err != nil {
		return nil
	}
	add := func(name, version string) {
		if len(out) >= maxGoModules || !okField(name, version) || version == "(devel)" || strings.ContainsAny(name, " \t") {
			return
		}
		out = append(out, Component{Type: typeGo, Name: name, Version: version, PURL: purl(typeGo, name, version), Path: p})
	}
	if m := goRelease.FindStringSubmatch(info.GoVersion); m != nil {
		patch := m[2]
		if patch == "" {
			patch = ".0"
		}
		add("stdlib", m[1]+patch)
	}
	add(info.Main.Path, info.Main.Version)
	for _, d := range info.Deps {
		if d == nil {
			continue
		}
		if d.Replace != nil && d.Replace.Version != "" {
			d = d.Replace
		}
		add(d.Path, d.Version)
	}
	return out
}
