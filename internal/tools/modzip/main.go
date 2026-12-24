// Command modzip writes the module zip of a directory, with the library the
// go command creates module zips with, and the go.mod beside it: the two
// files a GOPROXY serves of a version (ADR 0095). clients/build.sh runs it on
// the Go client.
//
// It is a development tool: nothing in the stowhouse binary imports it.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/zip"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("modzip", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "the module's directory, with its go.mod (required)")
	version := fs.String("version", "", "the version, such as v1.2.3 (required)")
	out := fs.String("out", "", "path to write <out>.zip and <out>.mod at (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *version == "" || *out == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if err := write(*dir, *version, *out); err != nil {
		fmt.Fprintln(stderr, "modzip:", err)
		return 1
	}
	return 0
}

func write(dir, version, out string) (err error) {
	gomod, err := os.ReadFile(filepath.Join(dir, "go.mod")) //nolint:gosec // The directory the caller names.
	if err != nil {
		return err
	}
	m := module.Version{Path: modfile.ModulePath(gomod), Version: version}
	if err := module.Check(m.Path, m.Version); err != nil {
		if _, major, _ := module.SplitPathVersion(m.Path); semver.Compare(version, "v2") >= 0 && module.CheckPathMajor(version, major) != nil {
			return fmt.Errorf("%w: the module line of go.mod has to end in /%s for this version", err, semver.Major(version))
		}
		return err
	}
	f, err := os.Create(out + ".zip") //nolint:gosec // The file the caller names.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := zip.CreateFromDir(f, m, dir); err != nil {
		return err
	}
	return os.WriteFile(out+".mod", gomod, 0o644) //nolint:gosec // A public file.
}
