package client

import (
	"errors"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/generic"
	"github.com/stowhouse/stowhouse/internal/latest"
)

// Spec names files of one repository: one file, or those a pattern
// matches.
type Spec struct {
	Repo string
	// Path is the one file's, "" for a pattern.
	Path string
	// Glob is nil for one file.
	Glob *Glob
}

func (s Spec) String() string {
	if s.Glob != nil {
		return s.Repo + "/" + s.Glob.Base + s.Glob.Pattern
	}
	return s.Repo + "/" + s.Path
}

// Glob is a pattern below a fixed folder. In it "*" and "?" stand for
// characters of one name and "**", as a whole segment, for any number of
// folders, none included. Nothing else is special, and names that start with
// a dot are names as any other.
type Glob struct {
	// Base is the folder before the first wildcard, "" or ending in "/".
	Base string
	// Pattern is matched with a path below Base.
	Pattern string
	escaped string
}

// ParseSpec reads REPO/PATH, REPO/PATTERN or REPO/FOLDER/, which is
// everything below the folder. A path that does not say what it is, such as
// one with an empty segment, which a variable that is not set leaves behind,
// is refused and never read as something wider.
func ParseSpec(arg string) (Spec, error) {
	repo, path, _ := strings.Cut(arg, "/")
	if err := checkRepo(repo); err != nil {
		return Spec{}, fmt.Errorf("%q: %w", arg, err)
	}
	if path == "" {
		return Spec{}, fmt.Errorf("%q names a repository and no file: %s/** is everything in it", arg, repo)
	}
	folder, isFolder := strings.CutSuffix(path, "/")
	if err := checkSegments(folder); err != nil {
		return Spec{}, fmt.Errorf("%q: %w", arg, err)
	}
	switch {
	case isFolder && hasWildcard(folder):
		return Spec{}, fmt.Errorf("%q: a folder with a wildcard in its name: end the pattern in /** for what is below", arg)
	case isFolder:
		return Spec{Repo: repo, Glob: everything(folder + "/")}, nil
	case !hasWildcard(path):
		return Spec{Repo: repo, Path: path}, nil
	}
	g, err := newGlob(path)
	if err != nil {
		return Spec{}, fmt.Errorf("%q: %w", arg, err)
	}
	return Spec{Repo: repo, Glob: g}, nil
}

func checkRepo(repo string) error {
	if repo == "" || repo == "." || repo == ".." || strings.ContainsAny(repo, `*?\%`) {
		return errors.New("it must start with the name of one repository, as in REPO/PATH")
	}
	return nil
}

// checkSegments refuses a path that a client, a proxy or the server would
// resolve to another one.
func checkSegments(path string) error {
	for s := range strings.SplitSeq(path, "/") {
		switch {
		case s == "":
			return errors.New("the path has an empty segment")
		case s == "." || s == "..":
			return fmt.Errorf("the path has a %q segment", s)
		case strings.ContainsAny(s, "\\\x00"):
			return errors.New("the path has a backslash or NUL")
		}
	}
	return nil
}

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }

// newGlob splits path, which has a wildcard, before its first one.
func newGlob(path string) (*Glob, error) {
	at := strings.LastIndexByte(path[:strings.IndexAny(path, "*?")], '/') + 1
	g := &Glob{Base: path[:at], Pattern: path[at:], escaped: escapeClasses(path[at:])}
	return g, config.ValidatePathPattern(g.escaped)
}

// everything matches all files below base.
func everything(base string) *Glob {
	return &Glob{Base: base, Pattern: config.AnySegments, escaped: config.AnySegments}
}

// exactly matches the one file at path, which has no wildcard.
func exactly(path string) *Glob {
	at := strings.LastIndexByte(path, '/') + 1
	return &Glob{Base: path[:at], Pattern: path[at:], escaped: escapeClasses(path[at:])}
}

// escapeClasses escapes what is special in config's patterns, which are
// path.Match's, and not here.
func escapeClasses(s string) string {
	return strings.NewReplacer("[", `\[`, "]", `\]`).Replace(s)
}

// Match reports whether rel, a path below Base, matches.
func (g *Glob) Match(rel string) bool { return config.MatchPathPattern(g.escaped, rel) }

// enters reports whether something below the folder dir, a path below Base
// without the "/" at its end, can match.
func (g *Glob) enters(dir string) bool {
	segs, dirs := strings.Split(g.escaped, "/"), strings.Split(dir, "/")
	for i, d := range dirs {
		switch {
		case i < len(segs) && segs[i] == config.AnySegments:
			return true
		case i+1 >= len(segs) || !config.MatchPathPattern(segs[i], d):
			return false
		}
	}
	return true
}

// prefix is what every match starts with, Base included: what the server is
// asked for.
func (g *Glob) prefix() string {
	if i := strings.IndexAny(g.Pattern, "*?"); i >= 0 {
		return g.Base + g.Pattern[:i]
	}
	return g.Base + g.Pattern
}

// repositoryPath is where clients ask for a file of a repository.
func repositoryPath(repo, path string) string {
	return "/repository/" + latest.EscapePath(repo) + "/" + latest.EscapePath(path)
}

// checkStorable refuses a path no generic repository takes, before anything
// is sent.
func checkStorable(path string) error {
	p, err := generic.ParsePath(latest.EscapePath(path))
	if err == nil && p.Dir {
		err = errors.New("it names a folder")
	}
	return err
}
