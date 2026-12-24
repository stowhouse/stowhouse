package lockfile

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// readGoSum reads go.sum: "module version hash" lines, a version ending in
// "/go.mod" for the go.mod file alone. Both are asked about, since a proxy
// judges every file of a module version alike; so go.sum may name versions
// whose code no build uses. It does not say where a module is from.
func readGoSum(b []byte, r *result) error {
	n := 0
	for line := range strings.Lines(string(b)) {
		n++
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || !strings.HasPrefix(f[2], "h1:") {
			return fmt.Errorf("line %d: not \"module version h1:hash\"", n)
		}
		if err := r.add(f[0], strings.TrimSuffix(f[1], "/go.mod")); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return nil
}

var (
	// requirement is a requirement's project, extras and what follows.
	requirement = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	// pinned is a version specifier that one version meets.
	pinned = regexp.MustCompile(`^\(?\s*===?\s*([^\s,*()]+)\s*\)?$`)
	// optionStart is where a requirement's own options start.
	optionStart = regexp.MustCompile(`\s--?[a-z]`)
)

// readRequirements reads a requirements.txt as pip-compile, uv or poetry
// write one: "name==version" lines, with or without hashes. It names no
// registry for a package.
func readRequirements(b []byte, r *result) error {
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	n := 0
	var logical strings.Builder
	first := 0
	for line := range strings.Lines(text) {
		n++
		line = strings.TrimSuffix(line, "\n")
		if logical.Len() == 0 {
			first = n
		}
		// A comment is the whole line, or follows white space.
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") {
			line = ""
		} else if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if s, more := strings.CutSuffix(line, `\`); more {
			logical.WriteString(s + " ")
			continue
		}
		logical.WriteString(line)
		if err := readRequirement(strings.TrimSpace(logical.String()), first, r); err != nil {
			return fmt.Errorf("line %d: %w", first, err)
		}
		logical.Reset()
	}
	return readRequirement(strings.TrimSpace(logical.String()), first, r)
}

func readRequirement(line string, n int, r *result) error {
	if line == "" {
		return nil
	}
	if strings.HasPrefix(line, "-") {
		// Without its value: an index URL may hold a password.
		opt, _, _ := strings.Cut(strings.Fields(line)[0], "=")
		what := fmt.Sprintf("line %d: %s", n, opt)
		switch opt {
		case "-r", "--requirement", "-c", "--constraint":
			return r.skip(what, "another file, which is not followed")
		case "-e", "--editable":
			return r.skip(what, local)
		case "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--no-index":
			return r.skip(what, "an index option; the packages are asked about as if they came from the repository")
		}
		return nil // --require-hashes and the like name no package.
	}
	m := requirement.FindStringSubmatch(line)
	if m == nil {
		// A path or a URL.
		return r.skip(fmt.Sprintf("line %d", n), "not a requirement by name")
	}
	name, rest := m[1], m[2]
	if strings.HasPrefix(rest, "@") {
		return r.skip(name, "from a URL")
	}
	rest, _, _ = strings.Cut(rest, ";") // The environment marker.
	if i := optionStart.FindStringIndex(rest); i != nil {
		rest = rest[:i[0]]
	}
	v := pinned.FindStringSubmatch(strings.TrimSpace(rest))
	switch {
	case v != nil:
		return r.add(name, v[1])
	case strings.ContainsAny(name+rest, `/\:`):
		return r.skip(fmt.Sprintf("line %d", n), "not a requirement by name")
	}
	return r.skip(name, "not pinned to one version")
}

// gemSpec is a gem of a Gemfile.lock: four spaces, its name and its
// version, with the platform when it is built for one.
var gemSpec = regexp.MustCompile(`^ {4}([A-Za-z0-9._-]+) \(([0-9A-Za-z._-]+)\)$`)

// readGemfile reads Bundler's Gemfile.lock. Its GEM sections list the gems
// of a source, one section each since Bundler 2.2, and GIT, PATH and
// PLUGIN SOURCE what is from elsewhere. A gem is followed, two spaces
// deeper, by its dependencies, which are listed themselves.
func readGemfile(b []byte, r *result) error {
	var section string
	var remotes []string
	sources, specs := false, false
	n := 0
	for line := range strings.Lines(strings.ReplaceAll(string(b), "\r\n", "\n")) {
		n++
		line = strings.TrimRight(line, " \n")
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "<<<<<<<"), strings.HasPrefix(line, "======="), strings.HasPrefix(line, ">>>>>>>"):
			return fmt.Errorf("line %d: a merge conflict", n)
		case line[0] != ' ':
			section, remotes, specs = line, nil, false
			sources = sources || line == "GEM" || line == "GIT" || line == "PATH" || line == "PLUGIN SOURCE"
			continue
		case section == "":
			return fmt.Errorf("line %d: it is in no section", n)
		case section != "GEM" && section != "GIT" && section != "PATH" && section != "PLUGIN SOURCE":
			continue // PLATFORMS, DEPENDENCIES, CHECKSUMS and the like.
		case line == "  specs:":
			specs = true
			continue
		case !specs:
			if u, ok := strings.CutPrefix(line, "  remote: "); ok {
				remotes = append(remotes, u)
			}
			continue
		case strings.HasPrefix(line, "      "):
			continue // A dependency.
		}
		m := gemSpec.FindStringSubmatch(line)
		if m == nil {
			return fmt.Errorf("line %d: not \"name (version)\"", n)
		}
		if err := r.gem(section, remotes, m[1], m[2]); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	if !sources {
		return errors.New("it has no GEM, GIT or PATH section")
	}
	return nil
}

// gem adds version, or skips it, of the gem name in section.
func (r *result) gem(section string, remotes []string, name, version string) error {
	switch {
	case section == "GIT":
		return r.skip(name, "from git")
	case section == "PATH":
		return r.skip(name, local)
	case section != "GEM":
		return r.skip(name, "from a plugin's source")
	case len(remotes) > 1:
		// Which of them it is from an old lockfile does not say.
		return r.skip(name, "from one of several sources")
	case len(remotes) == 0:
		return r.add(name, version)
	}
	return r.from(remotes[0], name, version)
}
