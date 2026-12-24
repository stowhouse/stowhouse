package licence

import (
	_ "embed" // the SPDX identifier lists
	"fmt"
	"strings"
)

// The SPDX License List identifiers, generated from the list's published
// JSON by internal/tools/spdxlist (`make spdx-list`) and committed. The
// first line of each file names the list version.
var (
	//go:embed licenses.txt
	licencesTxt string
	//go:embed exceptions.txt
	exceptionsTxt string
)

var (
	// ListVersion is the SPDX License List version the embedded
	// identifiers come from, for example "3.29.0".
	ListVersion string
	// licenceIDs and exceptionIDs map a lower-case identifier to its
	// spelling in the list.
	licenceIDs   map[string]string
	exceptionIDs map[string]string
)

func init() {
	var err error
	var excVersion string
	if ListVersion, licenceIDs, err = loadList(licencesTxt); err != nil {
		panic("licence: licenses.txt: " + err.Error())
	}
	if excVersion, exceptionIDs, err = loadList(exceptionsTxt); err != nil {
		panic("licence: exceptions.txt: " + err.Error())
	}
	if excVersion != ListVersion {
		panic(fmt.Sprintf("licence: licenses.txt is list %s, exceptions.txt %s", ListVersion, excVersion))
	}
}

// loadList reads a generated list: a first comment line
// "# SPDX License List <version> ...", further comment lines, then one
// identifier per line.
func loadList(txt string) (string, map[string]string, error) {
	lines := strings.Split(strings.TrimSuffix(txt, "\n"), "\n")
	const prefix = "# SPDX License List "
	if !strings.HasPrefix(lines[0], prefix) {
		return "", nil, fmt.Errorf("first line %q does not name the list version", lines[0])
	}
	version, _, _ := strings.Cut(strings.TrimPrefix(lines[0], prefix), " ")
	ids := make(map[string]string, len(lines))
	for _, l := range lines[1:] {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if l == "" || strings.ContainsAny(l, " \t") {
			return "", nil, fmt.Errorf("bad identifier line %q", l)
		}
		ids[strings.ToLower(l)] = l
	}
	if len(ids) == 0 {
		return "", nil, fmt.Errorf("no identifiers")
	}
	return version, ids, nil
}

// LookupLicence returns the list's spelling of the licence identifier id,
// matched case-insensitively as the SPDX specification requires, and
// whether the list has it.
func LookupLicence(id string) (string, bool) {
	s, ok := licenceIDs[strings.ToLower(id)]
	return s, ok
}

// LookupException returns the list's spelling of the licence exception
// identifier id, matched case-insensitively, and whether the list has it.
func LookupException(id string) (string, bool) {
	s, ok := exceptionIDs[strings.ToLower(id)]
	return s, ok
}

// gnuDeprecated are the licences whose deprecated bare identifier
// ("GPL-2.0") the SPDX list replaced with an "-only" and an "-or-later"
// identifier. Matching treats the bare form as "-only" and the bare form
// with "+" as "-or-later", as the list's deprecation notes say.
var gnuDeprecated = map[string]bool{
	"AGPL-1.0": true, "AGPL-3.0": true,
	"GFDL-1.1": true, "GFDL-1.2": true, "GFDL-1.3": true,
	"GPL-1.0": true, "GPL-2.0": true, "GPL-3.0": true,
	"LGPL-2.0": true, "LGPL-2.1": true, "LGPL-3.0": true,
}

// deprecatedWith maps the deprecated identifiers that name a licence with
// an exception built in to the expression the SPDX list replaced them
// with. The list's JSON publishes no replacement field, so the table is
// checked by hand against the list's deprecation notes, and a test keeps
// every such identifier in licenses.txt mapped. The licence version is the
// one the bare deprecated identifier normalizes to (GPL-2.0 is
// GPL-2.0-only) except where the list's note names "or later".
var deprecatedWith = map[string]Licence{
	"GPL-2.0-with-autoconf-exception":  {ID: "GPL-2.0-only", Exception: "Autoconf-exception-2.0"},
	"GPL-2.0-with-bison-exception":     {ID: "GPL-2.0-only", Exception: "Bison-exception-2.2"},
	"GPL-2.0-with-classpath-exception": {ID: "GPL-2.0-only", Exception: "Classpath-exception-2.0"},
	"GPL-2.0-with-font-exception":      {ID: "GPL-2.0-only", Exception: "Font-exception-2.0"},
	"GPL-2.0-with-GCC-exception":       {ID: "GPL-2.0-only", Exception: "GCC-exception-2.0"},
	"GPL-3.0-with-autoconf-exception":  {ID: "GPL-3.0-only", Exception: "Autoconf-exception-3.0"},
	"GPL-3.0-with-GCC-exception":       {ID: "GPL-3.0-only", Exception: "GCC-exception-3.1"},
	"eCos-2.0":                         {ID: "GPL-2.0-or-later", Exception: "eCos-exception-2.0"},
	"wxWindows":                        {ID: "LGPL-2.0-or-later", Exception: "WxWindows-exception-3.1"},
}

// canonical returns the licence l is matched as: a deprecated identifier
// with a built-in exception becomes its replacement licence WITH that
// exception (an exception l states itself wins), then the GNU identifier
// is normalized (see normalize).
func canonical(l Licence) Licence {
	if r, ok := deprecatedWith[l.ID]; ok {
		if l.Exception == "" {
			l.Exception = r.Exception
		}
		l.ID = r.ID
	}
	l.ID, l.Plus = normalize(l.ID, l.Plus)
	if gnuFamily(l.ID) != "" {
		// "-or-later" already says "+"; "-only" has none.
		l.Plus = false
	}
	return l
}

// gnuFamily returns the GNU licence version a normalized identifier
// belongs to ("GPL-3.0" for GPL-3.0-only and GPL-3.0-or-later), or "".
func gnuFamily(id string) string {
	for _, suffix := range []string{"-only", "-or-later"} {
		if base, ok := strings.CutSuffix(id, suffix); ok && gnuDeprecated[base] {
			return base
		}
	}
	return ""
}

// normalize returns the identifier and "+" flag a licence is matched by:
// a deprecated GNU identifier becomes its "-only" or "-or-later"
// replacement, and "X-only+" becomes "X-or-later". Other identifiers are
// returned as they are.
func normalize(id string, plus bool) (string, bool) {
	base, only := strings.CutSuffix(id, "-only")
	switch {
	case gnuDeprecated[id] && plus, only && gnuDeprecated[base] && plus:
		return base + "-or-later", false
	case gnuDeprecated[id]:
		return id + "-only", false
	}
	return id, plus
}
