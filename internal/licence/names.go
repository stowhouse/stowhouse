package licence

import (
	"fmt"
	"slices"
	"strings"
)

// Licences in free text (ADR 0090). A Maven POM names its licence by a
// name and a URL that nothing checks, and an SBOM may repeat such a name.
// The tables below say which SPDX licence a name or a URL is. They are
// reviewed by hand and matched whole: a name that is not listed is
// unknown, whatever it contains, because a guess could read a licence the
// operator denies as one the operator allows. To add a row, the name or
// the page behind the URL must identify exactly one licence and version.

// textIDs maps a licence's name, as nameKey spells it, to its SPDX
// expression. A GNU licence named by its version alone is read as "-only",
// as PyPI's classifiers are: deny entries match every form of the version,
// and an allow entry for "-or-later" then does not match what did not say
// it.
var textIDs = map[string]string{
	"apache 2":                                        "Apache-2.0",
	"apache 2.0":                                      "Apache-2.0",
	"apache 2.0 license":                              "Apache-2.0",
	"apache v2":                                       "Apache-2.0",
	"apache v2.0":                                     "Apache-2.0",
	"apache license 2":                                "Apache-2.0",
	"apache license 2.0":                              "Apache-2.0",
	"apache license v2":                               "Apache-2.0",
	"apache license v2.0":                             "Apache-2.0",
	"apache license, 2.0":                             "Apache-2.0",
	"apache license version 2.0":                      "Apache-2.0",
	"apache license, version 2":                       "Apache-2.0",
	"apache license, version 2.0":                     "Apache-2.0",
	"apache license, version 2.0 (apache-2.0)":        "Apache-2.0",
	"apache license - version 2.0":                    "Apache-2.0",
	"apache public license 2.0":                       "Apache-2.0",
	"apache software license 2.0":                     "Apache-2.0",
	"apache software license - version 2.0":           "Apache-2.0",
	"apache software license version 2.0":             "Apache-2.0",
	"apache software license, version 2.0":            "Apache-2.0",
	"asf 2.0":                                         "Apache-2.0",
	"asl 2.0":                                         "Apache-2.0",
	"apache software license, version 1.1":            "Apache-1.1",
	"apache license, version 1.1":                     "Apache-1.1",
	"mit license":                                     "MIT",
	"mit license (mit)":                               "MIT",
	"mit-license":                                     "MIT",
	"expat license":                                   "MIT",
	"mit no attribution license (mit-0)":              "MIT-0",
	"isc license":                                     "ISC",
	"bsd license 3":                                   "BSD-3-Clause",
	"bsd 2-clause":                                    "BSD-2-Clause",
	"bsd 2-clause license":                            "BSD-2-Clause",
	"bsd 2-clause \"simplified\" license":             "BSD-2-Clause",
	"2-clause bsd license":                            "BSD-2-Clause",
	"simplified bsd license":                          "BSD-2-Clause",
	"bsd 3-clause":                                    "BSD-3-Clause",
	"bsd 3-clause license":                            "BSD-3-Clause",
	"bsd 3-clause \"new\" or \"revised\" license":     "BSD-3-Clause",
	"3-clause bsd license":                            "BSD-3-Clause",
	"new bsd license":                                 "BSD-3-Clause",
	"modified bsd license":                            "BSD-3-Clause",
	"revised bsd license":                             "BSD-3-Clause",
	"edl 1.0":                                         "BSD-3-Clause",
	"eclipse distribution license - v 1.0":            "BSD-3-Clause",
	"eclipse distribution license v1.0":               "BSD-3-Clause",
	"eclipse distribution license v. 1.0":             "BSD-3-Clause",
	"epl 1.0":                                         "EPL-1.0",
	"eclipse public license 1.0":                      "EPL-1.0",
	"eclipse public license - v 1.0":                  "EPL-1.0",
	"eclipse public license v1.0":                     "EPL-1.0",
	"eclipse public license, version 1.0":             "EPL-1.0",
	"epl 2.0":                                         "EPL-2.0",
	"eclipse public license 2.0":                      "EPL-2.0",
	"eclipse public license - v 2.0":                  "EPL-2.0",
	"eclipse public license v2.0":                     "EPL-2.0",
	"eclipse public license v. 2.0":                   "EPL-2.0",
	"eclipse public license, version 2.0":             "EPL-2.0",
	"mpl 1.1":                                         "MPL-1.1",
	"mozilla public license 1.1":                      "MPL-1.1",
	"mozilla public license 1.1 (mpl 1.1)":            "MPL-1.1",
	"mozilla public license, version 1.1":             "MPL-1.1",
	"mpl 2.0":                                         "MPL-2.0",
	"mozilla public license 2.0":                      "MPL-2.0",
	"mozilla public license version 2.0":              "MPL-2.0",
	"mozilla public license, version 2.0":             "MPL-2.0",
	"cddl 1.0":                                        "CDDL-1.0",
	"cddl 1.1":                                        "CDDL-1.1",
	"common development and distribution license 1.0": "CDDL-1.0",
	"common development and distribution license 1.1": "CDDL-1.1",
	"common development and distribution license (cddl) version 1.0": "CDDL-1.0",
	"common development and distribution license (cddl) version 1.1": "CDDL-1.1",
	"common development and distribution license (cddl) v1.0":        "CDDL-1.0",
	"common development and distribution license (cddl) v1.1":        "CDDL-1.1",
	"boost software license 1.0":                                     "BSL-1.0",
	"boost software license, version 1.0":                            "BSL-1.0",
	"universal permissive license, version 1.0":                      "UPL-1.0",
	"unlicense":         "Unlicense",
	"cc0":               "CC0-1.0",
	"cc0 1.0 universal": "CC0-1.0",
	"public domain, per creative commons cc0": "CC0-1.0",
	"json license":                          "JSON",
	"elastic license 2.0":                   "Elastic-2.0",
	"server side public license, v 1":       "SSPL-1.0",
	"server side public license, version 1": "SSPL-1.0",
	"business source license 1.1":           "BUSL-1.1",

	"gpl 2.0":                                  "GPL-2.0-only",
	"gpl v2":                                   "GPL-2.0-only",
	"gplv2":                                    "GPL-2.0-only",
	"gnu general public license v2.0":          "GPL-2.0-only",
	"gnu general public license v2.0 only":     "GPL-2.0-only",
	"gnu general public license, version 2":    "GPL-2.0-only",
	"gnu general public license, version 2.0":  "GPL-2.0-only",
	"gnu general public license v2.0 or later": "GPL-2.0-or-later",
	"gplv2+":                                "GPL-2.0-or-later",
	"gpl 3.0":                               "GPL-3.0-only",
	"gpl v3":                                "GPL-3.0-only",
	"gplv3":                                 "GPL-3.0-only",
	"gnu general public license v3.0":       "GPL-3.0-only",
	"gnu general public license v3.0 only":  "GPL-3.0-only",
	"gnu general public license, version 3": "GPL-3.0-only",
	"gnu general public license, version 3.0":  "GPL-3.0-only",
	"gnu general public license v3.0 or later": "GPL-3.0-or-later",
	"gplv3+":                                 "GPL-3.0-or-later",
	"agpl 3.0":                               "AGPL-3.0-only",
	"agpl v3":                                "AGPL-3.0-only",
	"agplv3":                                 "AGPL-3.0-only",
	"gnu affero general public license v3":   "AGPL-3.0-only",
	"gnu affero general public license v3.0": "AGPL-3.0-only",
	"gnu affero general public license, version 3":     "AGPL-3.0-only",
	"gnu affero general public license v3.0 or later":  "AGPL-3.0-or-later",
	"gnu library general public license v2.1 or later": "LGPL-2.1-or-later",
	"lgpl 2.1":                               "LGPL-2.1-only",
	"lgpl v2.1":                              "LGPL-2.1-only",
	"lgplv2.1":                               "LGPL-2.1-only",
	"lgpl, version 2.1":                      "LGPL-2.1-only",
	"gnu lesser general public license v2.1": "LGPL-2.1-only",
	"gnu lesser general public license v2.1 only":             "LGPL-2.1-only",
	"gnu lesser general public license 2.1":                   "LGPL-2.1-only",
	"gnu lesser general public license, version 2.1":          "LGPL-2.1-only",
	"gnu lesser general public license v2.1 or later":         "LGPL-2.1-or-later",
	"gnu lesser general public license, version 2.1 or later": "LGPL-2.1-or-later",
	"lgpl 3.0":                               "LGPL-3.0-only",
	"lgpl v3":                                "LGPL-3.0-only",
	"lgplv3":                                 "LGPL-3.0-only",
	"gnu lesser general public license v3.0": "LGPL-3.0-only",
	"gnu lesser general public license, version 3":    "LGPL-3.0-only",
	"gnu lesser general public license, version 3.0":  "LGPL-3.0-only",
	"gnu lesser general public license v3.0 or later": "LGPL-3.0-or-later",

	"gpl2 w/ cpe":                        "GPL-2.0-only WITH Classpath-exception-2.0",
	"gplv2 with classpath exception":     "GPL-2.0-only WITH Classpath-exception-2.0",
	"gplv2 with the classpath exception": "GPL-2.0-only WITH Classpath-exception-2.0",
	"gnu general public license, version 2 with the gnu classpath exception":     "GPL-2.0-only WITH Classpath-exception-2.0",
	"gnu general public license (gpl), version 2, with the classpath exception":  "GPL-2.0-only WITH Classpath-exception-2.0",
	"gnu general public license, version 2 (gpl2), with the classpath exception": "GPL-2.0-only WITH Classpath-exception-2.0",
}

// urlIDs maps a licence page, as urlKey spells its URL, to its SPDX
// expression. Pages whose text changed or changes with the current version
// ("gnu.org/licenses/gpl.html", "opensource.org/licenses/bsd-license.php")
// are not here. urlID also reads the pages that SPDX and the OSI name by
// identifier.
var urlIDs = map[string]string{
	"apache.org/licenses/license-1.1":                     "Apache-1.1",
	"apache.org/licenses/license-1.1.txt":                 "Apache-1.1",
	"apache.org/licenses/license-2.0":                     "Apache-2.0",
	"apache.org/licenses/license-2.0.html":                "Apache-2.0",
	"apache.org/licenses/license-2.0.txt":                 "Apache-2.0",
	"opensource.org/licenses/apache2.0.php":               "Apache-2.0",
	"repository.jboss.org/licenses/apache-2.0.txt":        "Apache-2.0",
	"opensource.org/licenses/mit-license.php":             "MIT",
	"opensource.org/licenses/mit-license.html":            "MIT",
	"opensource.org/license/mit":                          "MIT",
	"opensource.org/license/bsd-2-clause":                 "BSD-2-Clause",
	"opensource.org/license/bsd-3-clause":                 "BSD-3-Clause",
	"eclipse.org/org/documents/edl-v10.php":               "BSD-3-Clause",
	"eclipse.org/org/documents/edl-v10.html":              "BSD-3-Clause",
	"eclipse.org/legal/epl-v10.html":                      "EPL-1.0",
	"eclipse.org/org/documents/epl-v10.php":               "EPL-1.0",
	"eclipse.org/org/documents/epl-v10.html":              "EPL-1.0",
	"opensource.org/licenses/eclipse-1.0.php":             "EPL-1.0",
	"eclipse.org/legal/epl-2.0":                           "EPL-2.0",
	"eclipse.org/legal/epl-v20.html":                      "EPL-2.0",
	"eclipse.org/org/documents/epl-2.0/epl-2.0.txt":       "EPL-2.0",
	"eclipse.org/org/documents/epl-2.0/epl-2.0.html":      "EPL-2.0",
	"mozilla.org/mpl/1.1":                                 "MPL-1.1",
	"mozilla.org/mpl/mpl-1.1.html":                        "MPL-1.1",
	"mozilla.org/en-us/mpl/1.1":                           "MPL-1.1",
	"mozilla.org/mpl/2.0":                                 "MPL-2.0",
	"mozilla.org/mpl/2.0/index.txt":                       "MPL-2.0",
	"mozilla.org/en-us/mpl/2.0":                           "MPL-2.0",
	"creativecommons.org/publicdomain/zero/1.0":           "CC0-1.0",
	"creativecommons.org/publicdomain/zero/1.0/legalcode": "CC0-1.0",
	"repository.jboss.org/licenses/cc0-1.0.txt":           "CC0-1.0",
	"unlicense.org":                                       "Unlicense",
	"boost.org/license_1_0.txt":                           "BSL-1.0",
	"json.org/license.html":                               "JSON",
	"oss.oracle.com/licenses/upl":                         "UPL-1.0",
	"glassfish.java.net/public/cddl+gpl_1_1.html":         "CDDL-1.1 OR GPL-2.0-only WITH Classpath-exception-2.0",
	"oss.oracle.com/licenses/cddl+gpl-1.1":                "CDDL-1.1 OR GPL-2.0-only WITH Classpath-exception-2.0",
	"gnu.org/software/classpath/license.html":             "GPL-2.0-only WITH Classpath-exception-2.0",
	"openjdk.org/legal/gplv2+ce.html":                     "GPL-2.0-only WITH Classpath-exception-2.0",
	"openjdk.java.net/legal/gplv2+ce.html":                "GPL-2.0-only WITH Classpath-exception-2.0",
	"gnu.org/licenses/gpl-2.0.html":                       "GPL-2.0-only",
	"gnu.org/licenses/gpl-2.0.txt":                        "GPL-2.0-only",
	"gnu.org/licenses/old-licenses/gpl-2.0.html":          "GPL-2.0-only",
	"gnu.org/licenses/old-licenses/gpl-2.0.en.html":       "GPL-2.0-only",
	"gnu.org/licenses/old-licenses/gpl-2.0.txt":           "GPL-2.0-only",
	"gnu.org/licenses/gpl-3.0.html":                       "GPL-3.0-only",
	"gnu.org/licenses/gpl-3.0.en.html":                    "GPL-3.0-only",
	"gnu.org/licenses/gpl-3.0.txt":                        "GPL-3.0-only",
	"gnu.org/licenses/agpl-3.0.html":                      "AGPL-3.0-only",
	"gnu.org/licenses/agpl-3.0.en.html":                   "AGPL-3.0-only",
	"gnu.org/licenses/agpl-3.0.txt":                       "AGPL-3.0-only",
	"gnu.org/licenses/lgpl-2.1.html":                      "LGPL-2.1-only",
	"gnu.org/licenses/lgpl-2.1.txt":                       "LGPL-2.1-only",
	"gnu.org/licenses/old-licenses/lgpl-2.1.html":         "LGPL-2.1-only",
	"gnu.org/licenses/old-licenses/lgpl-2.1.en.html":      "LGPL-2.1-only",
	"gnu.org/licenses/old-licenses/lgpl-2.1.txt":          "LGPL-2.1-only",
	"gnu.org/licenses/lgpl-3.0.html":                      "LGPL-3.0-only",
	"gnu.org/licenses/lgpl-3.0.en.html":                   "LGPL-3.0-only",
	"gnu.org/licenses/lgpl-3.0.txt":                       "LGPL-3.0-only",
}

// openNames are names, as nameKey spells them, that say which licence is
// meant but not its version or variant. Beside a URL that names one of the
// licences listed, the two together identify it; alone, or with any other
// URL, the licence is unknown.
var openNames = map[string][]string{
	"apache":                                apacheIDs,
	"apache license":                        apacheIDs,
	"apache software license":               apacheIDs,
	"asl":                                   apacheIDs,
	"bsd":                                   bsdIDs,
	"bsd license":                           bsdIDs,
	"cddl":                                  {"CDDL-1.0", "CDDL-1.1"},
	"cddl license":                          {"CDDL-1.0", "CDDL-1.1"},
	"cddl + gplv2 with classpath exception": {"CDDL-1.1 OR GPL-2.0-only WITH Classpath-exception-2.0"},
	"cddl+gpl license":                      {"CDDL-1.1 OR GPL-2.0-only WITH Classpath-exception-2.0"},
	"eclipse public license":                {"EPL-1.0", "EPL-2.0"},
	"epl":                                   {"EPL-1.0", "EPL-2.0"},
	"mozilla public license":                {"MPL-1.1", "MPL-2.0"},
	"mpl":                                   {"MPL-1.1", "MPL-2.0"},
	"gnu general public license":            {"GPL-2.0-only", "GPL-3.0-only"},
	"gpl":                                   {"GPL-2.0-only", "GPL-3.0-only"},
	"gnu affero general public license":     {"AGPL-3.0-only"},
	"agpl":                                  {"AGPL-3.0-only"},
	"gnu lesser general public license":     lgplIDs,
	"gnu lesser public license":             lgplIDs,
	"lgpl":                                  lgplIDs,
}

var (
	apacheIDs = []string{"Apache-1.1", "Apache-2.0"}
	bsdIDs    = []string{"BSD-2-Clause", "BSD-3-Clause"}
	lgplIDs   = []string{"LGPL-2.1-only", "LGPL-3.0-only"}
)

// nameKey is the form names are compared in: lower case, white space
// runs as one space, without a leading "the".
func nameKey(s string) string {
	return strings.TrimPrefix(strings.ToLower(strings.Join(strings.Fields(s), " ")), "the ")
}

// urlKey is the form URLs are compared in: lower case, without the http or
// https scheme, a leading "www." and a trailing slash. ok is false for
// anything else than an http or https URL.
func urlKey(s string) (key string, ok bool) {
	key = strings.ToLower(strings.TrimSpace(s))
	scheme, rest, found := strings.Cut(key, "://")
	if !found || scheme != "http" && scheme != "https" {
		return "", false
	}
	return strings.TrimSuffix(strings.TrimPrefix(rest, "www."), "/"), true
}

// urlID returns the SPDX expression of the licence page url, or "".
func urlID(url string) string {
	k, ok := urlKey(url)
	if !ok {
		return ""
	}
	if id := urlIDs[k]; id != "" {
		return id
	}
	// Pages named by identifier: spdx.org/licenses/MIT.html and
	// opensource.org/licenses/MIT.
	if id, ok := strings.CutPrefix(k, "spdx.org/licenses/"); ok {
		id = strings.TrimSuffix(strings.TrimSuffix(id, ".html"), ".json")
		id, _ = LookupLicence(id)
		return id
	}
	if id, ok := strings.CutPrefix(k, "opensource.org/licenses/"); ok {
		id, _ = LookupLicence(id)
		return id
	}
	return ""
}

// FromText returns the SPDX expression s stands for: s itself when it is
// one, else what the table of licence names or of licence URLs says. An
// error, wrapping ErrSyntax, means that it is not known.
func FromText(s string) (string, error) {
	s = strings.TrimSpace(s)
	_, err := Parse(s)
	if err == nil {
		return s, nil
	}
	if id := textIDs[nameKey(s)]; id != "" {
		return id, nil
	}
	if id := urlID(s); id != "" {
		return id, nil
	}
	return "", err
}

// FromNameURL returns the SPDX expression of a licence declared by a name
// and the URL of its text, either of which may be "", as a Maven POM's
// <license> does. An error says why it is not known.
//
// The name decides. The URL completes a name that leaves the version open
// (openNames) and stands in for a missing one. A URL that names another
// licence than the name does makes the declaration contradictory, and so
// unknown; one the tables do not have says nothing. For a GNU licence the
// two agree when they name the same version: its page is the same for
// "-only", "-or-later" and an added exception.
func FromNameURL(name, url string) (string, error) {
	name, url = strings.Join(strings.Fields(name), " "), strings.TrimSpace(url)
	byURL := urlID(url)
	if name == "" {
		switch {
		case byURL != "":
			return byURL, nil
		case url == "":
			return "", fmt.Errorf("it has neither a name nor a URL")
		}
		return "", fmt.Errorf("the URL %q is not one of a known licence", url)
	}
	if open, ok := openNames[nameKey(name)]; ok {
		if slices.Contains(open, byURL) {
			return byURL, nil
		}
		// "The BSD License" with the page of an identifier no table row
		// spells ("opensource.org/licenses/LGPL-2.1").
		for _, id := range open {
			if byURL != "" && sameLicence(id, byURL) {
				return id, nil
			}
		}
		return "", fmt.Errorf("%q does not say which version, and its URL %q does not either", name, url)
	}
	byName, err := FromText(name)
	if err != nil {
		return "", fmt.Errorf("%q is not a known licence name or SPDX expression", name)
	}
	if byURL != "" && !sameLicence(byName, byURL) {
		return "", fmt.Errorf("the name %q and the URL %q are different licences", name, url)
	}
	return byName, nil
}

// sameLicence reports whether the expressions a and b name the same
// licences: equal ones, or for a GNU licence any forms of one version.
func sameLicence(a, b string) bool {
	keys := func(s string) []string {
		e, err := Parse(s)
		if err != nil {
			return nil
		}
		var out []string
		for _, l := range e.Licences() {
			c := canonical(l)
			if fam := gnuFamily(c.ID); fam != "" {
				out = append(out, strings.ToLower(fam))
				continue
			}
			out = append(out, l.Key())
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	ka, kb := keys(a), keys(b)
	return len(ka) > 0 && slices.Equal(ka, kb)
}
