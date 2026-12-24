package licence

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	apacheURL = "https://www.apache.org/licenses/LICENSE-2.0.txt"
	cpe       = "GPL-2.0-only WITH Classpath-exception-2.0"
)

func TestFromNameURL(t *testing.T) {
	for _, tt := range []struct {
		name, url string
		want      string // "" for unknown
		why       string
	}{
		// As POMs on Maven Central spell them.
		{"The Apache Software License, Version 2.0", "http://www.apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0", ""},
		{"Apache License, Version 2.0", "https://www.apache.org/licenses/LICENSE-2.0", "Apache-2.0", ""},
		{" The  Apache\n License, Version 2.0 ", "", "Apache-2.0", ""},
		{"Eclipse Public License - v 2.0", "https://www.eclipse.org/org/documents/epl-2.0/EPL-2.0.txt", "EPL-2.0", ""},
		{"Eclipse Public License v2.0", "https://www.eclipse.org/legal/epl-v20.html", "EPL-2.0", ""},
		{"Eclipse Public License v. 2.0", "", "EPL-2.0", ""},
		{"Eclipse Public License 1.0", "http://www.eclipse.org/legal/epl-v10.html", "EPL-1.0", ""},
		{"EPL 1.0", "https://opensource.org/licenses/eclipse-1.0.php", "EPL-1.0", ""},
		{"Eclipse Distribution License - v 1.0", "http://www.eclipse.org/org/documents/edl-v10.php", "BSD-3-Clause", ""},
		{"BSD License 3", "http://opensource.org/licenses/BSD-3-Clause", "BSD-3-Clause", ""},
		{"The MIT License", "http://opensource.org/licenses/MIT", "MIT", ""},
		{"The MIT License", "https://projectlombok.org/LICENSE", "MIT", ""},
		{"MIT-0", "https://spdx.org/licenses/MIT-0.html", "MIT-0", ""},
		{"MPL 1.1", "https://www.mozilla.org/en-US/MPL/1.1/", "MPL-1.1", ""},
		{"LGPL 2.1", "https://www.gnu.org/licenses/lgpl-2.1.html", "LGPL-2.1-only", ""},
		{"GNU LESSER GENERAL PUBLIC LICENSE, Version 2.1", "https://www.gnu.org/licenses/old-licenses/lgpl-2.1.en.html", "LGPL-2.1-only", ""},
		{"GNU General Public License, version 2 with the GNU Classpath Exception", "https://www.gnu.org/software/classpath/license.html", cpe, ""},
		{"CDDL + GPLv2 with classpath exception", "https://oss.oracle.com/licenses/CDDL+GPL-1.1", "CDDL-1.1 OR " + cpe, ""},
		{"Public Domain, per Creative Commons CC0", "http://creativecommons.org/publicdomain/zero/1.0/", "CC0-1.0", ""},
		// SPDX expressions, as such.
		{"MIT OR Apache-2.0", "", "MIT OR Apache-2.0", ""},
		{"Apache-2.0", apacheURL, "Apache-2.0", ""},
		{"Plexus", "https://github.com/dom4j/dom4j/blob/master/LICENSE", "Plexus", ""},
		// The URL alone, and completing a name.
		{"", apacheURL, "Apache-2.0", ""},
		{"Apache License", apacheURL, "Apache-2.0", ""},
		{"The BSD License", "https://opensource.org/licenses/BSD-2-Clause", "BSD-2-Clause", ""},
		{"LGPL", "https://opensource.org/licenses/LGPL-2.1", "LGPL-2.1-only", ""},
		// The name wins where the URL's page is the same for both.
		{"GPL-2.0-or-later", "https://www.gnu.org/licenses/gpl-2.0.html", "GPL-2.0-or-later", ""},
		{cpe, "https://www.gnu.org/licenses/gpl-2.0.html", cpe, ""},
		// The URL never adds a permission to what the name says.
		{"GPL-2.0-only", "https://www.gnu.org/software/classpath/license.html", "GPL-2.0-only", ""},

		// Unknown: no name or URL says which licence it is.
		{"", "", "", "neither a name nor a URL"},
		{"", "https://example.org/LICENSE", "", "not one of a known licence"},
		{"BSD License", "", "", "does not say which version"},
		{"BSD License", "https://jdbc.postgresql.org/about/license.html", "", "does not say which version"},
		{"BSD License", apacheURL, "", "does not say which version"},
		{"CDDL + GPLv2 with classpath exception", "https://glassfish.dev.java.net/nonav/public/CDDL+GPL.html", "", "does not say which version"},
		{"GNU General Public License", "https://www.gnu.org/licenses/gpl.html", "", "does not say which version"},
		{"BSD", "http://www.opensource.org/licenses/bsd-license.php", "", "does not say which version"},
		{"Public Domain", "http://creativecommons.org/licenses/publicdomain", "", "not a known licence name"},
		{"Indiana University Extreme! Lab Software License, vesion 1.1.1", "", "", "not a known licence name"},
		// Never by likeness, nor by a URL that a name does not agree with.
		{"Apache License, Version 2.0 with Commons Clause", apacheURL, "", "not a known licence name"},
		{"Not the MIT License", "https://opensource.org/licenses/MIT", "", "not a known licence name"},
		{"GPL-3.0-only", "https://opensource.org/licenses/MIT", "", "are different licences"},
		{"The MIT License", "https://www.gnu.org/licenses/gpl-3.0.html", "", "are different licences"},
		{"LGPL 2.1", "https://www.gnu.org/licenses/gpl-2.0.html", "", "are different licences"},
		{"MIT", "https://opensource.org/licenses/MIT@evil.example", "MIT", ""}, // An unknown URL says nothing.
		{"", "https://opensource.org.evil.example/licenses/MIT", "", "not one of a known licence"},
		{"", "ftp://opensource.org/licenses/MIT", "", "not one of a known licence"},
	} {
		got, err := FromNameURL(tt.name, tt.url)
		if got != tt.want || (err == nil) != (tt.want != "") || err != nil && !strings.Contains(err.Error(), tt.why) {
			t.Errorf("FromNameURL(%q, %q) = %q, %v; want %q (%s)", tt.name, tt.url, got, err, tt.want, tt.why)
		}
	}
}

func TestFromText(t *testing.T) {
	for in, want := range map[string]string{
		" MIT ": "MIT", "Apache 2.0": "Apache-2.0", "http://www.apache.org/licenses/LICENSE-2.0": "Apache-2.0", "BSD": "", "": "", "Proprietary": "",
	} {
		if got, err := FromText(in); got != want || (err == nil) != (want != "") {
			t.Errorf("FromText(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// TestNameTables checks what the tables must hold for the reading to be
// safe: keys in the form they are looked up by, values that are licences,
// and no copyleft name read as anything but a licence of its family.
func TestNameTables(t *testing.T) {
	ids := func(s string) []string {
		e, err := Parse(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
		}
		var out []string
		for _, l := range e.Licences() {
			out = append(out, l.ID)
		}
		return out
	}
	copyleft := func(key, value string) {
		for _, fam := range []string{"agpl", "lgpl", "gpl", "affero", "lesser", "library general"} {
			if !strings.Contains(key, fam) {
				continue
			}
			want := map[string]string{"agpl": "AGPL-", "affero": "AGPL-", "lgpl": "LGPL-", "lesser": "LGPL-", "library general": "LGPL-", "gpl": "GPL-"}[fam]
			if !slices.ContainsFunc(ids(value), func(id string) bool { return strings.HasPrefix(id, want) }) {
				t.Errorf("%q is %q, not a licence of the %s family", key, value, want)
			}
			return
		}
	}
	for k, v := range textIDs {
		if nameKey(k) != k {
			t.Errorf("name %q is never looked up: its key is %q", k, nameKey(k))
		}
		if _, err := Parse(k); err == nil && !strings.EqualFold(k, v) {
			t.Errorf("name %q is an SPDX expression itself", k)
		}
		if _, ok := openNames[k]; ok {
			t.Errorf("name %q is in both tables", k)
		}
		ids(v)
		copyleft(k, v)
	}
	for k, v := range urlIDs {
		if got, ok := urlKey("https://www." + k + "/"); !ok || got != k {
			t.Errorf("URL %q is never looked up: its key is %q", k, got)
		}
		ids(v)
		copyleft(k, v)
	}
	urls := slices.Collect(maps.Values(urlIDs))
	for k, vs := range openNames {
		if nameKey(k) != k {
			t.Errorf("open name %q is never looked up", k)
		}
		for _, v := range vs {
			if !slices.Contains(urls, v) && urlID("https://opensource.org/licenses/"+v) != v {
				t.Errorf("open name %q: no URL is %q", k, v)
			}
			copyleft(k, v)
		}
	}
}
