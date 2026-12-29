package builds

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestCheckID: a build's name and number go into paths, logs and pages.
func TestCheckID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, number string
		ok           bool
	}{
		{"web", "42", true},
		{"team/web-app_2.x", "2026.12.01+abc-1", true},
		{"a/b/c/d", "v1", true},
		{"A", "A", true},
		{strings.Repeat("n", MaxNameBytes), strings.Repeat("1", MaxNumberBytes), true},

		{"", "42", false},
		{strings.Repeat("n", MaxNameBytes+1), "42", false},
		{"/web", "42", false},
		{"web/", "42", false},
		{"team//web", "42", false},
		// No part is a way out of where builds are.
		{"..", "42", false},
		{"team/../web", "42", false},
		{"team/.hidden", "42", false},
		{"-web", "42", false},
		{"web app", "42", false},
		{"web\n", "42", false},
		{"web+1", "42", false},
		{"wéb", "42", false},
		{"web?x=1", "42", false},
		{"web%2f..", "42", false},

		{"web", "", false},
		{"web", strings.Repeat("1", MaxNumberBytes+1), false},
		{"web", "4/2", false},
		{"web", "..", false},
		{"web", ".42", false},
		{"web", "+42", false},
		{"web", "-42", false},
		{"web", "4 2", false},
		{"web", "42\n", false},
		{"web", "42#x", false},
	} {
		err := checkID(tc.name, tc.number)
		if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrInvalid) {
			t.Errorf("checkID(%q, %q) = %v, want valid: %t", tc.name, tc.number, err, tc.ok)
		}
	}
}

func TestPrintable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		s     string
		limit int
		want  bool
	}{
		{"", 0, true},
		{"main", 4, true},
		{"main", 3, false},
		{"feature/ünïcödé 日本 🙂", 64, true},
		// The limit is in bytes.
		{"é", 1, false},
		{"é", 2, true},
		{"a\nb", 64, false},
		{"a\tb", 64, false},
		{"a\x00b", 64, false},
		{"a\x1b[31mb", 64, false},
		{"a\u202eb", 64, false}, // A right-to-left override.
		{"a\u200bb", 64, false}, // A zero-width space.
		{"a\ufeffb", 64, false}, // A byte order mark.
		{"a\xffb", 64, false},   // Not UTF-8.
		{"a\u00a0b", 64, false}, // A space that is not the space.
	} {
		if got := printable(tc.s, tc.limit); got != tc.want {
			t.Errorf("printable(%q, %d) = %t, want %t", tc.s, tc.limit, got, tc.want)
		}
	}
}

// TestCheckURL: the URL of a build is a link on a page.
func TestCheckURL(t *testing.T) {
	t.Parallel()
	long := "https://ci.example.com/" + strings.Repeat("a", maxURLBytes)
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"", true}, // None.
		{"https://ci.example.com/job/web/42", true},
		{"http://ci.internal:8080/job/web/42?tab=log#L10", true},
		{"https://[2001:db8::1]/x", true},
		{long[:maxURLBytes], true},

		{long[:maxURLBytes+1], false},
		// What a click would run, or read from the reader's machine.
		{"javascript:alert(1)", false},
		{"JavaScript:alert(1)", false},
		{"data:text/html,<script>alert(1)</script>", false},
		{"file:///etc/passwd", false},
		{"ftp://ci.example.com/x", false},
		{"//ci.example.com/x", false},
		{"/job/web/42", false},
		{"ci.example.com/job/web/42", false},
		{"https:///job/web/42", false},
		{"https:ci.example.com", false},
		// A password would be shown to every reader, and a name hides
		// where the link goes.
		{"https://user:secret@ci.example.com/x", false},
		{"https://user@ci.example.com/x", false},
		{"https://@ci.example.com/x", false},
		{"https://ci.example.com/a\nb", false},
		{"https://ci.example.com/\u202ex", false},
		{" https://ci.example.com/", false},
		{"https://ci.example.com/%zz", false},
	} {
		err := checkURL(tc.url)
		if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrInvalid) {
			t.Errorf("checkURL(%q) = %v, want valid: %t", tc.url, err, tc.ok)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("checkURL(%q): the error repeats the URL: %v", tc.url, err)
		}
	}
}

func TestImageRef(t *testing.T) {
	t.Parallel()
	const hex = "4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"
	for _, tc := range []struct {
		name, ref    string
		version, tag string
		ok           bool
	}{
		{"library/alpine", "3.20", "", "3.20", true},
		{"alpine", "latest", "", "latest", true},
		{"library/alpine", "sha256:" + hex, "sha256:" + hex, "", true},

		{"library/alpine", "", "", "", false},
		{"library/alpine", "a tag", "", "", false},
		{"library/alpine", "-tag", "", "", false},
		{"library/alpine", "sha256:" + hex[:63], "", "", false},
		{"library/alpine", "sha256:" + strings.ToUpper(hex), "", "", false},
		{"library/alpine", "md5:d41d8cd98f00b204e9800998ecf8427e", "", "", false},
		{"library/alpine", "3.20:x", "", "", false},
		// A signature is recorded with its image, not as one.
		{"library/alpine", "sha256-" + hex + ".sig", "", "", false},
		{"library/alpine", "sha256-" + hex, "", "", false},
		{"Library/Alpine", "3.20", "", "", false},
		{"library//alpine", "3.20", "", "", false},
		{"../alpine", "3.20", "", "", false},
		{"", "3.20", "", "", false},
	} {
		version, tag, err := imageRef(tc.name, tc.ref)
		switch {
		case tc.ok && (err != nil || version != tc.version || tag != tc.tag):
			t.Errorf("imageRef(%q, %q) = %q, %q, %v; want %q, %q", tc.name, tc.ref, version, tag, err, tc.version, tc.tag)
		case !tc.ok && (!errors.Is(err, ErrInvalid) || version != "" || tag != ""):
			t.Errorf("imageRef(%q, %q) = %q, %q, %v; want ErrInvalid", tc.name, tc.ref, version, tag, err)
		}
	}
}

// TestVersionKey: a build names a version as its tool does, and it is found
// as the repository keys it.
func TestVersionKey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ format, name, version, want string }{
		{config.FormatNPM, "left-pad", "1.3.0", "1.3.0"},
		{config.FormatRPM, "bash", "0:5.2-1.el9", "5.2-1.el9"},
		{config.FormatRPM, "bash", "5.2-1.el9", "5.2-1.el9"},
		// Another epoch is another version.
		{config.FormatRPM, "bash", "1:5.2-1.el9", "1:5.2-1.el9"},
		{config.FormatNuGet, "Newtonsoft.Json", "13.0", "13.0.0"},
		{config.FormatNuGet, "Newtonsoft.Json", "13.0.1.0", "13.0.1"},
		{config.FormatPyPI, "requests", "2.32.3", "2.32.3"},
		{config.FormatPyPI, "requests", "1.0.0", "1"},
		{config.FormatMaven, "org:a", "1.0", "1.0"},
	} {
		if got := versionKey(tc.format, tc.name, tc.version); got != tc.want {
			t.Errorf("versionKey(%s, %s, %q) = %q, want %q", tc.format, tc.name, tc.version, got, tc.want)
		}
	}
}

func TestDiffDependencies(t *testing.T) {
	t.Parallel()
	dep := func(module, name, version, scope string) meta.BuildDependency {
		return meta.BuildDependency{Module: module, Name: name, Version: version, Scope: scope}
	}
	type change = DependencyChange
	for _, tc := range []struct {
		name           string
		from, to       []meta.BuildDependency
		added, removed []meta.BuildDependency
		changed        []change
		unchanged      int
	}{
		{name: "nothing"},
		{name: "the same", from: []meta.BuildDependency{dep("", "a", "1", ""), dep("", "b", "2", "")}, to: []meta.BuildDependency{dep("", "b", "2", ""), dep("", "a", "1", "")},
			unchanged: 2},
		{name: "added and removed", from: []meta.BuildDependency{dep("", "a", "1", "")}, to: []meta.BuildDependency{dep("", "b", "1", "")},
			added: []meta.BuildDependency{dep("", "b", "1", "")}, removed: []meta.BuildDependency{dep("", "a", "1", "")}},
		{name: "another version", from: []meta.BuildDependency{dep("", "a", "1", "")}, to: []meta.BuildDependency{dep("", "a", "2", "")},
			changed: []change{{dep("", "a", "1", ""), dep("", "a", "2", "")}}},
		{name: "another scope", from: []meta.BuildDependency{dep("", "a", "1", "test")}, to: []meta.BuildDependency{dep("", "a", "1", "compile")},
			changed: []change{{dep("", "a", "1", "test"), dep("", "a", "1", "compile")}}},
		{name: "the same name in another module is another dependency",
			from:  []meta.BuildDependency{dep("api", "a", "1", "")},
			to:    []meta.BuildDependency{dep("web", "a", "1", "")},
			added: []meta.BuildDependency{dep("web", "a", "1", "")}, removed: []meta.BuildDependency{dep("api", "a", "1", "")}},
		// Two versions of one name are not paired by guessing.
		{name: "one of two versions changed",
			from:      []meta.BuildDependency{dep("", "a", "1", ""), dep("", "a", "2", "")},
			to:        []meta.BuildDependency{dep("", "a", "1", ""), dep("", "a", "3", "")},
			unchanged: 1, added: []meta.BuildDependency{dep("", "a", "3", "")}, removed: []meta.BuildDependency{dep("", "a", "2", "")}},
		{name: "a second version added",
			from:      []meta.BuildDependency{dep("", "a", "1", "")},
			to:        []meta.BuildDependency{dep("", "a", "1", ""), dep("", "a", "2", "")},
			unchanged: 1, added: []meta.BuildDependency{dep("", "a", "2", "")}},
		{name: "one version where there were two, and none of them",
			from:    []meta.BuildDependency{dep("", "a", "1", ""), dep("", "a", "2", "")},
			to:      []meta.BuildDependency{dep("", "a", "3", "")},
			added:   []meta.BuildDependency{dep("", "a", "3", "")},
			removed: []meta.BuildDependency{dep("", "a", "1", ""), dep("", "a", "2", "")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var d Diff
			d.From.Dependencies, d.To.Dependencies = tc.from, tc.to
			d.diffDependencies()
			if !slices.Equal(d.DependenciesAdded, tc.added) || !slices.Equal(d.DependenciesRemoved, tc.removed) ||
				!slices.Equal(d.DependenciesChanged, tc.changed) || d.DependenciesUnchanged != tc.unchanged {
				t.Errorf("added %v, removed %v, changed %v, unchanged %d\n want %v, %v, %v, %d", d.DependenciesAdded, d.DependenciesRemoved,
					d.DependenciesChanged, d.DependenciesUnchanged, tc.added, tc.removed, tc.changed, tc.unchanged)
			}
			// Every dependency of both builds is counted exactly once.
			if n := d.DependenciesUnchanged + len(d.DependenciesChanged) + len(d.DependenciesRemoved); n != len(tc.from) {
				t.Errorf("%d of the %d dependencies before are accounted for", n, len(tc.from))
			}
			if n := d.DependenciesUnchanged + len(d.DependenciesChanged) + len(d.DependenciesAdded); n != len(tc.to) {
				t.Errorf("%d of the %d dependencies after are accounted for", n, len(tc.to))
			}
		})
	}
}
