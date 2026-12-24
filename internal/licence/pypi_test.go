package licence

import (
	"slices"
	"testing"
)

func TestFromPyPI(t *testing.T) {
	for _, tc := range []struct {
		name        string
		expression  string
		classifiers []string
		want        []string
	}{
		{"expression wins", " MIT OR Apache-2.0 ", []string{"License :: OSI Approved :: BSD License"}, []string{"MIT OR Apache-2.0"}},
		{"nothing", "", nil, nil},
		{"no licence classifiers", "", []string{"Programming Language :: Python :: 3"}, nil},
		{"mapped", "", []string{"License :: OSI Approved :: MIT License", "Programming Language :: Python"}, []string{"MIT"}},
		{"categories skipped", "", []string{"License :: OSI Approved", "License :: DFSG approved", "License :: OSI Approved :: Apache Software License"}, []string{"Apache-2.0"}},
		{"several", "", []string{"License :: OSI Approved :: Apache Software License", "License :: OSI Approved :: MIT License"}, []string{"Apache-2.0", "MIT"}},
		{"duplicates", "", []string{"License :: OSI Approved :: MIT License", " License :: OSI Approved :: MIT License"}, []string{"MIT"}},
		{"ambiguous kept verbatim", "", []string{"License :: OSI Approved :: BSD License", "License :: OSI Approved :: ISC License (ISCL)"},
			[]string{"License :: OSI Approved :: BSD License", "ISC"}},
		{"blank expression", "  ", []string{"License :: Public Domain"}, []string{"License :: Public Domain"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromPyPI(tc.expression, tc.classifiers); !slices.Equal(got, tc.want) {
				t.Errorf("FromPyPI = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestClassifierIDsAreListed keeps the classifier table honest: every
// identifier it maps to is in the embedded SPDX list, spelled as there.
func TestClassifierIDsAreListed(t *testing.T) {
	for c, id := range classifierIDs {
		if got, ok := LookupLicence(id); !ok || got != id {
			t.Errorf("%q maps to %q, not a listed identifier", c, id)
		}
	}
}
