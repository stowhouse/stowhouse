package config

import (
	"strings"
	"testing"
)

// TestAnonymousReadOverride checks how anonymous_read decodes, encodes and
// combines with auth.anonymous_read, for the file's repositories and for
// runtime ones.
func TestAnonymousReadOverride(t *testing.T) {
	yes, no := true, false
	repo := func(name string, own *bool) Repository {
		return Repository{Name: name, Format: FormatGeneric, Type: TypeHosted, AnonymousRead: own}
	}
	group := func(own *bool, members ...string) Repository {
		return Repository{Name: "g", Format: FormatGeneric, Type: TypeGroup, AnonymousRead: own, Group: &Group{Members: members}}
	}
	for _, global := range []bool{false, true} {
		c := (&Config{Auth: Auth{AnonymousRead: global}, Repositories: []Repository{repo("unset", nil), repo("open", &yes), repo("closed", &no)}}).
			WithRuntimeRepositories([]Repository{repo("r-open", &yes), repo("r-closed", &no)})
		for _, tc := range []struct {
			name string
			repo Repository
			want bool
		}{
			{"unset", repo("x", nil), global},
			{"open", repo("x", &yes), true},
			{"closed", repo("x", &no), false},
			{"group of open", group(&yes, "open", "r-open"), true},
			{"unset group of open", group(nil, "open"), global},
			{"group of unset", group(&yes, "open", "unset"), global},
			{"group with a closed member", group(&yes, "open", "closed"), false},
			{"group with a closed runtime member", group(&yes, "open", "r-closed"), false},
			{"group with an unknown member", group(&yes, "open", "gone"), false},
			{"closed group", group(&no, "open"), false},
			{"group without a block", Repository{Name: "g", Type: TypeGroup, AnonymousRead: &yes}, false},
		} {
			if got := c.AnonymousReadFor(tc.repo); got != tc.want {
				t.Errorf("auth.anonymous_read %t, %s: %t, want %t", global, tc.name, got, tc.want)
			}
		}
	}

	for _, own := range []*bool{nil, &yes, &no} {
		b, err := MarshalRepositoryJSON(repo("x", own))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "anonymous_read") != (own != nil) {
			t.Errorf("encoded = %s", b)
		}
		back, err := ParseRepositoryJSON(b)
		if err != nil || (back.AnonymousRead == nil) != (own == nil) || own != nil && *back.AnonymousRead != *own {
			t.Errorf("%s decodes to %v, %v", b, back.AnonymousRead, err)
		}
		if c := back.Clone(); own != nil && c.AnonymousRead == back.AnonymousRead {
			t.Error("Clone shares anonymous_read")
		}
	}
	if _, err := ParseRepositoryJSON([]byte(`{"name": "x", "format": "npm", "type": "hosted", "anonymous_read": "sometimes"}`)); err == nil {
		t.Error("a value that is no boolean was accepted")
	}
	// Opening one repository does not lift the need for a credential.
	_, err := Parse(strings.NewReader(`version: 1
repositories:
  - {name: files, format: generic, type: hosted, anonymous_read: true}
storage: {blob: {type: fs, fs: {path: /tmp/x}}}
`))
	if err == nil || !strings.Contains(err.Error(), "anonymous_read is false") {
		t.Errorf("a file without credentials = %v", err)
	}
}
