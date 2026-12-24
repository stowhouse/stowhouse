package format

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDescriptionEntry(t *testing.T) {
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	long := strings.Repeat("é", MaxDescriptionBytes) // two bytes each
	kws := []string{" ui ", "", "ui", "bad\xffutf8", "nul\x00", strings.Repeat("k", MaxKeywordBytes+10)}
	for i := range MaxKeywords + 5 {
		kws = append(kws, "k"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	e := Description{Name: "pkg", Version: " 1.0.0 ", Description: "  " + long, Keywords: kws}.Entry("repo", "npm", now)
	if e.Repo != "repo" || e.Ecosystem != "npm" || e.Name != "pkg" || e.Version != "1.0.0" || !e.UpdatedAt.Equal(now) {
		t.Errorf("entry %+v", e)
	}
	if len(e.Description) > MaxDescriptionBytes || !strings.HasPrefix(long, e.Description) || len(e.Description) < MaxDescriptionBytes-1 {
		t.Errorf("description cut to %d bytes", len(e.Description))
	}
	if len(e.Keywords) != MaxKeywords || !slices.Equal(e.Keywords[:4], []string{"ui", "badutf8", "nul", strings.Repeat("k", MaxKeywordBytes)}) {
		t.Errorf("keywords %q", e.Keywords)
	}
	if err := e.Validate(); err != nil {
		t.Errorf("entry does not validate: %v", err)
	}
	if e := (Description{Name: "p"}).Entry("r", "npm", now); e.Keywords != nil || e.Description != "" {
		t.Errorf("empty description: %+v", e)
	}
}

func TestClean(t *testing.T) {
	tests := []struct {
		in   string
		n    int
		want string
	}{
		{"abc", 3, "abc"},
		{"abcd", 3, "abc"},
		{"ab é", 4, "ab"},
		{"ééé", 3, "é"},
		{" a\x00b ", 10, "ab"},
		{"\xff\xfe", 10, ""},
		{"é", 1, ""},
	}
	for _, tt := range tests {
		if got := clean(tt.in, tt.n); got != tt.want {
			t.Errorf("clean(%q, %d) = %q, want %q", tt.in, tt.n, got, tt.want)
		}
	}
}
