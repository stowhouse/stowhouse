package goproxy

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseInfo(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want info
		ok   bool
	}{
		{"recorded with origin", string(readFixture(t, "upstream/"+tomlEsc+"/@latest")),
			info{Version: "v1.6.0", Time: time.Date(2025, 12, 18, 12, 15, 22, 0, time.UTC)}, true},
		{"no time", `{"Version":"v1.0.0"}`, info{Version: "v1.0.0"}, true},
		{"offset time", `{"Version":"v1.0.0","Time":"2020-01-01T02:00:00+02:00"}`,
			info{Version: "v1.0.0", Time: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}, true},
		{"no version", `{"Time":"2020-01-01T00:00:00Z"}`, info{}, false},
		{"empty version", `{"Version":""}`, info{}, false},
		{"space in version", `{"Version":"v1.0.0 x"}`, info{}, false},
		{"bad time", `{"Version":"v1.0.0","Time":"yesterday"}`, info{}, false},
		{"not json", `v1.0.0`, info{}, false},
		{"array", `[]`, info{}, false},
	}
	for _, tt := range tests {
		got, err := parseInfo([]byte(tt.in))
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok %v", tt.name, err, tt.ok)
			continue
		}
		if err != nil && !errors.Is(err, errMalformed) {
			t.Errorf("%s: err %v does not wrap errMalformed", tt.name, err)
		}
		if got != tt.want {
			t.Errorf("%s: got %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestMarshalInfo(t *testing.T) {
	in := info{Version: "v1.2.3", Time: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)}
	b := marshalInfo(in)
	if string(b) != `{"Version":"v1.2.3","Time":"2024-01-02T03:04:05Z"}`+"\n" {
		t.Errorf("marshalInfo = %s", b)
	}
	if got, err := parseInfo(b); err != nil || got != in {
		t.Errorf("round trip = %+v, %v", got, err)
	}
}

func TestParseList(t *testing.T) {
	got, skipped, err := parseList(readFixture(t, "upstream/"+tomlEsc+"/@v/list"), toml)
	if err != nil || skipped != 0 || !slices.Equal(got, tomlVersions) {
		t.Errorf("recorded list = %v, %d skipped, %v", got, skipped, err)
	}
	got, skipped, err = parseList([]byte("v1.0.0\r\n\n  v1.1.0  \nv1.0.0\nv1.2\nlatest\nv2.0.0\nv2.0.0+incompatible\n"), "example.com/m")
	if err != nil || !slices.Equal(got, []string{"v1.0.0", "v1.1.0", "v2.0.0+incompatible"}) || skipped != 3 {
		t.Errorf("parseList = %v, %d skipped, %v", got, skipped, err)
	}
	if got, _, err := parseList(nil, "example.com/m"); err != nil || len(got) != 0 {
		t.Errorf("empty list = %v, %v", got, err)
	}
	if _, _, err := parseList([]byte("v1.0.0\n\xff\n"), "example.com/m"); !errors.Is(err, errMalformed) {
		t.Errorf("invalid UTF-8: %v", err)
	}
	big := bytes.Repeat([]byte("v1.0.0\n"), maxListVersions+1)
	if _, _, err := parseList(big, "example.com/m"); !errors.Is(err, errMalformed) {
		t.Errorf("too many versions: %v", err)
	}
}

// FuzzParseList checks that every version parseList returns is canonical
// for the module and appears once.
func FuzzParseList(f *testing.F) {
	f.Add([]byte("v1.0.0\nv1.1.0\n"), "example.com/m")
	f.Add([]byte("v2.0.0+incompatible\nv2.1.0\n"), "example.com/m/v2")
	f.Add([]byte(" v1.0.0-rc.1 \r\n\nv0.0.0-20240101000000-abcdefabcdef\n"), "example.com/m")
	f.Fuzz(func(t *testing.T, b []byte, mod string) {
		got, _, err := parseList(b, mod)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, v := range got {
			if seen[v] || !canonicalFor(mod, v) || strings.ContainsAny(v, " \t\r\n") {
				t.Fatalf("parseList returned %q (duplicate %v) for %q", v, seen[v], mod)
			}
			seen[v] = true
		}
	})
}

// FuzzParseInfo checks that an accepted .info has a version free of
// whitespace and survives a round trip through marshalInfo.
func FuzzParseInfo(f *testing.F) {
	f.Add([]byte(`{"Version":"v1.6.0","Time":"2025-12-18T12:15:22Z","Origin":{"VCS":"git"}}`))
	f.Add([]byte(`{"Version":"v1.0.0"}`))
	f.Add([]byte(`{"Version":null}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		inf, err := parseInfo(b)
		if err != nil {
			return
		}
		if inf.Version == "" || strings.ContainsFunc(inf.Version, isSpaceOrControl) {
			t.Fatalf("accepted version %q", inf.Version)
		}
		back, err := parseInfo(marshalInfo(inf))
		if err != nil || back.Version != inf.Version || !back.Time.Equal(inf.Time) {
			t.Fatalf("round trip of %+v = %+v, %v", inf, back, err)
		}
	})
}
