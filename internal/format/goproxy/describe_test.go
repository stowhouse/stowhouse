package goproxy

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestDescribe(t *testing.T) {
	open := func(s string) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
	}
	tests := []struct {
		name, key, body string
		wantName        string
		wantVersion     string
		ok, err         bool
	}{
		{"highest release", "list/github.com/!acme/tool", "v1.2.0\nv1.10.0\nv2.0.0-rc.1\nv1.9.9\n", "github.com/Acme/tool", "v1.10.0", true, false},
		{"only pre-releases", "list/example.com/m", "v0.1.0-alpha\nv0.1.0-beta\n", "example.com/m", "v0.1.0-beta", true, false},
		{"empty list", "list/example.com/m", "", "example.com/m", "", true, false},
		{"junk lines", "list/example.com/m", "junk\n v1.0.0 \n", "example.com/m", "v1.0.0", true, false},
		{"bad escape", "list/github.com/Acme/tool", "", "", "", false, true},
		{"info", "info/example.com/m@v1.0.0", "", "", "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, ok, err := Format{}.Describe(tt.key, open(tt.body))
			if ok != tt.ok || (err != nil) != tt.err || d.Name != tt.wantName || d.Version != tt.wantVersion {
				t.Errorf("= %+v, %v, %v", d, ok, err)
			}
		})
	}
	if _, _, err := (Format{}).Describe("list/example.com/m", func() (io.ReadCloser, error) { return nil, errors.New("gone") }); err == nil {
		t.Error("an unreadable body is no error")
	}
	long := strings.Repeat("v", 70000)
	if _, _, err := (Format{}).Describe("list/example.com/m", open(long)); err == nil {
		t.Error("a list line over the scanner's limit is no error")
	}
}
