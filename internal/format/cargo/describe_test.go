package cargo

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
		{"versions", "index/se/rd/serde", `{"name":"serde","vers":"1.0.0"}
{"name":"serde","vers":"1.0.1"}
{"name":"serde","vers":"1.0.2","yanked":true}
`, "serde", "1.0.1", true, false},
		{"name as published", "index/3/f/foo", `{"name":"Foo","vers":"0.1.0"}`, "Foo", "0.1.0", true, false},
		{"all yanked", "index/3/f/foo", `{"name":"foo","vers":"0.1.0","yanked":true}`, "foo", "", true, false},
		{"bad lines skipped", "index/3/f/foo", "not json\n\n{}\n{\"name\":\"foo\",\"vers\":\"1\"}", "foo", "1", true, false},
		{"empty", "index/3/f/foo", ``, "", "", false, false},
		{"another crate", "index/3/f/foo", `{"name":"bar","vers":"1"}`, "", "", false, true},
		{"line too long", "index/3/f/foo", strings.Repeat("x", maxIndexLine+1), "", "", false, true},
		{"config", "config.json", ``, "", "", false, false},
		{"empty path", "index/", ``, "", "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, ok, err := Format{}.Describe(tt.key, open(tt.body))
			if ok != tt.ok || (err != nil) != tt.err || d.Name != tt.wantName || d.Version != tt.wantVersion {
				t.Errorf("= %+v, %v, %v", d, ok, err)
			}
		})
	}
	if _, _, err := (Format{}).Describe("index/3/f/foo", func() (io.ReadCloser, error) { return nil, errors.New("gone") }); err == nil {
		t.Error("an unreadable body is no error")
	}
}
