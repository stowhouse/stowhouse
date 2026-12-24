package ui

import (
	"html/template"
	"testing"
)

// BreakPage replaces page's template, for the rest of the test, with one
// whose execution always fails, so that a test can reach a handler's
// render-failure path. Tests in this package do not run in parallel, so
// swapping the shared map is safe.
func BreakPage(t *testing.T, page string) {
	t.Helper()
	old, ok := pages[page]
	if !ok {
		t.Fatalf("no page %q", page)
	}
	pages[page] = template.Must(template.New("broken").Parse(`{{define "layout"}}{{.Page.NoSuchField}}{{end}}`))
	t.Cleanup(func() { pages[page] = old })
}

// FontFS is the embedded fonts and their licence.
var FontFS = fontFS
