package pypi

import (
	"io"
	"slices"
	"testing"
)

func TestDescribe(t *testing.T) {
	never := func() (io.ReadCloser, error) {
		t.Error("the body was read")
		return nil, io.EOF
	}
	if d, ok, err := (Format{}).Describe("simple/requests", never); !ok || err != nil || d.Name != "requests" {
		t.Errorf("project page = %+v, %v, %v", d, ok, err)
	}
	for _, key := range []string{"simple/", "file/x", ""} {
		if _, ok, err := (Format{}).Describe(key, never); ok || err != nil {
			t.Errorf("%q = %v, %v", key, ok, err)
		}
	}
}

func TestUploadDescribe(t *testing.T) {
	f := newUploadForm()
	f.fields["summary"] = []string{"Widgets in Python"}
	f.fields["keywords"] = []string{"ui, widgets,  qt"}
	d := f.describe("acme-widgets", "1.2.0")
	if d.Name != "acme-widgets" || d.Version != "1.2.0" || d.Description != "Widgets in Python" || !slices.Equal(d.Keywords, []string{"ui", " widgets", "  qt"}) {
		t.Errorf("comma keywords: %+v", d)
	}
	f.fields["keywords"] = []string{"ui widgets"}
	if d := f.describe("p", "1"); !slices.Equal(d.Keywords, []string{"ui", "widgets"}) {
		t.Errorf("space keywords: %q", d.Keywords)
	}
	if d := newUploadForm().describe("p", "1"); d.Description != "" || len(d.Keywords) != 0 {
		t.Errorf("no metadata: %+v", d)
	}
}
