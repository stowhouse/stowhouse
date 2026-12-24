package pypi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/hosted"
)

const fuzzBoundary = "stowhousefuzz"

// FuzzUploadForm feeds arbitrary bodies to the upload form reader and
// checks what it accepts: no panic, every refusal a *hosted.Error, fields
// within their bounds, and a checked upload whose path is the project's,
// under the version its file name spells, keyed by that version's
// canonical form, with metadata that is a JSON object.
func FuzzUploadForm(f *testing.F) {
	whl := wheel("Acme.Widget", "1.0")
	for _, parts := range [][]formPart{
		whl.form(formPart{name: "requires_python", value: ">=3.9"}, formPart{name: "classifiers", value: "A"}),
		append([]formPart{sdist("tool", "2.0").contentPart()}, sdist("tool", "2.0").fields()...),
		whl.fields(),
		{{name: "content", value: "x", file: "x.whl"}},
	} {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		if err := mw.SetBoundary(fuzzBoundary); err != nil {
			f.Fatal(err)
		}
		for _, p := range parts {
			var w io.Writer
			var err error
			if p.file != "" {
				w, err = mw.CreateFormFile(p.name, p.file)
			} else {
				w, err = mw.CreateFormField(p.name)
			}
			if err != nil {
				f.Fatal(err)
			}
			_, _ = io.WriteString(w, p.value)
		}
		_ = mw.Close()
		f.Add(b.Bytes())
	}
	f.Add([]byte("--" + fuzzBoundary + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		form := newUploadForm()
		var filename string
		err := readForm(multipart.NewReader(bytes.NewReader(body), fuzzBoundary), form, func(p io.Reader, name string) error {
			if filename != "" {
				return hosted.Invalid("twice")
			}
			filename = name
			_, err := io.Copy(io.Discard, p)
			return err
		})
		var he *hosted.Error
		if err != nil && !errors.As(err, &he) {
			t.Fatalf("readForm error %v is not a *hosted.Error", err)
		}
		if form.bytes > maxFormBytes || form.parts > maxFormParts {
			t.Fatalf("form past its bounds: %d bytes, %d parts", form.bytes, form.parts)
		}
		if err != nil || filename == "" {
			return
		}
		u, err := form.check(filename)
		if err != nil {
			if !errors.As(err, &he) {
				t.Fatalf("check error %v is not a *hosted.Error", err)
			}
			return
		}
		fileVer, ok := fileVersion(u.project, u.filename)
		canonical, pep440 := canonicalVersion(fileVer)
		if !ok || !pep440 || u.path != u.project+"/"+fileVer+"/"+u.filename || canonical != u.version || versionKey(fileVer) != u.coordVersion ||
			normalize(u.project) != u.project || strings.Contains(fileVer, "/") || len(u.filename) > maxFilenameBytes {
			t.Fatalf("checked upload %+v", u)
		}
		var md map[string]any
		if err := json.Unmarshal(form.metadata(), &md); err != nil {
			t.Fatalf("metadata: %v", err)
		}
	})
}
