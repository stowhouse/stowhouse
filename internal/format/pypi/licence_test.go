package pypi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func licenceRule(p config.LicenceParams) config.Rule {
	return config.Rule{Name: "licences", Type: config.RuleLicence, OnError: config.FailClosed, Params: &p}
}

const sixWheel = "/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl"

// TestFileLicenceRule checks a download is judged by the release's
// licence from the upstream's JSON API: PEP 639 License-Expression first,
// then the licence classifiers, and unknown when the API has nothing.
func TestFileLicenceRule(t *testing.T) {
	allowMIT := licenceRule(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny})
	for _, tc := range []struct {
		name   string
		json   string // "" means the upstream has no JSON API document
		status int
		reason string
	}{
		{"expression allowed", `{"info": {"license_expression": "MIT", "classifiers": ["License :: OSI Approved :: BSD License"]}}`, http.StatusOK, ""},
		{"classifier allowed", `{"info": {"license_expression": null, "classifiers": ["License :: OSI Approved :: MIT License"]}}`, http.StatusOK, ""},
		{"expression refused", `{"info": {"license_expression": "GPL-3.0-only OR AGPL-3.0-only"}}`, http.StatusForbidden,
			`licence "GPL-3.0-only OR AGPL-3.0-only" refused: GPL-3.0-only is not allowed, AGPL-3.0-only is not allowed`},
		{"classifier refused", `{"info": {"classifiers": ["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"]}}`, http.StatusForbidden,
			`licence "GPL-3.0-only" refused`},
		{"ambiguous classifier", `{"info": {"classifiers": ["License :: OSI Approved :: BSD License"]}}`, http.StatusForbidden,
			`licence unknown ("License :: OSI Approved :: BSD License" is not a valid SPDX licence expression`},
		{"nothing declared", `{"info": {}}`, http.StatusForbidden, "licence unknown (no licence declared); refused by on_unknown: deny"},
		{"no JSON API", "", http.StatusForbidden, "licence unknown (no licence declared)"},
		{"malformed JSON API", `{"info": [`, http.StatusForbidden, "rule licences could not decide, denied (fail-closed): licence facts: pypi: JSON API document for pypi:six@1.17.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{rules: []config.Rule{allowMIT}})
			if tc.json != "" {
				e.idx.set("/pypi/six/1.17.0/json", []byte(tc.json))
			}
			resp, body := e.get(t, sixWheel, nil)
			if resp.StatusCode != tc.status || !strings.Contains(string(body), tc.reason) {
				t.Fatalf("status %d %s, want %d containing %q", resp.StatusCode, body, tc.status, tc.reason)
			}
			if tc.status == http.StatusForbidden && slices.ContainsFunc(e.idx.fileRequests(), func(r string) bool { return strings.HasSuffix(r, ".whl") }) {
				t.Errorf("refused file fetched: %v", e.idx.fileRequests())
			}
		})
	}
}

// TestRecordedLicences has a downloaded file's own metadata say what the
// release declares, without a request for it, and a .metadata file, which
// a resolver reads of versions nobody downloads, record nothing.
func TestRecordedLicences(t *testing.T) {
	e := newEnv(t, envOptions{})
	const iniconfig = "/files/iniconfig/2.1.0/iniconfig-2.1.0-py3-none-any.whl"
	for _, p := range []string{sixWheel, sixWheel + ".metadata", iniconfig} {
		if resp, body := e.get(t, p, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d %s", p, resp.StatusCode, body)
		}
	}
	want := map[string][]string{
		"six@1.17.0 six-1.17.0-py2.py3-none-any.whl":          {"MIT"},
		"six@1.17.0 six-1.17.0-py2.py3-none-any.whl.metadata": nil,
		"iniconfig@2.1.0 iniconfig-2.1.0-py3-none-any.whl":    {"MIT"},
	}
	if got := e.store.RecordedLicences(testRepo); !reflect.DeepEqual(got, want) {
		t.Errorf("recorded licences: %#v", got)
	}
	if got := e.idx.fileRequests(); len(got) != len(want) {
		t.Errorf("requested %q", got)
	}
}

// TestFileLicences reads the declared licence out of stored files.
func TestFileLicences(t *testing.T) {
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	targz := func(name, content string) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		tw := tar.NewWriter(zw)
		if err := errors.Join(tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}),
			func() error { _, err := tw.Write([]byte(content)); return err }(), tw.Close(), zw.Close()); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	unread := []string{"(the file's core metadata cannot be read)"}
	for _, tt := range []struct {
		name    string
		content []byte
		want    []string
	}{
		{"a-1.0.tar.gz", targz("a-1.0/PKG-INFO", "Name: a\nLicense-Expression: MIT OR ISC\n\nREADME"), []string{"MIT OR ISC"}},
		{"a-1.0.tar.gz", targz("a-1.0/PKG-INFO", "Name: a\nLicense: free text\n"), nil},
		{"a-1.0.tar.gz", targz("a-1.0/setup.py", ""), unread},
		{"a-1.0-py3-none-any.whl", []byte("not a zip"), unread},
		{"a-1.0.exe", []byte("not a zip"), unread},
	} {
		info, err := blobs.Put(t.Context(), bytes.NewReader(tt.content), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		a := meta.Artifact{ArtifactKey: meta.ArtifactKey{Filename: tt.name}, Digest: info.Digest, Size: info.Size}
		if got, err := fileLicences(t.Context(), blobs, a); err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%s of %d bytes: %q, %v; want %q", tt.name, len(tt.content), got, err, tt.want)
		}
	}
	for _, name := range []string{"a-1.0.tar.gz", "a-1.0-py3-none-any.whl"} {
		if got, err := fileLicences(t.Context(), blobs, meta.Artifact{ArtifactKey: meta.ArtifactKey{Filename: name}, Digest: blob.Sum([]byte("gone")), Size: 100}); err == nil {
			t.Errorf("%s that the store lost: %q", name, got)
		}
	}
}

// TestPageLicenceUnknown checks a project page, which states no licence,
// is not filtered by on_unknown: deny and costs no JSON API request.
func TestPageLicenceUnknown(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny})}})
	resp, body := e.get(t, "/simple/six/", http.Header{"Accept": {mediaJSON}})
	if resp.StatusCode != http.StatusOK || !slices.Contains(decodePage(t, body).filenames(), "six-1.17.0-py2.py3-none-any.whl") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	for _, r := range e.idx.requested() {
		if strings.Contains(r, "/pypi/") {
			t.Errorf("JSON API requested for a page: %s", r)
		}
	}
}

// TestHostedLicenceRule checks a hosted repository judges an upload by
// its own metadata fields and a download by the stored metadata.
func TestHostedLicenceRule(t *testing.T) {
	e := newHostedEnv(t)
	e.withRules(repoPkgs, licenceRule(config.LicenceParams{Allow: []string{"MIT", "Apache-2.0"}, OnUnknown: config.OnUnknownDeny}))

	rec := e.upload(repoPkgs, tokWriter, wheel("gpl-lib", "1.0").form(formPart{name: "license_expression", value: "GPL-3.0-only"}))
	expect(t, "GPL upload", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), `refused by policy rule licences: licence "GPL-3.0-only" refused: GPL-3.0-only is not allowed`) {
		t.Errorf("refusal = %q", rec.Body.String())
	}
	expect(t, "upload without a licence", e.upload(repoPkgs, tokWriter, wheel("bare-lib", "1.0").form()), http.StatusForbidden)
	whl := wheel("mit-lib", "1.0")
	expect(t, "classifier upload", e.upload(repoPkgs, tokWriter, whl.form(
		formPart{name: "classifiers", value: "License :: OSI Approved :: MIT License"},
		formPart{name: "classifiers", value: "Programming Language :: Python :: 3"},
	)), http.StatusOK)
	file := "/files/mit-lib/1.0/" + whl.file
	expect(t, "download", e.get(repoPkgs, file, tokReader), http.StatusOK)

	e.withRules(repoPkgs, licenceRule(config.LicenceParams{Deny: []string{"MIT"}}))
	rec = e.get(repoPkgs, file, tokReader)
	expect(t, "download after deny", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), `licence "MIT" refused: MIT is denied`) {
		t.Errorf("refusal = %q", rec.Body.String())
	}
}

func TestStoredLicences(t *testing.T) {
	for _, tc := range []struct {
		metadata string
		want     []string
	}{
		{`{"license_expression": "MIT", "classifiers": ["License :: OSI Approved :: ISC License (ISCL)"]}`, []string{"MIT"}},
		{`{"classifiers": ["License :: OSI Approved :: ISC License (ISCL)"]}`, []string{"ISC"}},
		{`{"license": "MIT"}`, nil},
		{`not json`, nil},
	} {
		if got := StoredLicences([]byte(tc.metadata)); !slices.Equal(got, tc.want) {
			t.Errorf("StoredLicences(%s) = %q, want %q", tc.metadata, got, tc.want)
		}
	}
}
