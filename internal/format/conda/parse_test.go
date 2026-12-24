package conda

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestPaths(t *testing.T) {
	for p, want := range map[string]string{
		"linux-64/ca-certificates-2025.1.31-hbcca054_0.conda": "conda:ca-certificates@2025.1.31-hbcca054_0.linux-64",
		"noarch/_x-1!2.0+l.1-py_0.tar.bz2":                    "conda:_x@1!2.0+l.1-py_0.noarch",
		"emscripten-wasm32/a-1-0.conda":                       "conda:a@1-0.emscripten-wasm32",
		"linux-64/a-1.conda":                                  "",
		"linux-64/A-1-0.conda":                                "",
		"linux-64/-a-1-0.conda":                               "",
		"linux-64/a-1-0.zip":                                  "",
		"linux-64/a-1-py310* *_0.conda":                       "",
		"linux/a-1-0.conda":                                   "",
		"linux-64/x/a-1-0.conda":                              "",
		"../a-1-0.conda":                                      "",
		"linux-64/a-1-" + strings.Repeat("0", 65) + ".conda":  "",
		"linux-64/" + strings.Repeat("a", 129) + "-1-0.conda": "",
	} {
		ref, ok := parsePackagePath(p)
		if ok != (want != "") || ok && ref.coordinates().String() != want {
			t.Errorf("parsePackagePath(%q) = %v, %v, want %q", p, ref.coordinates(), ok, want)
		}
		if !ok {
			continue
		}
		c := ref.coordinates()
		if v, b, s, ok := SplitVersion(c.Version); !ok || v != ref.version || b != ref.build.build || s != ref.subdir {
			t.Errorf("SplitVersion(%q) = %q, %q, %q, %v", c.Version, v, b, s, ok)
		}
		if !HostedFilePath(c.Name, c.Version, p) || HostedFilePath(c.Name+"x", c.Version, p) || HostedFilePath(c.Name, c.Version+"x", p) {
			t.Errorf("HostedFilePath of %q", p)
		}
		if got, _, ok := FileOf(c.Name, c.Version, ref.file()); !ok || got != p {
			t.Errorf("FileOf(%q) = %q, %v", c, got, ok)
		}
	}
	for _, v := range []string{"", "1.0", "1.0-0", "1.0-0.linux", "1.0.linux-64", "1.0-0-1.linux-64", "-0.linux-64"} {
		if _, _, _, ok := SplitVersion(v); ok {
			t.Errorf("SplitVersion(%q) is accepted", v)
		}
	}
	if _, _, ok := FileOf("a", "1-0.linux-64", "../a-1-0.conda"); ok {
		t.Error("FileOf accepts a path")
	}
}

func TestParseTimestamp(t *testing.T) {
	want := time.Date(2020, 9, 13, 12, 26, 40, 0, time.UTC)
	for raw, want := range map[string]time.Time{
		"1600000000000": want, "1600000000": want, "1600000000123": want.Add(123 * time.Millisecond), "": {}, "null": {}, `"x"`: {}, "-5": {}, "0": {},
		"1e300": {}, "99999999999999999999": {},
	} {
		if got := parseTimestamp(jsontext.Value(raw)); !got.Equal(want) {
			t.Errorf("parseTimestamp(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestReadInfoBounds(t *testing.T) {
	index := []byte(`{"name":"a","version":"1","build":"0","build_number":0}`)
	entry := func(name string, body []byte, typ byte) *tar.Header {
		return &tar.Header{Name: name, Size: int64(len(body)), Typeflag: typ, Mode: 0o644}
	}
	archive := func(files ...any) []byte {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for i := 0; i < len(files); i += 2 {
			body := files[i+1].([]byte)
			if err := tw.WriteHeader(entry(files[i].(string), body, tar.TypeReg)); err != nil {
				t.Fatal(err)
			}
			_, _ = tw.Write(body)
		}
		_ = tw.Close()
		return b.Bytes()
	}
	var link bytes.Buffer
	tw := tar.NewWriter(&link)
	_ = tw.WriteHeader(&tar.Header{Name: indexJSON, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = tw.Close()
	for name, c := range map[string]struct {
		in    []byte
		early bool
		want  string
	}{
		"fine":              {archive("./"+indexJSON, index, aboutJSON, []byte("{}")), false, ""},
		"two":               {archive(indexJSON, index, indexJSON, index), false, "two files"},
		"none":              {archive("info/files", []byte("x")), true, "no info/index.json"},
		"large":             {archive(indexJSON, make([]byte, maxIndexJSON+1)), true, "larger than"},
		"a link":            {link.Bytes(), true, "not a regular file"},
		"cut":               {archive(indexJSON, index)[:540], true, "EOF"},
		"far":               {archive("lib/x", make([]byte, 8192), indexJSON, index), true, "first 4096 bytes"},
		"two, far apart":    {archive(indexJSON, index, "lib/x", []byte("x"), indexJSON, index), false, "two files"},
		"two, one absolute": {archive(indexJSON, index, "lib/x", []byte("x"), "/"+indexJSON, index), false, "two files"},
		"broken after info": {append(archive(indexJSON, index, "lib/x", make([]byte, 8192))[:2048], "garbage"...), false, "EOF"},
		"stops at packages": {append(archive(indexJSON, index, "lib/x", make([]byte, 8192))[:2048], "garbage"...), true, ""},
	} {
		limit := int64(4 << 20)
		if name == "far" {
			limit = 4096
		}
		got, _, err := readInfo(bytes.NewReader(c.in), limit, c.early)
		if c.want == "" && (err != nil || !bytes.Equal(got, index)) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, errPackage)) {
			t.Errorf("%s: %q, %v, want %q", name, got, err, c.want)
		}
	}
	broken := errors.New("disk")
	if _, _, err := readTarBz2From(io.MultiReader(bytes.NewReader(fakeupstream.OldCondaPackage[:100]), errReader{broken}), true); !errors.Is(err, broken) || errors.Is(err, errPackage) {
		t.Errorf("a failing store: %v", err)
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestParseIndexJSON(t *testing.T) {
	const good = `{"name":"a","version":"1","build":"0","build_number":2,"depends":["b"],"license":"MIT","timestamp":1}`
	if p, err := parseIndexJSON([]byte(good)); err != nil || p.stem() != "a-1-0" || p.licence != "MIT" {
		t.Fatalf("%+v, %v", p, err)
	}
	for _, r := range [][2]string{
		{`"a"`, `"A"`}, {`"1"`, `"1-2"`}, {`"1"`, `1`}, {`"1"`, `"1..2"`}, {`"0"`, `""`}, {`2`, `"2"`}, {`2`, `-2`}, {`["b"]`, `"b"`}, {`["b"]`, `[1]`},
		{`"timestamp":1`, `"timestamp":"x"`}, {`"timestamp":1`, `"name":"b"`}, {`"MIT"`, `"\u0000"`}, {`}`, ``}, {`}`, `}{}`}, {good, `[]`}, {good, ``}, {"MIT", "\xff"},
	} {
		in := strings.Replace(good, r[0], r[1], 1)
		if _, err := parseIndexJSON([]byte(in)); !errors.Is(err, errPackage) {
			t.Errorf("%s: %v, want a refusal", in, err)
		}
	}
}

// TestParseIndexJSONSize: whatever is accepted has a record that is listed,
// so that a package is never stored and then in no index.
func TestParseIndexJSONSize(t *testing.T) {
	const empty = `{"name":"a","version":"1","build":"0","x":""}`
	accepted := 0
	for _, n := range []int{maxIndexJSON, maxIndexJSON - 100, maxMetadata, maxMetadata - 100} {
		in := strings.Replace(empty, `""`, `"`+strings.Repeat("x", n-len(empty))+`"`, 1)
		p, err := parseIndexJSON([]byte(in))
		if err != nil {
			if !errors.Is(err, errPackage) {
				t.Fatal(err)
			}
			continue
		}
		accepted++
		rec, err := storedRecord(p.metadata, blob.Digest{1}, 1<<40)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := parseRecord(ExtConda, "a-1-0.conda", rec); !ok {
			t.Errorf("the record of an index.json of %d bytes, %d itself, is not listed", n, len(rec))
		}
	}
	if accepted == 0 {
		t.Error("none is accepted")
	}
}

// FuzzRepodata checks that whatever a channel sends, the document served
// is valid JSON whose records are the ones the catalog has, under the
// names they state.
func FuzzRepodata(f *testing.F) {
	sum := strings.Repeat("ab", 32)
	rec := `{"name":"a","version":"1","build":"0","sha256":"` + sum + `","license":"MIT","timestamp":1600000000}`
	f.Add([]byte(`{"info":{"subdir":"x","base_url":"y"},"packages":{"a-1-0.tar.bz2":` + rec + `},"packages.conda":{"a-1-0.conda":` + rec + `},"removed":["b-1-0.conda"],"repodata_version":1}`))
	f.Add([]byte("{\"packages.conda\":{\"a-1-0.conda\": {\n \"name\": \"a\", \"version\": \"1\", \"build\": \"0\",\n\"md5\":\"" + sum[:32] + "\"}}}"))
	f.Add([]byte(`{"packages":{"a-1-0.tar.bz2":` + rec + `,"a-1-0.tar.bz2":` + rec + `}}`))
	f.Add([]byte(`{"packages":[],"x":{"a":[{}]}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		cat, err := buildCatalog(bytes.NewReader(in))
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("%v is not about the document", err)
			}
			return
		}
		defer cat.f.Close()
		keep := newBits(cat.ordinals)
		want := map[string]bool{}
		err = cat.each(func(files []entry) error {
			for _, e := range files {
				keep.set(e.ordinal)
				want[e.stem()+e.ext] = true
			}
			found, err := cat.find(files[0].build)
			if err != nil || len(found) != len(files) {
				t.Fatalf("find(%v) = %v, %v", files[0].build, found, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		s, err := newServed("linux-64", func(w *repodataWriter) error { return filterRepodata(bytes.NewReader(in), w, keep) })
		if err != nil {
			t.Fatal(err)
		}
		defer s.f.Close()
		raw := make([]byte, s.size)
		if _, err := s.f.ReadAt(raw, 0); err != nil {
			t.Fatal(err)
		}
		doc := unzst(t, raw)
		var d document
		if err := json.Unmarshal(doc, &d); err != nil || !jsontext.Value(doc).IsValid() {
			t.Fatalf("%v\n%s", err, doc)
		}
		for file, rec := range d.Packages {
			d.Conda[file] = rec
		}
		if len(d.Conda) != len(want) {
			t.Fatalf("served %v, want %v", d.Conda, want)
		}
		for file, rec := range d.Conda {
			if b, _, ok := parseFile(file); !want[file] || !ok || fmt.Sprint(rec["name"], "-", rec["version"], "-", rec["build"]) != b.stem() {
				t.Fatalf("%q is served as %v", file, rec)
			}
		}
		// A narrower document made of the served one.
		only, err := s.only(nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = only.f.Close()
	})
}

// FuzzPackage checks that no upload makes the reader panic, and that what
// it accepts is a record that can be listed.
func FuzzPackage(f *testing.F) {
	f.Add(fakeupstream.CondaFile(f, pkg("web-1.0-0")), true)
	f.Add(fakeupstream.OldCondaPackage, false)
	f.Add(fakeupstream.CondaZip(f, "web-1.0-0", map[string][]byte{indexJSON: []byte(`{"name":"web"}`)}, nil), true)
	f.Fuzz(func(t *testing.T, in []byte, conda bool) {
		var index, about []byte
		var err error
		if conda {
			index, about, err = readZip(bytes.NewReader(in), int64(len(in)), "web-1.0-0")
		} else {
			index, about, err = readTarBz2From(bytes.NewReader(in), false)
		}
		if err != nil {
			if !errors.Is(err, errPackage) {
				t.Fatalf("%v is not about the package", err)
			}
			return
		}
		checkIndex(t, index, about)
	})
}

// FuzzIndexJSON does the same for info/index.json alone.
func FuzzIndexJSON(f *testing.F) {
	f.Add([]byte(`{"name":"a","version":"1","build":"0","build_number":2,"depends":["b"],"license":"MIT","timestamp":1}`), []byte(`{"summary":"s","keywords":["k"]}`))
	f.Add([]byte(`{"name":"a","version":"1","build":"0","license":["MIT"],"sha256":1,"x":"\ud800"}`), []byte(`{"summary":1,"keywords":"k"}`))
	f.Fuzz(func(t *testing.T, index, about []byte) { checkIndex(t, index, about) })
}

func checkIndex(t *testing.T, index, about []byte) {
	p, err := parseIndexJSON(index)
	if err != nil {
		if !errors.Is(err, errPackage) {
			t.Fatalf("%v is not about the package", err)
		}
		return
	}
	p.describe(about)
	rec, err := storedRecord(p.metadata, blob.Digest{1}, 5)
	if err != nil {
		t.Fatal(err)
	}
	file := p.stem() + ExtConda
	got, ok := parseRecord(ExtConda, file, rec)
	if !ok || got.build != p.build || got.licence != p.licence || got.size != 5 || got.md5 || got.sum != [32]byte{1} {
		t.Fatalf("the record of an accepted package cannot be listed: %s", rec)
	}
}
