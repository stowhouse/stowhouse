package cargo

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseLine(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	tests := []struct {
		name string
		in   string
		want lineFields
		ok   bool
	}{
		{"recorded", `{"name":"itoa","vers":"0.1.0","deps":[],"cksum":"` + sum + `","features":{},"yanked":false,"pubtime":"2016-06-25T21:50:33Z"}`,
			lineFields{"itoa", "0.1.0", sum, "2016-06-25T21:50:33Z"}, true},
		{"unknown members skipped", `{"x":{"y":[1,{"name":"no"}]},"name":"a","vers":"1.0.0","v":2,"features2":{"f":["dep:x"]}}`,
			lineFields{name: "a", vers: "1.0.0"}, true},
		{"escaped key", `{"name":"a"}`, lineFields{name: "a"}, true},
		{"null pubtime", `{"name":"a","pubtime":null}`, lineFields{name: "a"}, true},
		{"non-string vers", `{"name":"a","vers":1}`, lineFields{name: "a"}, true},
		{"keys are exact", `{"name":"a","vers":"1.0.0","VERS":"9.9.9","Name":"b"}`, lineFields{name: "a", vers: "1.0.0"}, true},
		{"repeated key", `{"name":"a","vers":"1.0.0","vers":"2.0.0"}`, lineFields{}, false},
		{"repeated escaped key", `{"vers":"1.0.0","vers":"2.0.0"}`, lineFields{}, false},
		{"other key repeated", `{"x":1,"x":2,"name":"a","deps":[{"y":1,"y":2}]}`, lineFields{name: "a"}, true},
		{"not UTF-8", "{\"name\":\"a\",\"x\xff\":\"\xff\"}", lineFields{name: "a"}, true},
		{"array", `["name"]`, lineFields{}, false},
		{"trailing data", `{"name":"a"}{"name":"b"}`, lineFields{}, false},
		{"truncated", `{"name":"a"`, lineFields{}, false},
		{"empty", ``, lineFields{}, false},
	}
	for _, tt := range tests {
		got, err := parseLine([]byte(tt.in))
		if (err == nil) != tt.ok || (tt.ok && got != tt.want) {
			t.Errorf("%s: parseLine = %+v, %v; want %+v, ok %v", tt.name, got, err, tt.want, tt.ok)
		}
	}
}

func TestScanIndexRecorded(t *testing.T) {
	x, err := scanIndex(bytes.NewReader(readFixture(t, "index/it/oa/itoa")), "itoa")
	if err != nil {
		t.Fatal(err)
	}
	if len(x.entries) != 38 || x.skipped != 0 {
		t.Fatalf("%d entries, %d skipped", len(x.entries), x.skipped)
	}
	e := x.find("1.0.19")
	if e == nil || e.cksum.Hex() != "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4" ||
		!e.published.Equal(time.Date(2026, 11, 9, 1, 42, 29, 0, time.UTC)) || e.line != 37 {
		t.Errorf("1.0.19 = %+v", e)
	}

	x, err = scanIndex(bytes.NewReader(readFixture(t, "index/in/fl/inflector")), "inflector")
	if err != nil {
		t.Fatal(err)
	}
	if e := x.find("0.11.4"); e == nil || e.name != "Inflector" {
		t.Errorf("Inflector 0.11.4 = %+v", e)
	}
}

func TestScanIndexErrors(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	line := func(name, vers string) string {
		return `{"name":"` + name + `","vers":"` + vers + `","cksum":"` + sum + `"}` + "\n"
	}
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"case-insensitive name", line("Foo", "1.0.0") + line("foo", "1.0.1"), true},
		{"other crate", line("foo", "1.0.0") + line("bar", "1.0.1"), false},
		{"hyphen is not underscore", line("foo-bar", "1.0.0"), false},
		{"invalid name", line("fooK", "1.0.0"), false},
		{"duplicate version", line("foo", "1.0.0") + line("foo", "1.0.0"), false},
		{"build metadata differs", line("foo", "1.0.0+a") + line("foo", "1.0.0+b"), true},
		{"crlf", strings.ReplaceAll(line("foo", "1.0.0"), "\n", "\r\n"), true},
		{"no final newline", strings.TrimSuffix(line("foo", "1.0.0"), "\n"), true},
	}
	for _, tt := range tests {
		crate := "foo"
		if strings.HasPrefix(tt.in, `{"name":"foo-bar"`) {
			crate = "foo_bar"
		}
		_, err := scanIndex(strings.NewReader(tt.in), crate)
		if (err == nil) != tt.ok || (err != nil && !errors.Is(err, errMalformed)) {
			t.Errorf("%s: err %v, want ok %v", tt.name, err, tt.ok)
		}
	}
}

func TestRenderIndex(t *testing.T) {
	in := "a\n\n  \nb\r\nc\nd"
	var out bytes.Buffer
	if err := renderIndex(&out, strings.NewReader(in), map[int]bool{0: true, 3: true, 5: true, 1: true}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "a\nb\nd\n" {
		t.Errorf("rendered %q", out.String())
	}
}

// FuzzIndex checks the scanner and the rewrite together: they never fail
// on arbitrary input except with errMalformed, every entry is a valid
// version of the requested crate, and rendering the kept lines and
// scanning the result again yields the same entries.
func FuzzIndex(f *testing.F) {
	sum := strings.Repeat("ab", 32)
	f.Add([]byte(`{"name":"foo","vers":"1.0.0","cksum":"`+sum+`","pubtime":"2020-01-01T00:00:00Z"}`+"\n"), uint8(0xff))
	f.Add([]byte(`{"name":"Foo","vers":"1.0.0","cksum":"`+sum+`"}`+"\n"+`{"name":"foo","vers":"2.0.0-rc.1","cksum":"`+sum+`"}`), uint8(1))
	f.Add([]byte("not json\n\n{\"name\":\"foo\",\"vers\":\"1.0.0\",\"vers\":\"2.0.0\"}\r\n"), uint8(3))
	f.Add([]byte(`{"name":"bar","vers":"1.0.0","cksum":"`+sum+`"}`), uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, mask uint8) {
		x, err := scanIndex(bytes.NewReader(data), "foo")
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("scan error %v does not wrap errMalformed", err)
			}
			return
		}
		keep := map[int]bool{}
		var kept []entry
		length := 0
		for i, e := range x.entries {
			if !validVersion(e.vers) || !strings.EqualFold(e.name, "foo") {
				t.Fatalf("entry %+v", e)
			}
			if mask&(1<<(i%8)) != 0 {
				keep[e.line] = true
				kept = append(kept, e)
				length += e.size
			}
		}
		var out bytes.Buffer
		if err := renderIndex(&out, bytes.NewReader(data), keep); err != nil {
			t.Fatal(err)
		}
		if out.Len() != length {
			t.Fatalf("rendered %d bytes, entries add up to %d", out.Len(), length)
		}
		y, err := scanIndex(bytes.NewReader(out.Bytes()), "foo")
		if err != nil {
			t.Fatalf("rescan: %v", err)
		}
		if len(y.entries) != len(kept) || y.skipped != 0 {
			t.Fatalf("rescan found %d entries (%d skipped), want %d", len(y.entries), y.skipped, len(kept))
		}
		for i, e := range y.entries {
			k := kept[i]
			if e.name != k.name || e.vers != k.vers || e.cksum != k.cksum || !e.published.Equal(k.published) {
				t.Fatalf("rescan entry %+v, want %+v", e, k)
			}
		}
	})
}
