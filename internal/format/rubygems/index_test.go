package rubygems

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/policy"
)

var sumA, _ = blob.ParseHex(strings.Repeat("a1", 32))

const md5A = "0123456789abcdef0123456789abcdef"

func TestParseInfo(t *testing.T) {
	sum := sumA.Hex()
	good := "1.0 |checksum:" + sum + ",ruby:>= 2.0,created_at:2020-01-02T03:04:05Z\n1.0-java rack:>= 1&< 3,b:= 1|checksum:" + sum + "\n"
	x, err := parseInfo([]byte("---\n" + good))
	if err != nil || x.dropped != 0 || len(x.lines) != 2 {
		t.Fatalf("%+v, %v", x, err)
	}
	if l := x.find("1.0"); l == nil || !l.created.Equal(time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)) || l.checksum != sumA || l.versionInfo("a").CountFromFirstSeen {
		t.Errorf("1.0 = %+v", l)
	}
	if l := x.find("1.0-java"); l == nil || !l.versionInfo("a").CountFromFirstSeen || l.versionInfo("a").ArtifactName != "a-1.0-java.gem" {
		t.Errorf("1.0-java = %+v", l)
	}
	if x.find("1.1") != nil {
		t.Error("found a version that is not listed")
	}
	if got := x.render(func(*infoLine) bool { return true }); string(got) != "---\n"+good {
		t.Errorf("rendered as %q", got)
	}
	for _, bad := range []string{
		"1.0 |ruby:>= 2.0", "1.0", "1.0 rack:>= 1", "x |checksum:" + sum, "1.0 |checksum:abc", "1.0 |checksum:" + sum + ",checksum:" + sum, "-1.0 |checksum:" + sum,
		"1.0/2 |checksum:" + sum, "1.0- |checksum:" + sum, "1.0 a|checksum:" + sum + "\r",
	} {
		y, err := parseInfo([]byte("---\n" + bad + "\n2.0 |checksum:" + sum + ",created_at:yesterday\n2.0 |checksum:" + sum + "\n"))
		if bad[len(bad)-1] == '\r' { // bufio.ScanLines takes it off.
			if err != nil || len(y.lines) != 2 {
				t.Errorf("a line that ends in \\r: %+v, %v", y, err)
			}
			continue
		}
		if err != nil || y.dropped != 2 || len(y.lines) != 1 || !y.lines[0].created.IsZero() {
			t.Errorf("%q: %+v, %v", bad, y, err)
		}
		if got := string(y.render(func(*infoLine) bool { return true })); strings.Count(got, "\n") != 2 {
			t.Errorf("%q: rendered as %q", bad, got)
		}
	}
	if _, err := parseInfo(append([]byte("---\n"), bytes.Repeat([]byte("a"), maxLineBytes+1)...)); !errors.Is(err, errMalformed) {
		t.Errorf("an endless line: %v", err)
	}
}

func TestSplits(t *testing.T) {
	for full, want := range map[string]string{
		"rack-1.0":                      "rack 1.0",
		"a-2-1.0":                       "a 2-1.0, a-2 1.0",
		"nokogiri-1.19.7-x86_64-linux":  "nokogiri 1.19.7-x86_64-linux",
		"x-1.0-x86-mswin32-60":          "x 1.0-x86-mswin32-60, x-1.0-x86-mswin32 60",
		"rack":                          "",
		"-1.0":                          "",
		"rack-":                         "",
		"a/b-1.0":                       "",
		"..-1":                          "",
		"a" + strings.Repeat("-1", 100): "a-1 1-1",
	} {
		var got []string
		for _, g := range splits(full) {
			got = append(got, g.name+" "+g.token)
		}
		if len(full) > 100 {
			if len(got) > maxSplits {
				t.Errorf("%d ways to split a long name", len(got))
			}
			continue
		}
		if strings.Join(got, ", ") != want {
			t.Errorf("splits(%q) = %q, want %s", full, got, want)
		}
	}
}

// filter runs text through a lister as the proxy does.
func filter(t testing.TB, text string, names map[string]bool, versions map[string]map[string]bool, excluded ...string) *catalog {
	t.Helper()
	f := &lister{excluded: func(n string) bool { return slices.Contains(excluded, n) }, screened: &policy.Screened{Names: names, Versions: versions}, seen: map[string][]string{}, had: counter{}}
	c, err := makeCatalog([]io.Reader{strings.NewReader(text)}, f.take)
	if err != nil {
		t.Fatal(err)
	}
	c.withhold(f.had)
	return c
}

func (d *document) text(t testing.TB) string {
	t.Helper()
	b, err := io.ReadAll(d.open())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFilterVersions(t *testing.T) {
	line := func(name, tokens string, n int) string { return fmt.Sprintf("%s %s %032x\n", name, tokens, n) }
	head := "created_at: 2026-12-01T00:00:04Z\n---\n"
	text := head + line("a", "1.0,1.1,1.0-java", 1) + line("bad", "1.0", 2) + line("gone", "0.1", 3) + line("web", "1.0,2.0", 4) + line("kept-out", "1", 5) +
		line("web", "2.1", 6) + line("gone", "-0.1", 7) + line("a", "1.2", 8) + line("web", "-2.0", 9) + line("only", "3.0", 10)
	if got := filter(t, text, nil, nil).versions.text(t); got != text {
		t.Errorf("nothing refused, and served\n%s", got)
	}
	refused := map[string]map[string]bool{"web": {"2.0": true}, "only": {"3.0": true}}
	c := filter(t, text, map[string]bool{"bad": true}, refused, "kept-out")
	got := strings.Split(strings.TrimSuffix(c.versions.text(t), "\n"), "\n")
	want := []string{
		"created_at: 2026-12-01T00:00:04Z", "---", "a 1.0,1.1,1.0-java " + fmt.Sprintf("%032x", 1), "gone 0.1 " + fmt.Sprintf("%032x", 3),
		"web 1.0 *", "web 2.1 *", "gone -0.1 " + fmt.Sprintf("%032x", 7), "a 1.2 " + fmt.Sprintf("%032x", 8),
	}
	if len(got) != len(want) {
		t.Fatalf("served %q", got)
	}
	sums := map[string]bool{}
	for i := range got {
		if p, ok := strings.CutSuffix(want[i], "*"); ok {
			sum, ok := strings.CutPrefix(got[i], p)
			if b, err := hex.DecodeString(sum); !ok || err != nil || len(b) != 16 || strings.Contains(text, sum) || sums[sum] {
				t.Errorf("line %d is %q, want %q with an MD5 of its own", i, got[i], p)
			}
			sums[sum] = true
		} else if got[i] != want[i] {
			t.Errorf("line %d is %q, want %q", i, got[i], want[i])
		}
	}
	if !slices.Equal(c.names, []string{"a", "web"}) || !slices.Equal(c.withheld, []string{"bad", "only"}) {
		t.Errorf("lists %q, withholds %q", c.names, c.withheld)
	}

	// Whatever the upstream appends, what clients have stays the start of
	// what is served.
	lines := strings.SplitAfter(text, "\n")
	whole := c.versions.text(t)
	for n := 2; n < len(lines); n++ {
		if part := filter(t, strings.Join(lines[:n], ""), map[string]bool{"bad": true}, refused, "kept-out").versions.text(t); !strings.HasPrefix(whole, part) {
			t.Errorf("after %d lines the file is not a start of the whole:\n%s", n, part)
		}
	}
	// The refused versions are also those taken back later, for the same
	// reason.
	all, err := allVersions(strings.NewReader(text), map[string]bool{"web": true})
	if err != nil || !slices.Equal(all["web"], []string{"1.0", "2.0", "2.1"}) || len(all) != 1 {
		t.Errorf("allVersions = %v, %v", all, err)
	}
}

func TestMakeCatalogMalformed(t *testing.T) {
	c := filter(t, "---\nno line\n../x 1.0 "+md5A+"\na 1.0 short\na 1.0 "+md5A+"\nb x,1.0/2 "+md5A+"\n", nil, nil)
	if got := c.versions.text(t); got != "---\na 1.0 "+md5A+"\nb x,1.0/2 "+md5A+"\n" || !slices.Equal(c.names, []string{"a"}) {
		t.Errorf("served %q of %q", got, c.names)
	}
	for _, text := range []string{"<html>sign in</html>", ""} {
		if _, err := makeCatalog([]io.Reader{strings.NewReader(text)}, wholly); !errors.Is(err, errMalformed) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestChecksums(t *testing.T) {
	names, sums, err := namesOf(strings.NewReader("---\nb 1 " + md5A + "\na 1 " + md5A + "\nb 2 ffffffffffffffffffffffffffffffff\n"))
	if err != nil || !slices.Equal(names, []string{"a", "b"}) {
		t.Fatal(names, err)
	}
	a, okA := sums.find("a")
	b, okB := sums.find("b")
	_, okC := sums.find("c")
	if !okA || !okB || okC || hex.EncodeToString(a[:]) != md5A || b[0] != 0xff {
		t.Errorf("a %x %v, b %x %v, c %v", a, okA, b, okB, okC)
	}
}

// TestDerived: the other documents say what the versions file does.
func TestDerived(t *testing.T) {
	c := filter(t, "---\nb 1.0,1.1,2.0.rc1,1.1-java "+md5A+"\na 0.1,0.2 "+md5A+"\nb -1.1,1.0.5 "+md5A+"\ngone 1 "+md5A+"\ngone -1 "+md5A+"\npre 1.a "+md5A+"\n", nil, nil)
	d, err := c.derive(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := d.names.text(t); got != "---\na\nb\npre\n" {
		t.Errorf("names = %q", got)
	}
	want := [specsKinds]string{"a 0.1 ruby, a 0.2 ruby, b 1.0 ruby, b 1.1 java, b 1.0.5 ruby", "a 0.2 ruby, b 1.1 java, b 1.0.5 ruby", "b 2.0.rc1 ruby, pre 1.a ruby"}
	for i, doc := range d.specs {
		if got := strings.Join(readSpecs(t, []byte(doc.text(t))), ", "); got != want[i] {
			t.Errorf("%s = %s, want %s", specsFiles[i], got, want[i])
		}
	}
	if again, err := c.derive(t.Context()); err != nil || again != d {
		t.Error("made twice")
	}
}

// readSpecs reads a marshalled index.
func readSpecs(t testing.TB, b []byte) []string {
	t.Helper()
	raw, err := gzipped(bytes.NewReader(b), "specs", 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	v, err := readMarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range v.items {
		out = append(out, x.items[0].str+" "+x.items[1].versionString()+" "+x.items[2].platformString())
	}
	return out
}

func FuzzVersions(f *testing.F) {
	f.Add("created_at: x\n---\na 1.0,-1.0 "+md5A+"\nb 2 "+md5A+"\na 1.0 "+md5A+"\n", uint8(3))
	f.Fuzz(func(t *testing.T, text string, cut uint8) {
		take := func() *lister {
			return &lister{excluded: func(n string) bool { return n == "b" }, screened: &policy.Screened{Versions: map[string]map[string]bool{"a": {"1.0": true}}}, seen: map[string][]string{}, had: counter{}}
		}
		whole, err := makeCatalog([]io.Reader{strings.NewReader(text)}, take().take)
		if err != nil {
			return
		}
		got := whole.versions.text(t)
		lines := strings.SplitAfter(text, "\n")
		part, err := makeCatalog([]io.Reader{strings.NewReader(strings.Join(lines[:min(int(cut), len(lines))], ""))}, take().take)
		if err == nil && !strings.HasPrefix(got, part.versions.text(t)) && strings.HasPrefix(got, part.head+indexHead) {
			t.Fatalf("%q does not start with %q", got, part.versions.text(t))
		}
		if again, err := makeCatalog([]io.Reader{strings.NewReader(got)}, wholly); err != nil || again.versions.text(t) != got {
			t.Fatalf("%q is read as another: %v", got, err)
		}
	})
}
