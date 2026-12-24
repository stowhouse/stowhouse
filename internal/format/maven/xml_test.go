package maven

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const centralMetadata = `<?xml version="1.0" encoding="UTF-8"?>
<metadata modelVersion="1.1.0" xmlns="http://maven.apache.org/METADATA/1.1.0">
  <groupId>junit</groupId>
  <artifactId>junit</artifactId>
  <versioning>
    <latest> 4.13.2 </latest>
    <release>4.13.2</release>
    <versions>
      <version>4.12</version>
      <version>4.13.1</version>
      <version>4.13.2</version>
    </versions>
    <lastUpdated>20210213164433</lastUpdated>
    <snapshot><timestamp>x</timestamp></snapshot>
  </versioning>
  <unknown>ignored</unknown>
</metadata>
<!-- trailing comment -->
`

func TestParseMetadata(t *testing.T) {
	m, err := parseMetadata(strings.NewReader(centralMetadata))
	if err != nil {
		t.Fatal(err)
	}
	if m.groupID != "junit" || m.artifactID != "junit" || !m.hasVersioning || m.latest != "4.13.2" ||
		m.release != "4.13.2" || m.lastUpdated != "20210213164433" ||
		!slices.Equal(m.versions, []string{"4.12", "4.13.1", "4.13.2"}) || !m.hasSnapshot || m.snapshotTimestamp != "x" {
		t.Errorf("parsed %+v", m)
	}
	want := `<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>junit</groupId>
  <artifactId>junit</artifactId>
  <versioning>
    <latest>4.13.2</latest>
    <release>4.13.2</release>
    <snapshot>
      <timestamp>x</timestamp>
    </snapshot>
    <versions>
      <version>4.12</version>
      <version>4.13.1</version>
      <version>4.13.2</version>
    </versions>
    <lastUpdated>20210213164433</lastUpdated>
  </versioning>
</metadata>
`
	if got := string(m.render()); got != want {
		t.Errorf("render =\n%s\nwant\n%s", got, want)
	}
}

func TestParsePluginGroupMetadata(t *testing.T) {
	src := `<metadata><plugins>
  <plugin><name>Apache Maven Clean Plugin</name><prefix>clean</prefix><artifactId>maven-clean-plugin</artifactId></plugin>
  <plugin><name>A &amp; B</name><prefix>ab</prefix><artifactId>ab-plugin</artifactId></plugin>
</plugins><version>1</version></metadata>`
	m, err := parseMetadata(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if m.hasVersioning || len(m.plugins) != 2 || m.plugins[1] != (plugin{name: "A & B", prefix: "ab", artifactID: "ab-plugin"}) || m.version != "1" {
		t.Fatalf("parsed %+v", m)
	}
	out := string(m.render())
	if strings.Contains(out, "<versioning>") || !strings.Contains(out, "<name>A &amp; B</name>") || !strings.Contains(out, "<prefix>clean</prefix>") {
		t.Errorf("render =\n%s", out)
	}
	again, err := parseMetadata(strings.NewReader(out))
	if err != nil || len(again.plugins) != 2 || again.plugins[0] != m.plugins[0] {
		t.Errorf("rendered plugin metadata does not round-trip: %v %+v", err, again)
	}
}

func TestParseMetadataMalformed(t *testing.T) {
	for name, src := range map[string]string{
		"empty":               "",
		"not xml":             "{}",
		"other root":          "<project/>",
		"unclosed":            "<metadata><groupId>g</groupId>",
		"text after root":     "<metadata/>junk",
		"element after root":  "<metadata/><metadata/>",
		"repeated groupId":    "<metadata><groupId>a</groupId><groupId>b</groupId></metadata>",
		"repeated artifactId": "<metadata><artifactId>a</artifactId><artifactId>b</artifactId></metadata>",
		"repeated version":    "<metadata><version>1</version><version>2</version></metadata>",
		"repeated versioning": "<metadata><versioning/><versioning/></metadata>",
		"repeated versions":   "<metadata><versioning><versions/><versions/></versioning></metadata>",
		"repeated latest":     "<metadata><versioning><latest>1</latest><latest>2</latest></versioning></metadata>",
		"repeated release":    "<metadata><versioning><release>1</release><release>2</release></versioning></metadata>",
		"repeated updated":    "<metadata><versioning><lastUpdated>1</lastUpdated><lastUpdated>2</lastUpdated></versioning></metadata>",
		"repeated plugins":    "<metadata><plugins/><plugins/></metadata>",
		"repeated plugin key": "<metadata><plugins><plugin><prefix>a</prefix><prefix>b</prefix></plugin></plugins></metadata>",
		"latin-1":             `<?xml version="1.0" encoding="ISO-8859-1"?><metadata/>`,
		"unknown entity":      "<metadata><groupId>&foo;</groupId></metadata>",
	} {
		if m, err := parseMetadata(strings.NewReader(src)); !errors.Is(err, errMalformed) {
			t.Errorf("%s: parseMetadata = %+v, %v; want errMalformed", name, m, err)
		}
	}
}

func TestParseMetadataDoctypeNotExpanded(t *testing.T) {
	src := `<?xml version="1.0"?>
<!DOCTYPE metadata [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<metadata><groupId>g</groupId></metadata>`
	m, err := parseMetadata(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if m.groupID != "g" {
		t.Errorf("groupId %q", m.groupID)
	}
}

func TestParseChecksum(t *testing.T) {
	const sha1Hex = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	for in, ok := range map[string]bool{
		sha1Hex:                                  true,
		strings.ToUpper(sha1Hex) + "\n":          true,
		"  " + sha1Hex + "  lib-1.0.jar\r\n":     true,
		"SHA1(lib-1.0.jar)= " + sha1Hex:          true,
		"SHA1 (lib-1.0.jar) = " + sha1Hex + "\n": true,
		"":                                       false,
		"da39a3ee":                               false,
		"zz39a3ee5e6b4b0d3255bfef95601890afd80709": false,
		sha1Hex + "0":            false,
		"SHA1(lib-1.0.jar)= ":    false,
		"<html>not found</html>": false,
	} {
		if _, got := parseChecksum([]byte(in), 20); got != ok {
			t.Errorf("parseChecksum(%q) ok = %v, want %v", in, got, ok)
		}
	}
	if _, ok := parseChecksum([]byte(sha1Hex), 32); ok {
		t.Error("a SHA-1 parsed as a SHA-256")
	}
}

func TestNewest(t *testing.T) {
	vs := []string{"1.10", "1.9", "2.0-rc1", "1.2"}
	if got := newest(vs, false); got != "2.0-rc1" {
		t.Errorf("newest = %q", got)
	}
	if got := newest(vs, true); got != "1.10" {
		t.Errorf("newest release = %q", got)
	}
	if got := newest([]string{"1.0-alpha1", "1.0-beta1"}, true); got != "1.0-beta1" {
		t.Errorf("newest release with only pre-releases = %q", got)
	}
	if got := newest(nil, true); got != "" {
		t.Errorf("newest(nil) = %q", got)
	}
}

func TestNewestSet(t *testing.T) {
	vs := []string{"1.10", "1.9", "2.0", "1.2", "0.1"}
	got := newestSet(vs, 2)
	if len(got) != 2 || !got["2.0"] || !got["1.10"] {
		t.Errorf("newestSet(2) = %v", got)
	}
	if got := newestSet(vs, 10); len(got) != len(vs) {
		t.Errorf("newestSet(10) = %v", got)
	}
}

// TestParseMetadataEmptyVersions checks that an empty <version/> names no
// version and that a document with one renders to the same bytes on every
// pass, with and without snapshot elements (which decide whether an empty
// <versions> is written).
func TestParseMetadataEmptyVersions(t *testing.T) {
	for name, in := range map[string]string{
		"with snapshot":    `<metadata><versioning><versions><version></version></versions><snapshot></snapshot></versioning></metadata>`,
		"without snapshot": `<metadata><versioning><versions><version> </version><version>1</version><version/></versions></versioning></metadata>`,
		"empty versions":   `<metadata><versioning><versions/><snapshot/></versioning></metadata>`,
	} {
		t.Run(name, func(t *testing.T) {
			m, err := parseMetadata(strings.NewReader(in))
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(m.versions, "") {
				t.Fatalf("versions %q keep an empty version", m.versions)
			}
			first := m.render()
			again, err := parseMetadata(strings.NewReader(string(first)))
			if err != nil {
				t.Fatalf("rendered document does not parse: %v\n%s", err, first)
			}
			if second := again.render(); string(second) != string(first) {
				t.Errorf("rendering is not a fixed point:\n%s\n---\n%s", first, second)
			}
		})
	}
}

func TestParseMetadataVersionCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<metadata><versioning><versions>")
	for range maxListedVersions + 1 {
		b.WriteString("<version>1</version>")
	}
	b.WriteString("</versions></versioning></metadata>")
	if _, err := parseMetadata(strings.NewReader(b.String())); !errors.Is(err, errMalformed) {
		t.Errorf("%d versions: %v, want errMalformed", maxListedVersions+1, err)
	}
}
