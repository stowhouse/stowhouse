package apt

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/stowhouse/stowhouse/internal/hosted"
)

const testControl = "Package: hello\nVersion: 1:2.10-3\nArchitecture: amd64\nMaintainer: Test <t@example.invalid>\n" +
	"Depends: libc6 (>= 2.34)\nDescription: greets\n a longer description\n .\n second paragraph\n"

// arMember is one member of a test ar archive.
type arMember struct {
	name string
	body []byte
}

// arArchive builds an ar archive of members.
func arArchive(members ...arMember) []byte {
	var out bytes.Buffer
	out.WriteString(arMagic)
	for _, m := range members {
		fmt.Fprintf(&out, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, 0, 0, 0, "100644", len(m.body))
		out.Write(m.body)
		if len(m.body)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

// tarOf builds a tar archive of name, body pairs, in order.
func tarOf(t testing.TB, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i := 0; i+1 < len(files); i += 2 {
		if err := tw.WriteHeader(&tar.Header{Name: files[i], Mode: 0o644, Size: int64(len(files[i+1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gz(t testing.TB, b []byte) []byte {
	t.Helper()
	return hosted.Gzip(b)
}

// xzOf returns b xz-compressed, as dpkg-deb compresses by default.
func xzOf(t testing.TB, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := xz.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil || w.Close() != nil {
		t.Fatal("xz failed")
	}
	return out.Bytes()
}

// zstOf returns b zstd-compressed, as recent Ubuntu dpkg-deb compresses.
func zstOf(t testing.TB, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := zstd.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil || w.Close() != nil {
		t.Fatal("zstd failed")
	}
	return out.Bytes()
}

// testDeb returns a .deb with control as its control file.
func testDeb(t testing.TB, control string) []byte {
	t.Helper()
	return arArchive(
		arMember{"debian-binary", []byte("2.0\n")},
		arMember{"control.tar.gz", gz(t, tarOf(t, "./md5sums", "", "./control", control))},
		arMember{"data.tar.gz", gz(t, tarOf(t))},
	)
}

func TestReadControlFile(t *testing.T) {
	ok := map[string][]byte{
		"gzip": testDeb(t, testControl),
		"plain tar and GNU names": arArchive(arMember{"debian-binary/", []byte("2.0\n")},
			arMember{"control.tar/", tarOf(t, "control", testControl)}, arMember{"data.tar/", tarOf(t)}),
		"reserved member": arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"_gpgbuilder", []byte("x")},
			arMember{"control.tar.gz", gz(t, tarOf(t, "./control", testControl))}, arMember{"data.tar.xz", nil}),
		"xz": arArchive(arMember{"debian-binary", []byte("2.0\n")},
			arMember{"control.tar.xz", xzOf(t, tarOf(t, "./md5sums", "", "./control", testControl))}, arMember{"data.tar.xz", nil}),
		"zstd": arArchive(arMember{"debian-binary", []byte("2.0\n")},
			arMember{"control.tar.zst", zstOf(t, tarOf(t, "./control", testControl))}, arMember{"data.tar.zst", nil}),
	}
	for name, deb := range ok {
		t.Run(name, func(t *testing.T) {
			b, err := readControlFile(bytes.NewReader(deb))
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != testControl {
				t.Errorf("control = %q", b)
			}
		})
	}

	oldTar := maxControlTar
	maxControlTar = 2 << 20
	t.Cleanup(func() { maxControlTar = oldTar })
	ctl := gz(t, tarOf(t, "./control", testControl))
	big := make([]byte, maxControlMember+1)
	bombTar := tarOf(t, "./big", string(make([]byte, maxControlTar)), "./control", testControl)
	bomb := gz(t, bombTar)
	xzBomb := xzOf(t, bombTar)
	hugeDict := xzOf(t, tarOf(t, "./control", testControl))
	hugeDict[12+bytes.Index(hugeDict[12:], []byte{0x21, 0x01})+2] = 40
	bigWindow := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x88, 0x09, 0x00, 0x00, 'a'}
	control := func(name string, body []byte) []byte {
		return arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{name, body}, arMember{"data.tar", nil})
	}
	var symlink bytes.Buffer
	tw := tar.NewWriter(&symlink)
	_ = tw.WriteHeader(&tar.Header{Name: "./control", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = tw.Close()
	var hugeControl bytes.Buffer
	tw = tar.NewWriter(&hugeControl)
	_ = tw.WriteHeader(&tar.Header{Name: "./control", Typeflag: tar.TypeReg, Size: maxControlFile + 1})
	_, _ = tw.Write(make([]byte, maxControlFile+1))
	_ = tw.Close()
	bad := map[string]struct {
		deb  []byte
		want string
	}{
		"empty":            {nil, "not an ar archive"},
		"not ar":           {[]byte("PK\x03\x04 a zip file"), "not an ar archive"},
		"no members":       {[]byte(arMagic), "first member must be debian-binary"},
		"wrong first":      {arArchive(arMember{"control.tar.gz", ctl}), "first member must be debian-binary"},
		"format 3":         {arArchive(arMember{"debian-binary", []byte("3.0\n")}), "format version"},
		"no control":       {arArchive(arMember{"debian-binary", []byte("2.0\n")}), "no control archive"},
		"other member":     {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"data.tar.gz", nil}), "expected the control archive"},
		"not xz":           {control("control.tar.xz", []byte("x")), "control.tar.xz: malformed"},
		"xz dictionary":    {control("control.tar.xz", hugeDict), "LZMA2 dictionary larger than 64 MiB"},
		"xz bomb":          {control("control.tar.xz", xzBomb), "uncompressed"},
		"xz truncated":     {control("control.tar.xz", xzBomb)[:200], "control.tar.xz is truncated"},
		"not zstd":         {control("control.tar.zst", []byte("x")), "zstd"},
		"zstd window":      {control("control.tar.zst", bigWindow), "zstd window larger than 64 MiB"},
		"zstd bomb":        {control("control.tar.zst", zstOf(t, bombTar)), "uncompressed"},
		"not gzip":         {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", []byte("plain")}), "not gzip"},
		"oversize member":  {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar", big}), "larger than"},
		"gzip bomb":        {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", bomb}), "uncompressed"},
		"no control file":  {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar", tarOf(t, "./md5sums", "")}), "no control file"},
		"symlink control":  {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar", symlink.Bytes()}), "not a regular file"},
		"oversize control": {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar", hugeControl.Bytes()}), "control file is larger"},
		"no data":          {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", ctl}), "no data archive"},
		"truncated":        {testDeb(t, testControl)[:100], "no control archive"},
		"cut in control":   {testDeb(t, testControl)[:200], "does not read"},
		"too many reserved": {arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"_1", nil}, arMember{"_2", nil}, arMember{"_3", nil},
			arMember{"_4", nil}, arMember{"_5", nil}, arMember{"_6", nil}, arMember{"_7", nil}, arMember{"_8", nil}, arMember{"_9", nil}), "expected the control archive"},
	}
	for name, c := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := readControlFile(bytes.NewReader(c.deb))
			if !errors.Is(err, errDeb) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want errDeb with %q", err, c.want)
			}
		})
	}
}

func TestArReaderHeaders(t *testing.T) {
	hdr := func(name, size, end string) []byte {
		return []byte(arMagic + fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10s", name, 0, 0, 0, "100644", size) + end)
	}
	for name, b := range map[string][]byte{
		"terminator":    hdr("a", "1", "xx"),
		"negative size": hdr("a", "-1", "`\n"),
		"blank size":    hdr("a", "", "`\n"),
		"hex size":      hdr("a", "0x10", "`\n"),
		"slash name":    hdr("a/b", "1", "`\n"),
		"blank name":    hdr("", "1", "`\n"),
		"short header":  []byte(arMagic + "debian-binary"),
	} {
		t.Run(name, func(t *testing.T) {
			ar, err := newArReader(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := ar.Next(); !errors.Is(err, errDeb) {
				t.Fatalf("Next = %v, want errDeb", err)
			}
		})
	}
	// The last member's padding byte may be missing.
	b := arArchive(arMember{"a", []byte("x")})
	ar, _ := newArReader(bytes.NewReader(b[:len(b)-1]))
	if _, _, err := ar.Next(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ar.Next(); err.Error() != "EOF" {
		t.Errorf("after the last member: %v, want EOF", err)
	}
}

func TestParseControl(t *testing.T) {
	c, err := parseControl([]byte("\n" + testControl + "SHA256: forged\nSize: 1\n Size continuation\nFilename: x\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Package != "hello" || c.Version != "1:2.10-3" || c.Architecture != "amd64" || c.Description != "greets" {
		t.Errorf("control = %+v", c)
	}
	if c.text != testControl {
		t.Errorf("text = %q, want the control file without computed fields", c.text)
	}
	c, err = parseControl([]byte("Package: a0\nVersion: 1.0\nArchitecture: all\nEmpty:\n x\n"))
	if err != nil || c.text != "Package: a0\nVersion: 1.0\nArchitecture: all\nEmpty:\n x\n" {
		t.Errorf("empty first line: %q, %v", c.text, err)
	}

	base := "Package: hello\nVersion: 1.0\nArchitecture: amd64\n"
	for name, c := range map[string]struct{ text, want string }{
		"not utf-8":     {base + "X: \xff\n", "not UTF-8"},
		"control char":  {base + "X: a\x01b\n", "control character"},
		"carriage ret":  {base + "X: a\r\n", "control character"},
		"two":           {base + "\n" + base, "more than one paragraph"},
		"lone cont":     {" x\n" + base, "continues no field"},
		"no colon":      {base + "junk\n", "not a field"},
		"comment":       {base + "#X: y\n", "not a field"},
		"dash":          {base + "-X: y\n", "not a field"},
		"duplicate":     {base + "package: x\n", "given twice"},
		"no package":    {"Version: 1.0\nArchitecture: amd64\n", "Package"},
		"bad package":   {strings.Replace(base, "hello", "Hello", 1), "Package"},
		"bad version":   {strings.Replace(base, "1.0", "v1", 1), "Version"},
		"bad arch":      {strings.Replace(base, "amd64", "AMD64", 1), "Architecture"},
		"too many":      {base + manyFields(maxControlFields), "more than"},
		"long name":     {base + strings.Repeat("x", 129) + ": y\n", "not a field"},
		"empty name":    {base + ": y\n", "not a field"},
		"blank in cont": {base + "X: a\n \n", "more than one paragraph"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseControl([]byte(c.text))
			if !errors.Is(err, errDeb) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want errDeb with %q", err, c.want)
			}
		})
	}
}

func manyFields(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "X-F%d: v\n", i)
	}
	return b.String()
}

func TestDebNames(t *testing.T) {
	for v, want := range map[string]bool{
		"1.0": true, "1:2.10-3": true, "2.0~rc1+dfsg-1ubuntu0.1": true, "1.0-1-2": true, "0": true,
		"": false, "v1": false, ":1": false, "a:1": false, "1:": false, "1.0-": false, "1.0-a_b": false, "1 0": false,
		strings.Repeat("1", 256): false,
	} {
		if got := validDebVersion(v); got != want {
			t.Errorf("validDebVersion(%q) = %v", v, got)
		}
	}
	for n, want := range map[string]bool{"hello": true, "g++": true, "lib.x-1": true, "a": false, "-a": false, "Ab": false, "a_b": false} {
		if got := validPackageName(n); got != want {
			t.Errorf("validPackageName(%q) = %v", n, got)
		}
	}
	if p := poolPath("main", "libfoo", "1:2.0-1", "amd64"); p != "pool/main/libf/libfoo/libfoo_2.0-1_amd64.deb" {
		t.Errorf("poolPath lib = %s", p)
	}
	if p := poolPath("tools", "hello", "1.0", "all"); p != "pool/tools/h/hello/hello_1.0_all.deb" {
		t.Errorf("poolPath = %s", p)
	}
	if p := poolPath("main", "lib", "1.0", "all"); p != "pool/main/l/lib/lib_1.0_all.deb" {
		t.Errorf("poolPath lib alone = %s", p)
	}
	for name, ok := range map[string]bool{
		"hello_1.0_amd64.deb": true, "hello_1.0-1_all.deb": true,
		"hello_1.0_amd64.udeb": false, "hello_1.0.deb": false, "hello_1:1.0_amd64.deb": false, "Hello_1.0_amd64.deb": false,
		"hello_1.0_AMD64.deb": false, "hello_1_0_amd64.deb": false,
	} {
		if _, _, _, got := parseDebFileName(name); got != ok {
			t.Errorf("parseDebFileName(%q) ok = %v", name, got)
		}
	}
}
