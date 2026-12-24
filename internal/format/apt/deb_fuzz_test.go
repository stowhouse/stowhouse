package apt

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// FuzzArReader checks that the ar reader never panics, never reports a
// negative size, never reads a member past its size and fails only with
// errDeb (or io.EOF at the end).
func FuzzArReader(f *testing.F) {
	f.Add(testDeb(f, testControl))
	f.Add(arArchive(arMember{"a", []byte("x")}, arMember{"b/", nil}))
	f.Add([]byte(arMagic + "a               0           0     0     100644  99999999999`\n"))
	f.Add([]byte(arMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		ar, err := newArReader(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, errDeb) {
				t.Fatalf("newArReader: %v does not wrap errDeb", err)
			}
			return
		}
		for range 64 {
			name, size, err := ar.Next()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				if !errors.Is(err, errDeb) {
					t.Fatalf("Next: %v does not wrap errDeb", err)
				}
				return
			}
			if size < 0 || name == "" || strings.Contains(name, "/") {
				t.Fatalf("member %q of size %d", name, size)
			}
			n, err := io.Copy(io.Discard, io.LimitReader(ar, 1<<20))
			if n > size {
				t.Fatalf("read %d bytes of a %d-byte member", n, size)
			}
			if err != nil && !errors.Is(err, errDeb) {
				t.Fatalf("Read: %v does not wrap errDeb", err)
			}
		}
	})
}

// FuzzParseControl checks that a control file either parses into a valid
// package with a one-paragraph stanza free of computed fields, or fails
// with errDeb, and never panics.
func FuzzParseControl(f *testing.F) {
	f.Add([]byte(testControl))
	f.Add([]byte("Package: a0\nVersion: 1.0\nArchitecture: all\nSHA256: x\n"))
	f.Add([]byte("Package: a0\n\nVersion: 1.0\n"))
	f.Add([]byte(" x\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := parseControl(data)
		if err != nil {
			if !errors.Is(err, errDeb) {
				t.Fatalf("%v does not wrap errDeb", err)
			}
			return
		}
		if !validPackageName(c.Package) || !validDebVersion(c.Version) || c.Architecture == "" {
			t.Fatalf("invalid identity %+v", c)
		}
		if !strings.HasSuffix(c.text, "\n") || strings.Contains(c.text, "\n\n") {
			t.Fatalf("stanza %q is not one paragraph", c.text)
		}
		for l := range strings.SplitSeq(strings.TrimSuffix(c.text, "\n"), "\n") {
			name, _, _ := strings.Cut(l, ":")
			if l[0] != ' ' && l[0] != '\t' && computedFields[strings.ToLower(name)] {
				t.Fatalf("computed field kept: %q", l)
			}
		}
	})
}

// FuzzReadControlFile checks that reading a .deb's control file, in any
// of its compressions, never panics and fails only with errDeb.
func FuzzReadControlFile(f *testing.F) {
	f.Add(testDeb(f, testControl))
	f.Add(arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar", tarOf(f, "control", testControl)}, arMember{"data.tar", nil}))
	f.Add(arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.xz", xzOf(f, tarOf(f, "control", testControl))}, arMember{"data.tar", nil}))
	f.Add(arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.zst", zstOf(f, tarOf(f, "control", testControl))}, arMember{"data.tar", nil}))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := readControlFile(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, errDeb) {
				t.Fatalf("%v does not wrap errDeb", err)
			}
			return
		}
		if len(b) > maxControlFile {
			t.Fatalf("control file of %d bytes", len(b))
		}
	})
}
