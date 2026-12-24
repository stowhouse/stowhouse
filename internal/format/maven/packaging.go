package maven

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxPackagingPOMBytes bounds the POM PackagingOf's callers read: a POM
// is a few kilobytes, and one larger than this is not read at all.
const MaxPackagingPOMBytes = 4 << 20

// PackagingOf returns the <packaging> of the POM read from r, "jar" when
// the POM has none (Maven's default; packaging is not inherited from a
// parent). It reads only the direct children of <project>. A document
// that is not a POM, or whose packaging is not plain text (a property,
// "${packaging.type}", which only a build resolves), is an error.
func PackagingOf(r io.Reader) (string, error) {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%w: a POM without a <project> element", errMalformed)
		}
		if err != nil {
			return "", fmt.Errorf("%w: %w", errMalformed, err)
		}
		if _, end := tok.(xml.EndElement); end {
			// </project>: every child was read or skipped whole.
			return "jar", nil
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !root {
			if start.Name.Local != "project" {
				return "", fmt.Errorf("%w: a POM's root element is <%s>", errMalformed, start.Name.Local)
			}
			root = true
			continue
		}
		if start.Name.Local != "packaging" {
			if err := dec.Skip(); err != nil {
				return "", fmt.Errorf("%w: %w", errMalformed, err)
			}
			continue
		}
		var b strings.Builder
		for done := false; !done; {
			tok, err := dec.Token()
			if err != nil {
				return "", fmt.Errorf("%w: packaging: %w", errMalformed, err)
			}
			switch tok := tok.(type) {
			case xml.CharData:
				b.Write(tok)
			case xml.StartElement:
				return "", fmt.Errorf("%w: packaging holds an element", errMalformed)
			case xml.EndElement:
				done = true
			}
		}
		text := strings.TrimSpace(b.String())
		switch {
		case text == "":
			return "jar", nil
		case strings.Contains(text, "${"):
			return "", fmt.Errorf("%w: packaging %q is a property", errMalformed, text)
		}
		return text, nil
	}
}

// packagingExtensions are the extensions of the main artifact of the
// packagings Maven itself defines (its default artifact handlers), and of
// "bundle" (maven-bundle-plugin), which every OSGi build uses. "" is a
// packaging with no file beside the POM.
var packagingExtensions = map[string]string{
	"pom": "", "jar": "jar", "maven-plugin": "jar", "ejb": "jar", "bundle": "jar",
	"war": "war", "ear": "ear", "rar": "rar",
}

// SnapshotBuildComplete reports whether the files of one timestamped
// build, given by kind (SnapshotBuildOf), are what a deploy of a project
// with packaging holds at least: its POM, and its main artifact, the file
// without a classifier whose extension the packaging names. A packaging
// Maven does not define is one a build extension brings, whose extension
// only that extension knows: its build is complete with the POM and any
// file without a classifier beside it that is not a signature (of the POM
// or of anything else) or Gradle's module metadata. Attached artifacts (sources, javadoc, any classifier) are
// not in the POM, so the answer says nothing about them.
func SnapshotBuildComplete(packaging string, kinds []string) bool {
	pom, main := false, false
	ext, known := packagingExtensions[packaging]
	for _, k := range kinds {
		classifier, e, _ := strings.Cut(k, ".")
		switch {
		case classifier != "":
		case e == "pom":
			pom = true
		case known:
			main = main || e == ext
		default:
			main = main || !besideArtifact(e)
		}
	}
	return pom && (main || known && ext == "")
}

// besideArtifact reports whether a file without a classifier and with
// extension e is never a build's main artifact: Gradle's module metadata,
// or a signature of any file.
func besideArtifact(e string) bool {
	return e == "module" || strings.HasPrefix(e, "pom.") || strings.HasPrefix(e, "module.") ||
		strings.HasSuffix(e, ".asc") || strings.HasSuffix(e, ".sig") || strings.Contains(e, "sigstore")
}
