package maven

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

var _ format.CacheDescriber = Format{}

// maxDescribedPOM is how much of a POM DescribeCached reads.
const maxDescribedPOM = 4 << 20

// DescribesCached implements format.CacheDescriber: every artifact a maven
// proxy caches is a file of a version.
func (Format) DescribesCached(meta.ArtifactKey) bool { return true }

// DescribeCached implements format.CacheDescriber: the version is the
// newest cached, a release if there is one (a timestamped build of a
// SNAPSHOT is none, ADR 0078), and the description that of
// its POM, or the POM's name for want of one. What a POM inherits from its
// parent is not looked up.
func (Format) DescribeCached(arts []meta.Artifact, open func(meta.Artifact) (io.ReadCloser, error)) (format.Description, error) {
	versions := make([]string, len(arts))
	for i, a := range arts {
		versions[i] = a.Coordinates.Version
	}
	latest, _ := latestRelease(versions)
	_, release := latestRelease(slices.DeleteFunc(slices.Clone(versions), func(v string) bool {
		_, build := version.MavenSnapshotVersion(v)
		return build
	}))
	d := format.Description{Name: arts[0].Coordinates.Name, Version: release}
	if d.Version == "" {
		d.Version = latest
	}
	for _, a := range arts {
		if a.Coordinates.Version != d.Version || !strings.HasSuffix(a.Filename, ".pom") {
			continue
		}
		rc, err := open(a)
		if err != nil {
			return d, err
		}
		defer rc.Close()
		if d.Description, err = pomDescription(io.LimitReader(rc, maxDescribedPOM)); err != nil {
			return d, fmt.Errorf("maven: describe %s: %w", a.Coordinates, err)
		}
		break
	}
	return d, nil
}

// pomDescription returns the text of the POM's own <description>, or else
// of its <name>. One that is a property ("${project.artifactId}") counts
// as absent.
func pomDescription(r io.Reader) (string, error) {
	dec := xml.NewDecoder(r)
	root := false
	name := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%w: a POM without a <project> element", errMalformed)
		}
		if err != nil {
			return "", fmt.Errorf("%w: %w", errMalformed, err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			return name, nil
		case xml.StartElement:
			switch {
			case !root && t.Name.Local != "project":
				return "", fmt.Errorf("%w: a POM's root element is <%s>", errMalformed, t.Name.Local)
			case !root:
				root = true
				continue
			case t.Name.Local != "description" && t.Name.Local != "name":
				if err := dec.Skip(); err != nil {
					return "", fmt.Errorf("%w: %w", errMalformed, err)
				}
				continue
			}
			var v struct {
				Text string `xml:",chardata"`
			}
			if err := dec.DecodeElement(&v, &t); err != nil {
				return "", fmt.Errorf("%w: %w", errMalformed, err)
			}
			text := strings.Join(strings.Fields(v.Text), " ")
			switch {
			case text == "" || strings.Contains(text, "${"):
			case t.Name.Local == "description":
				return text, nil
			default:
				name = text
			}
		}
	}
}
