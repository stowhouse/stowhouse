package maven

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxListedVersions bounds the versions one maven-metadata.xml may list.
// The artifacts with the most versions on Maven Central list a few
// thousand; a document listing more than this is refused as malformed
// rather than evaluated.
const maxListedVersions = 50000

// errMalformed is wrapped by errors for an upstream document that is not
// what the protocol says it is.
var errMalformed = errors.New("maven: malformed upstream document")

// metadata is what stowhouse reads of a maven-metadata.xml: the elements
// of Maven's repository metadata model that artifact-level, plugin-group
// and SNAPSHOT version-level documents carry. Text is trimmed, as Maven
// trims it. Unknown elements (and <snapshot>'s <localCopy>, which only a
// local repository writes) are not read, so a rendered document leaves
// them out.
type metadata struct {
	groupID, artifactID, version string
	// hasVersioning reports a <versioning> element.
	hasVersioning bool
	latest        string
	release       string
	versions      []string
	lastUpdated   string
	plugins       []plugin
	// hasSnapshot reports a <snapshot> element: a SNAPSHOT version's
	// newest timestamped build, snapshotTimestamp ("yyyyMMdd.HHmmss")
	// and snapshotBuild (its build number).
	hasSnapshot                      bool
	snapshotTimestamp, snapshotBuild string
	// snapshotVersions are the files of a SNAPSHOT version's newest
	// builds, one per classifier and extension.
	snapshotVersions []snapshotVersion
}

// snapshotVersion is one entry of <snapshotVersions>: the newest build of
// the file with classifier and extension, value its version as the file
// name spells it ("1.0-20261127.120000-3") and updated when it was
// deployed (lastUpdatedLayout).
type snapshotVersion struct {
	classifier, extension, value, updated string
}

// plugin is one entry of a plugin-group document's <plugins>.
type plugin struct {
	name, prefix, artifactID string
}

// The raw* types decode a document. Every element is a slice so that a
// repeated one, which Maven's strict metadata reader refuses ("Duplicated
// tag"), is detected rather than silently taking the last value: one
// element must not tell stowhouse one thing and a client another.
type rawMetadata struct {
	XMLName    xml.Name        `xml:"metadata"`
	GroupID    []string        `xml:"groupId"`
	ArtifactID []string        `xml:"artifactId"`
	Version    []string        `xml:"version"`
	Versioning []rawVersioning `xml:"versioning"`
	Plugins    []rawPlugins    `xml:"plugins"`
}

type rawVersioning struct {
	Latest           []string              `xml:"latest"`
	Release          []string              `xml:"release"`
	Snapshot         []rawSnapshot         `xml:"snapshot"`
	Versions         []rawVersions         `xml:"versions"`
	LastUpdated      []string              `xml:"lastUpdated"`
	SnapshotVersions []rawSnapshotVersions `xml:"snapshotVersions"`
}

type rawSnapshot struct {
	Timestamp   []string `xml:"timestamp"`
	BuildNumber []string `xml:"buildNumber"`
}

type rawSnapshotVersions struct {
	SnapshotVersion []rawSnapshotVersion `xml:"snapshotVersion"`
}

type rawSnapshotVersion struct {
	Classifier []string `xml:"classifier"`
	Extension  []string `xml:"extension"`
	Value      []string `xml:"value"`
	Updated    []string `xml:"updated"`
}

type rawVersions struct {
	Version []string `xml:"version"`
}

type rawPlugins struct {
	Plugin []rawPlugin `xml:"plugin"`
}

type rawPlugin struct {
	Name       []string `xml:"name"`
	Prefix     []string `xml:"prefix"`
	ArtifactID []string `xml:"artifactId"`
}

// parseMetadata reads a maven-metadata.xml. The document must be one
// <metadata> element in UTF-8, with nothing but whitespace, comments and
// processing instructions after it, and no element Maven reads may be
// repeated; anything else is an error wrapping errMalformed. encoding/xml
// expands no external entities and reads no DTD, so the document cannot
// make stowhouse fetch anything or expand without bound.
func parseMetadata(r io.Reader) (*metadata, error) {
	dec := xml.NewDecoder(r) //nolint:gosec // encoding/xml expands no external entity and reads no DTD; callers bound the document.
	var raw rawMetadata
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("%w: maven-metadata.xml: %w", errMalformed, err)
	}
	if err := atEnd(dec); err != nil {
		return nil, err
	}
	m := &metadata{}
	var err error
	one := func(name string, vs []string) string {
		if err != nil {
			return ""
		}
		var s string
		s, err = single(name, vs)
		return s
	}
	m.groupID = one("groupId", raw.GroupID)
	m.artifactID = one("artifactId", raw.ArtifactID)
	m.version = one("version", raw.Version)
	if err != nil {
		return nil, err
	}
	switch len(raw.Versioning) {
	case 0:
	case 1:
		v := raw.Versioning[0]
		m.hasVersioning = true
		m.latest = one("latest", v.Latest)
		m.release = one("release", v.Release)
		m.lastUpdated = one("lastUpdated", v.LastUpdated)
		if len(v.Versions) > 1 {
			return nil, fmt.Errorf("%w: maven-metadata.xml repeats <versions>", errMalformed)
		}
		if len(v.Versions) == 1 {
			if n := len(v.Versions[0].Version); n > maxListedVersions {
				return nil, fmt.Errorf("%w: maven-metadata.xml lists %d versions, more than %d", errMalformed, n, maxListedVersions)
			}
			for _, s := range v.Versions[0].Version {
				// An empty <version/> names no version and renders to
				// nothing, so it is not kept: keeping it would make
				// render's choice to write <versions> depend on it, and
				// a second pass would render differently.
				if s = strings.TrimSpace(s); s != "" {
					m.versions = append(m.versions, s)
				}
			}
		}
		if err := m.parseSnapshot(v); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: maven-metadata.xml repeats <versioning>", errMalformed)
	}
	if len(raw.Plugins) > 1 {
		return nil, fmt.Errorf("%w: maven-metadata.xml repeats <plugins>", errMalformed)
	}
	if len(raw.Plugins) == 1 {
		for _, p := range raw.Plugins[0].Plugin {
			m.plugins = append(m.plugins, plugin{
				name:       one("plugin name", p.Name),
				prefix:     one("plugin prefix", p.Prefix),
				artifactID: one("plugin artifactId", p.ArtifactID),
			})
		}
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// parseSnapshot reads the snapshot elements of v into m.
func (m *metadata) parseSnapshot(v rawVersioning) error {
	if len(v.Snapshot) > 1 || len(v.SnapshotVersions) > 1 {
		return fmt.Errorf("%w: maven-metadata.xml repeats <snapshot> or <snapshotVersions>", errMalformed)
	}
	var err error
	one := func(name string, vs []string) string {
		if err != nil {
			return ""
		}
		var s string
		s, err = single(name, vs)
		return s
	}
	if len(v.Snapshot) == 1 {
		m.hasSnapshot = true
		m.snapshotTimestamp = one("timestamp", v.Snapshot[0].Timestamp)
		m.snapshotBuild = one("buildNumber", v.Snapshot[0].BuildNumber)
	}
	if len(v.SnapshotVersions) == 1 {
		svs := v.SnapshotVersions[0].SnapshotVersion
		if len(svs) > maxListedVersions {
			return fmt.Errorf("%w: maven-metadata.xml lists %d snapshot versions, more than %d", errMalformed, len(svs), maxListedVersions)
		}
		for _, sv := range svs {
			m.snapshotVersions = append(m.snapshotVersions, snapshotVersion{
				classifier: one("classifier", sv.Classifier),
				extension:  one("extension", sv.Extension),
				value:      one("value", sv.Value),
				updated:    one("updated", sv.Updated),
			})
		}
	}
	return err
}

// single returns the trimmed text of an element that may appear at most
// once.
func single(name string, vs []string) (string, error) {
	switch len(vs) {
	case 0:
		return "", nil
	case 1:
		return strings.TrimSpace(vs[0]), nil
	default:
		return "", fmt.Errorf("%w: maven-metadata.xml repeats <%s>", errMalformed, name)
	}
}

// atEnd reports an error unless dec has only whitespace, comments and
// processing instructions left.
func atEnd(dec *xml.Decoder) error {
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: maven-metadata.xml: %w", errMalformed, err)
		}
		switch t := t.(type) {
		case xml.Comment, xml.ProcInst:
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return fmt.Errorf("%w: maven-metadata.xml has text after its root element", errMalformed)
			}
		default:
			return fmt.Errorf("%w: maven-metadata.xml has content after its root element", errMalformed)
		}
	}
}

// render writes m as a maven-metadata.xml: a fixed layout, every value
// escaped, empty elements left out (<versions> too in a document with
// snapshot elements, as a SNAPSHOT version's own metadata has none). The
// same metadata always renders to the same bytes.
func (m *metadata) render() []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\n")
	elem(&b, "  ", "groupId", m.groupID)
	elem(&b, "  ", "artifactId", m.artifactID)
	elem(&b, "  ", "version", m.version)
	if m.hasVersioning {
		b.WriteString("  <versioning>\n")
		elem(&b, "    ", "latest", m.latest)
		elem(&b, "    ", "release", m.release)
		if m.hasSnapshot {
			b.WriteString("    <snapshot>\n")
			elem(&b, "      ", "timestamp", m.snapshotTimestamp)
			elem(&b, "      ", "buildNumber", m.snapshotBuild)
			b.WriteString("    </snapshot>\n")
		}
		if len(m.versions) > 0 || !m.hasSnapshot && len(m.snapshotVersions) == 0 {
			b.WriteString("    <versions>\n")
			for _, v := range m.versions {
				elem(&b, "      ", "version", v)
			}
			b.WriteString("    </versions>\n")
		}
		elem(&b, "    ", "lastUpdated", m.lastUpdated)
		if len(m.snapshotVersions) > 0 {
			b.WriteString("    <snapshotVersions>\n")
			for _, sv := range m.snapshotVersions {
				b.WriteString("      <snapshotVersion>\n")
				elem(&b, "        ", "classifier", sv.classifier)
				elem(&b, "        ", "extension", sv.extension)
				elem(&b, "        ", "value", sv.value)
				elem(&b, "        ", "updated", sv.updated)
				b.WriteString("      </snapshotVersion>\n")
			}
			b.WriteString("    </snapshotVersions>\n")
		}
		b.WriteString("  </versioning>\n")
	}
	if len(m.plugins) > 0 {
		b.WriteString("  <plugins>\n")
		for _, p := range m.plugins {
			b.WriteString("    <plugin>\n")
			elem(&b, "      ", "name", p.name)
			elem(&b, "      ", "prefix", p.prefix)
			elem(&b, "      ", "artifactId", p.artifactID)
			b.WriteString("    </plugin>\n")
		}
		b.WriteString("  </plugins>\n")
	}
	b.WriteString("</metadata>\n")
	return b.Bytes()
}

// elem writes <name>value</name> on its own line, or nothing for an empty
// value.
func elem(b *bytes.Buffer, indent, name, value string) {
	if value == "" {
		return
	}
	b.WriteString(indent + "<" + name + ">")
	_ = xml.EscapeText(b, []byte(value))
	b.WriteString("</" + name + ">\n")
}
