package inspect

import (
	"io"
	"path"
	"strings"
)

// maxJarMetaBytes bounds a manifest or a pom.properties, and maxJarPoms
// the pom.properties read from one archive (a shaded jar holds one for
// every library in it).
const (
	maxJarMetaBytes = 1 << 20
	maxJarPoms      = 5000
)

// jarInfo collects what a Java archive says about itself.
type jarInfo struct {
	poms     []Component
	manifest map[string]string
}

// wants reports whether name, a file of the archive, is read by read.
func (j *jarInfo) wants(name string) bool {
	if strings.EqualFold(name, "META-INF/MANIFEST.MF") {
		return true
	}
	return strings.HasPrefix(name, "META-INF/maven/") && path.Base(name) == "pom.properties" && len(j.poms) < maxJarPoms
}

// read reads the manifest or pom.properties name from r.
func (j *jarInfo) read(name string, r io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(r, maxJarMetaBytes))
	if err != nil {
		return err
	}
	if path.Base(name) != "pom.properties" {
		j.manifest = parseManifest(data)
		return nil
	}
	if c, ok := parsePomProperties(data); ok {
		j.poms = append(j.poms, c)
	}
	return nil
}

// parsePomProperties reads the pom.properties Maven writes into a jar:
// groupId, artifactId and version.
func parsePomProperties(data []byte) (Component, bool) {
	var group, artifact, version string
	lines(data, func(l string) {
		key, value, ok := strings.Cut(l, "=")
		if !ok {
			return
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "groupId":
			group = value
		case "artifactId":
			artifact = value
		case "version":
			version = value
		}
	})
	if !okField(group, artifact, version) || strings.ContainsAny(group+artifact, "/: ") || strings.Contains(version, "${") {
		return Component{}, false
	}
	return Component{Type: typeMaven, Name: group + ":" + artifact, Version: version, PURL: purl(typeMaven, group+"/"+artifact, version)}, true
}

// parseManifest reads the main section of a jar manifest: "Name: value"
// lines, a line starting with a space continuing the one before.
func parseManifest(data []byte) map[string]string {
	out := map[string]string{}
	last := ""
	done := false
	lines(data, func(l string) {
		switch {
		case done:
		case l == "":
			done = len(out) > 0
		case l[0] == ' ' && last != "":
			if len(out[last]) < maxFieldBytes {
				out[last] += l[1:]
			}
		default:
			if key, value, ok := strings.Cut(l, ":"); ok && len(out) < 256 {
				last = key
				out[key] = strings.TrimSpace(value)
			}
		}
	})
	return out
}

// components are what the archive at p is and holds: the package of each
// pom.properties in it, or, when it has none, the one its manifest names.
// A manifest gives no groupId, so that component has no package URL and is
// matched against no advisory.
func (j *jarInfo) components(p string) []Component {
	if len(j.poms) > 0 {
		for i := range j.poms {
			j.poms[i].Path = p
		}
		return j.poms
	}
	m := j.manifest
	name, version := m["Bundle-SymbolicName"], m["Bundle-Version"]
	if name == "" || version == "" {
		name, version = m["Implementation-Title"], m["Implementation-Version"]
	}
	name, _, _ = strings.Cut(name, ";") // "name;singleton:=true"
	name = strings.TrimSpace(name)
	if !okField(name, version) {
		return nil
	}
	return []Component{{Type: typeMaven, Name: name, Version: version, Path: p}}
}
