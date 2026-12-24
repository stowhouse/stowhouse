package fakeupstream

import (
	"archive/zip"
	"bytes"
	"crypto/md5"  //nolint:gosec // Maven's .md5 checksum files are MD5 by definition.
	"crypto/sha1" //nolint:gosec // Maven's .sha1 checksum files are SHA-1 by definition.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Maven is a fake Maven repository in the layout of Maven Central: each
// file of a version beside its .sha1 and .md5, and a maven-metadata.xml
// per artifact listing its versions in the order they were added. Every
// file of a version is served with the version's publish time as its
// Last-Modified, as Central serves a file with the time it was stored.
//
// All of its artifacts are synthetic: a test adds them. A jar is a valid
// zip with a manifest, so a build tool can load it (as a build
// extension, for instance).
type Maven struct {
	requestLog
	// URL is the repository's base URL, without a trailing slash.
	URL string

	mu        sync.Mutex
	files     map[string]mavenFile // by path below the root
	versions  map[string][]string  // by "<group path>/<artifactId>"
	metadata  map[string][]byte    // raw maven-metadata.xml overrides, by the same key
	tampered  map[string][]byte    // body overrides by path; the checksums stay the real ones
	noSums    map[string]bool      // paths whose checksum files are 404
	sums      []string             // checksum extensions served beside every file
	failures  map[string]int       // status overrides by path
	published map[string]time.Time // newest publish time per artifact key
}

type mavenFile struct {
	body     []byte
	modified time.Time
}

// MavenArtifact is a synthetic version a test adds.
type MavenArtifact struct {
	Group, Artifact, Version string
	// Packaging is "jar" (the default: a POM and a jar) or "pom" (a POM
	// only, such as a parent).
	Packaging string
	// Parent, when set, is the POM's parent.
	Parent *MavenDep
	// Deps are the POM's compile dependencies.
	Deps []MavenDep
	// Licences are the POM's licences, each a name and a URL, either of
	// which may be "".
	Licences [][2]string
	// Published is the version's publish time: every file's
	// Last-Modified.
	Published time.Time
}

// MavenDep names a version of an artifact.
type MavenDep struct {
	Group, Artifact, Version string
}

// NewMaven starts a fake Maven repository.
func NewMaven(t testing.TB) *Maven {
	t.Helper()
	m := &Maven{
		files:     map[string]mavenFile{},
		versions:  map[string][]string{},
		metadata:  map[string][]byte{},
		tampered:  map[string][]byte{},
		noSums:    map[string]bool{},
		published: map[string]time.Time{},
		sums:      []string{".sha1", ".md5"},
		failures:  map[string]int{},
	}
	srv := httptest.NewServer(http.HandlerFunc(m.serve))
	t.Cleanup(srv.Close)
	m.URL = srv.URL
	return m
}

// MavenDir is the directory of an artifact below a repository root.
func MavenDir(group, artifact string) string {
	return strings.ReplaceAll(group, ".", "/") + "/" + artifact
}

// MavenFile is the path of a file of a version below a repository root,
// for example MavenFile("org.example", "lib", "1.0", ".jar").
func MavenFile(group, artifact, version, suffix string) string {
	return MavenDir(group, artifact) + "/" + version + "/" + artifact + "-" + version + suffix
}

// Add publishes a synthetic version.
func (m *Maven) Add(t testing.TB, a MavenArtifact) {
	t.Helper()
	pom := mavenPOM(a)
	files := map[string][]byte{MavenFile(a.Group, a.Artifact, a.Version, ".pom"): pom}
	if a.Packaging != "pom" {
		jar, err := mavenJar(a)
		if err != nil {
			t.Fatal(err)
		}
		files[MavenFile(a.Group, a.Artifact, a.Version, ".jar")] = jar
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for p, b := range files {
		m.files[p] = mavenFile{body: b, modified: a.Published.UTC()}
	}
	k := MavenDir(a.Group, a.Artifact)
	m.versions[k] = append(m.versions[k], a.Version)
	if a.Published.After(m.published[k]) {
		m.published[k] = a.Published.UTC()
	}
}

// AddSnapshot publishes a timestamped build of the SNAPSHOT version
// a.Version ("1.0-SNAPSHOT") as mvn deploy does: its files under the
// build's name, with a.Published as their Last-Modified and, in the
// version's own maven-metadata.xml, their time; and that document naming
// this build as the newest of each. It returns the version the build's
// file names spell, "1.0-20261127.120000-3".
func (m *Maven) AddSnapshot(t testing.TB, a MavenArtifact, build int) string {
	t.Helper()
	jar, err := mavenJar(a)
	if err != nil {
		t.Fatal(err)
	}
	stamp := a.Published.UTC().Format("20060102.150405")
	value := fmt.Sprintf("%s-%s-%d", strings.TrimSuffix(a.Version, "-SNAPSHOT"), stamp, build)
	k := MavenDir(a.Group, a.Artifact)
	dir := k + "/" + a.Version + "/"
	updated := a.Published.UTC().Format("20060102150405")
	var b bytes.Buffer
	fmt.Fprintf(&b, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata modelVersion=\"1.1.0\">\n  <groupId>%s</groupId>\n  <artifactId>%s</artifactId>\n  <version>%s</version>\n  <versioning>\n", a.Group, a.Artifact, a.Version)
	fmt.Fprintf(&b, "    <snapshot>\n      <timestamp>%s</timestamp>\n      <buildNumber>%d</buildNumber>\n    </snapshot>\n    <lastUpdated>%s</lastUpdated>\n    <snapshotVersions>\n", stamp, build, updated)
	for _, ext := range []string{"jar", "pom"} {
		fmt.Fprintf(&b, "      <snapshotVersion>\n        <extension>%s</extension>\n        <value>%s</value>\n        <updated>%s</updated>\n      </snapshotVersion>\n", ext, value, updated)
	}
	b.WriteString("    </snapshotVersions>\n  </versioning>\n</metadata>\n")
	m.mu.Lock()
	defer m.mu.Unlock()
	for p, body := range map[string][]byte{
		dir + a.Artifact + "-" + value + ".pom": mavenPOM(a),
		dir + a.Artifact + "-" + value + ".jar": jar,
		dir + "maven-metadata.xml":              b.Bytes(),
	} {
		m.files[p] = mavenFile{body: body, modified: a.Published.UTC()}
	}
	if !slices.Contains(m.versions[k], a.Version) {
		m.versions[k] = append(m.versions[k], a.Version)
	}
	if a.Published.After(m.published[k]) {
		m.published[k] = a.Published.UTC()
	}
	return value
}

// SetMetadata replaces the maven-metadata.xml of an artifact with raw.
func (m *Maven) SetMetadata(group, artifact string, raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.metadata[MavenDir(group, artifact)] = raw
}

// Tamper makes the file at p answer b, while its checksum files keep the
// real file's checksums.
func (m *Maven) Tamper(p string, b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tampered[p] = b
}

// RemoveChecksums makes the checksum files of the file at p answer 404.
func (m *Maven) RemoveChecksums(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.noSums[p] = true
}

// PublishChecksums sets the checksum files served beside every file and
// metadata document, as extensions without the dot ("sha512", "sha256",
// "sha1", "md5"). The default is sha1 and md5, as for most of Central.
func (m *Maven) PublishChecksums(algs ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sums = m.sums[:0]
	for _, a := range algs {
		m.sums = append(m.sums, "."+a)
	}
}

// Fail makes requests for the path p answer status with no body.
func (m *Maven) Fail(p string, status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failures[p] = status
}

// SetFile adds or replaces the file at p (its checksums are computed from
// b), served with Last-Modified modified.
func (m *Maven) SetFile(p string, b []byte, modified time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[p] = mavenFile{body: b, modified: modified.UTC()}
}

func (m *Maven) serve(w http.ResponseWriter, req *http.Request) {
	m.add(req.URL.EscapedPath())
	p := strings.TrimPrefix(req.URL.Path, "/")
	m.mu.Lock()
	defer m.mu.Unlock()
	if status, ok := m.failures[p]; ok {
		w.WriteHeader(status)
		return
	}
	if b, mod, ok := m.file(p); ok {
		if !mod.IsZero() {
			w.Header().Set("Last-Modified", mod.Format(http.TimeFormat))
		}
		writeBody(w, "application/octet-stream", b)
		return
	}
	for _, ext := range m.sums {
		base, ok := strings.CutSuffix(p, ext)
		if !ok || m.noSums[base] {
			continue
		}
		f, ok := m.files[base]
		var body []byte
		switch {
		case ok:
			body = f.body
		case strings.HasSuffix(base, "/maven-metadata.xml"):
			body, ok = m.metadataFor(strings.TrimSuffix(base, "/maven-metadata.xml"))
		}
		if !ok {
			break
		}
		writeBody(w, "text/plain", []byte(hex.EncodeToString(mavenSum(ext, body))))
		return
	}
	http.NotFound(w, req)
}

// file returns the body of the file at p and its Last-Modified: a
// tampered body, a version's file or an artifact's metadata. m.mu is held.
func (m *Maven) file(p string) ([]byte, time.Time, bool) {
	f, ok := m.files[p]
	if b, tampered := m.tampered[p]; tampered {
		return b, f.modified, true
	}
	if ok {
		return f.body, f.modified, true
	}
	if dir, ok := strings.CutSuffix(p, "/maven-metadata.xml"); ok {
		b, ok := m.metadataFor(dir)
		return b, m.published[dir], ok
	}
	return nil, time.Time{}, false
}

// metadataFor renders the maven-metadata.xml of the artifact at dir, or
// returns its override. m.mu is held.
func (m *Maven) metadataFor(dir string) ([]byte, bool) {
	if b, ok := m.metadata[dir]; ok {
		return b, true
	}
	vs := m.versions[dir]
	if len(vs) == 0 {
		return nil, false
	}
	i := strings.LastIndexByte(dir, '/')
	group, artifact := strings.ReplaceAll(dir[:i], "/", "."), dir[i+1:]
	var b bytes.Buffer
	fmt.Fprintf(&b, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata modelVersion=\"1.1.0\">\n  <groupId>%s</groupId>\n  <artifactId>%s</artifactId>\n  <versioning>\n", group, artifact)
	fmt.Fprintf(&b, "    <latest>%s</latest>\n    <release>%s</release>\n    <versions>\n", vs[len(vs)-1], vs[len(vs)-1])
	for _, v := range vs {
		fmt.Fprintf(&b, "      <version>%s</version>\n", v)
	}
	fmt.Fprintf(&b, "    </versions>\n    <lastUpdated>%s</lastUpdated>\n  </versioning>\n</metadata>\n", m.published[dir].Format("20060102150405"))
	return b.Bytes(), true
}

// mavenPOM renders a's POM.
func mavenPOM(a MavenArtifact) []byte {
	packaging := a.Packaging
	if packaging == "" {
		packaging = "jar"
	}
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n")
	if a.Parent != nil {
		fmt.Fprintf(&b, "  <parent>\n    <groupId>%s</groupId>\n    <artifactId>%s</artifactId>\n    <version>%s</version>\n  </parent>\n",
			a.Parent.Group, a.Parent.Artifact, a.Parent.Version)
	}
	fmt.Fprintf(&b, "  <groupId>%s</groupId>\n  <artifactId>%s</artifactId>\n  <version>%s</version>\n  <packaging>%s</packaging>\n",
		a.Group, a.Artifact, a.Version, packaging)
	if len(a.Licences) > 0 {
		b.WriteString("  <licenses>\n")
		for _, l := range a.Licences {
			b.WriteString("    <license>\n")
			for i, name := range []string{"name", "url"} {
				if l[i] != "" {
					fmt.Fprintf(&b, "      <%s>", name)
					_ = xml.EscapeText(&b, []byte(l[i]))
					fmt.Fprintf(&b, "</%s>\n", name)
				}
			}
			b.WriteString("    </license>\n")
		}
		b.WriteString("  </licenses>\n")
	}
	if len(a.Deps) > 0 {
		b.WriteString("  <dependencies>\n")
		for _, d := range a.Deps {
			fmt.Fprintf(&b, "    <dependency>\n      <groupId>%s</groupId>\n      <artifactId>%s</artifactId>\n      <version>%s</version>\n    </dependency>\n",
				d.Group, d.Artifact, d.Version)
		}
		b.WriteString("  </dependencies>\n")
	}
	b.WriteString("</project>\n")
	return b.Bytes()
}

// mavenJar builds a's jar: a manifest and a properties file naming the
// version.
func mavenJar(a MavenArtifact) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range []struct{ name, body string }{
		{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nCreated-By: stowhouse fakeupstream\r\n\r\n"},
		{"META-INF/maven/" + a.Group + "/" + a.Artifact + "/pom.properties",
			"groupId=" + a.Group + "\nartifactId=" + a.Artifact + "\nversion=" + a.Version + "\n"},
	} {
		w, err := zw.Create(f.name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// mavenSum is the digest of b for a checksum extension.
func mavenSum(ext string, b []byte) []byte {
	switch ext {
	case ".sha512":
		s := sha512.Sum512(b)
		return s[:]
	case ".sha256":
		s := sha256.Sum256(b)
		return s[:]
	case ".sha1":
		s := sha1.Sum(b) //nolint:gosec // See the import.
		return s[:]
	default:
		s := md5.Sum(b) //nolint:gosec // See the import.
		return s[:]
	}
}
