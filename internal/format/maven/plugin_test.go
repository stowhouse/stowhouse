package maven

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// descriptor is a plugin.xml as maven-plugin-plugin generates it, with
// extra before <mojos>.
func descriptor(prefix, name, extra string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<plugin>
  <name>` + name + `</name>
  <description>d</description>
  <groupId>com.acme</groupId>
  <artifactId>hello-maven-plugin</artifactId>
  <version>1.0</version>
  <goalPrefix>` + prefix + `</goalPrefix>` + extra + `
  <mojos><mojo><goal>hello</goal><name>not the plugin's</name><goalPrefix>nor this</goalPrefix></mojo></mojos>
</plugin>
`
}

// jarOf is a jar of entries, name and content alternating, in order.
func jarOf(t testing.TB, entries ...string) string {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i := 1; i < len(entries); i += 2 {
		h := &zip.FileHeader{Name: entries[i-1], Method: zip.Deflate}
		if entries[i] == "" {
			h.Method = zip.Store // Compressing nothing resets a compressor of its own.
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, entries[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func pluginJar(t testing.TB, prefix, name string) string {
	t.Helper()
	return jarOf(t, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n", pluginDescriptorPath, descriptor(prefix, name, ""))
}

func TestParsePluginDescriptor(t *testing.T) {
	d, err := parsePluginDescriptor(strings.NewReader(descriptor(" hello ", " Hello &amp; Co ", "")))
	if err != nil || d.prefix != "hello" || d.name != "Hello & Co" {
		t.Errorf("descriptor = %+v, %v", d, err)
	}
	// What follows <mojos> is not read: megabytes of it, or junk, change nothing.
	long := descriptor("hello", "Hello", "")
	long = strings.Replace(long, "<mojos>", "<mojos>"+strings.Repeat("<mojo><description>x</description></mojo>", 60000), 1)
	if len(long) < 2*maxDescriptorBytes {
		t.Fatalf("test descriptor has only %d bytes", len(long))
	}
	if d, err := parsePluginDescriptor(strings.NewReader(long)); err != nil || d.prefix != "hello" {
		t.Errorf("descriptor with a long <mojos> = %+v, %v", d, err)
	}
	// A name that cannot be listed is dropped, not the plugin.
	for _, name := range []string{"", strings.Repeat("n", maxPluginName+1), "a\u200bb"} {
		if d, err := parsePluginDescriptor(strings.NewReader(descriptor("hello", name, ""))); err != nil || d.name != "" || d.prefix != "hello" {
			t.Errorf("name %q: %+v, %v", name, d, err)
		}
	}
	// Without <mojos> the root's end ends the read.
	if d, err := parsePluginDescriptor(strings.NewReader("<plugin><goalPrefix>p</goalPrefix></plugin>")); err != nil || d.prefix != "p" {
		t.Errorf("short descriptor = %+v, %v", d, err)
	}

	deep := strings.Repeat("<a>", maxDescriptorDepth) + strings.Repeat("</a>", maxDescriptorDepth)
	for name, doc := range map[string]string{
		"empty":                 "",
		"not xml":               "PK\x03\x04",
		"another root":          "<project><goalPrefix>p</goalPrefix></project>",
		"no prefix":             "<plugin><name>n</name></plugin>",
		"empty prefix":          descriptor(" ", "n", ""),
		"prefix with a slash":   descriptor("a/b", "n", ""),
		"prefix with a colon":   descriptor("a:b", "n", ""),
		"long prefix":           descriptor(strings.Repeat("p", maxSegmentLen+1), "n", ""),
		"prefix over the text":  descriptor(strings.Repeat("p", maxDescriptorText+1), "n", ""),
		"repeated prefix":       descriptor("a", "n", "<goalPrefix>b</goalPrefix>"),
		"repeated name":         descriptor("a", "n", "<name>m</name>"),
		"element in the prefix": "<plugin><goalPrefix>a<b/></goalPrefix></plugin>",
		"too deep":              "<plugin>" + deep + "<goalPrefix>p</goalPrefix></plugin>",
		"prefix past the limit": "<plugin><description>" + strings.Repeat("x", maxDescriptorBytes) + "</description><goalPrefix>p</goalPrefix></plugin>",
		"cut short":             "<plugin><goalPrefix>p</goalPrefix>",
		"entity":                `<!DOCTYPE plugin [<!ENTITY e "p">]><plugin><goalPrefix>&e;</goalPrefix></plugin>`,
		"latin-1":               `<?xml version="1.0" encoding="ISO-8859-1"?><plugin><goalPrefix>p</goalPrefix></plugin>`,
		"mismatched end":        "<plugin><goalPrefix>p</name></plugin>",
	} {
		if d, err := parsePluginDescriptor(strings.NewReader(doc)); !errors.Is(err, errNotPlugin) {
			t.Errorf("%s: %+v, %v, want errNotPlugin", name, d, err)
		}
	}
}

func FuzzParsePluginDescriptor(f *testing.F) {
	f.Add([]byte(descriptor("hello", "Hello", "")))
	f.Add([]byte("<plugin><goalPrefix>a<b/></goalPrefix></plugin>"))
	f.Add([]byte(`<!DOCTYPE plugin [<!ENTITY e "p">]><plugin><goalPrefix>&e;</goalPrefix></plugin>`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, in []byte) {
		d, err := parsePluginDescriptor(bytes.NewReader(in))
		if err != nil {
			if !errors.Is(err, errNotPlugin) {
				t.Fatalf("error does not wrap errNotPlugin: %v", err)
			}
			return
		}
		if !validChars(d.prefix, "-_.") || d.name != "" && !validPluginName(d.name) {
			t.Fatalf("accepted %+v", d)
		}
	})
}

// countingStore counts the bytes its ranged reads return.
type countingStore struct {
	*blob.FS
	read int64
	err  error
}

func (c *countingStore) GetRange(ctx context.Context, d blob.Digest, off, n int64) (io.ReadCloser, blob.Info, error) {
	if c.err != nil {
		return nil, blob.Info{}, c.err
	}
	c.read += n
	return c.FS.GetRange(ctx, d, off, n)
}

// wholeStore is a blob store without ranged reads.
type wholeStore struct{ blob.Store }

func storeJar(t *testing.T, s blob.Store, body string) meta.HostedFile {
	t.Helper()
	info, err := s.Put(t.Context(), strings.NewReader(body), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	return meta.HostedFile{Path: "g/a/1/a-1.jar", Digest: info.Digest, Size: info.Size}
}

func TestReadPluginDescriptor(t *testing.T) {
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &countingStore{FS: fs}
	ctx := t.Context()

	// A plugin jar with megabytes of other entries is read by its
	// directory and the one entry, not whole.
	noise := make([]byte, 8<<20)
	rnd := rand.NewChaCha8([32]byte{1}) // Bytes that do not compress.
	_, _ = rnd.Read(noise)
	big := jarOf(t, "big.bin", string(noise), pluginDescriptorPath, descriptor("hello", "Hello", ""))
	f := storeJar(t, s, big)
	d, err := readPluginDescriptor(ctx, s, f)
	if err != nil || d.prefix != "hello" || d.name != "Hello" {
		t.Fatalf("descriptor = %+v, %v", d, err)
	}
	if s.read > 3*jarChunk || s.read >= f.Size {
		t.Errorf("read %d bytes of a jar of %d", s.read, f.Size)
	}

	many := make([]string, 0, 2*70000)
	for i := range 70000 {
		many = append(many, fmt.Sprintf("com/acme/some/long/package/name/of/a/class/Class%06d.class", i), "")
	}
	for name, body := range map[string]string{
		"no descriptor":   jarOf(t, "META-INF/MANIFEST.MF", "x"),
		"not a zip":       "jar lib 1.0",
		"empty":           "",
		"two descriptors": jarOf(t, pluginDescriptorPath, descriptor("a", "A", ""), pluginDescriptorPath, descriptor("b", "B", "")),
		"bad descriptor":  jarOf(t, pluginDescriptorPath, "<project/>"),
		"other case":      jarOf(t, "meta-inf/maven/plugin.xml", descriptor("a", "A", "")),
		// A directory larger than the read budget.
		"huge directory": jarOf(t, append(many, pluginDescriptorPath, descriptor("a", "A", ""))...),
	} {
		s.read = 0
		if d, err := readPluginDescriptor(ctx, s, storeJar(t, s, body)); !errors.Is(err, errNotPlugin) {
			t.Errorf("%s: %+v, %v, want errNotPlugin", name, d, err)
		}
		if s.read > maxJarReadBytes {
			t.Errorf("%s: read %d bytes, more than the budget", name, s.read)
		}
	}

	// A jar over the size limit is not opened at all.
	s.read = 0
	f.Size = maxPluginJarBytes + 1
	if _, err := readPluginDescriptor(ctx, s, f); !errors.Is(err, errNotPlugin) || s.read != 0 {
		t.Errorf("jar over the size limit: %v, read %d", err, s.read)
	}

	// The store's failure is not "not a plugin".
	s.err = errors.New("disk on fire")
	if _, err := readPluginDescriptor(ctx, s, storeJar(t, s, pluginJar(t, "a", "A"))); err == nil || errors.Is(err, errNotPlugin) || !errors.Is(err, s.err) {
		t.Errorf("store failure = %v", err)
	}
	s.err = nil
	missing := meta.HostedFile{Path: "g/a/1/a-1.jar", Digest: blob.Sum([]byte("never stored")), Size: 100}
	if _, err := readPluginDescriptor(ctx, s, missing); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("missing blob = %v", err)
	}

	// Without ranged reads a small jar is read whole and a large one is
	// left alone.
	w := wholeStore{fs}
	if d, err := readPluginDescriptor(ctx, w, storeJar(t, fs, pluginJar(t, "whole", "W"))); err != nil || d.prefix != "whole" {
		t.Errorf("store without ranged reads = %+v, %v", d, err)
	}
	if _, err := readPluginDescriptor(ctx, w, storeJar(t, fs, big)); !errors.Is(err, errNotPlugin) {
		t.Errorf("large jar in a store without ranged reads = %v", err)
	}
	if _, err := readPluginDescriptor(ctx, w, missing); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("missing blob without ranged reads = %v", err)
	}
}

// deployPlugin deploys version v of com.acme:<a> to the repository
// releases: a POM and a jar.
func (e *hostedEnv) deployPlugin(a, v, jar string) {
	const repo = "releases"
	e.t.Helper()
	dir := "/com/acme/" + a + "/" + v + "/" + a + "-" + v
	e.put(repo, dir+".pom", "<project>"+a+" "+v+"</project>", http.StatusCreated)
	e.put(repo, dir+".jar", jar, http.StatusCreated)
}

const acmePlugins = "/com/acme/maven-metadata.xml"

func pluginsOf(t *testing.T, body string) []plugin {
	t.Helper()
	return versionsOf(t, []byte(body)).plugins
}

func TestHostedPluginGroup(t *testing.T) {
	e := newHostedEnv(t)
	e.get("releases", acmePlugins, http.StatusNotFound)
	// The metadata mvn deploy uploads for the group is discarded like any.
	e.put("releases", acmePlugins, "<metadata><plugins><plugin><prefix>client</prefix><artifactId>x</artifactId></plugin></plugins></metadata>", http.StatusCreated)
	e.get("releases", acmePlugins, http.StatusNotFound)

	e.deployPlugin("hello-maven-plugin", "1.0", pluginJar(t, "hello", "Hello Plugin"))
	e.deployPlugin("lib", "1.0", jarOf(t, "META-INF/MANIFEST.MF", "x"))
	e.deployPlugin("notajar", "1.0", "jar notajar")
	e.deployPlugin("aaa-maven-plugin", "1.0", pluginJar(t, "aaa", ""))
	// A second artifact with a prefix taken: the first artifactId keeps it.
	e.deployPlugin("zzz-maven-plugin", "1.0", pluginJar(t, "hello", "Late"))
	// Artifacts of other groupIds, a subgroup's included, are not listed.
	e.put("releases", "/com/acme/sub/sub-maven-plugin/1.0/sub-maven-plugin-1.0.jar", pluginJar(t, "sub", "Sub"), http.StatusCreated)
	e.put("releases", "/com/acmecorp/corp-maven-plugin/1.0/corp-maven-plugin-1.0.jar", pluginJar(t, "corp", "Corp"), http.StatusCreated)

	body := e.get("releases", acmePlugins, http.StatusOK)
	m := versionsOf(t, []byte(body))
	want := []plugin{{name: "aaa-maven-plugin", prefix: "aaa", artifactID: "aaa-maven-plugin"}, {name: "Hello Plugin", prefix: "hello", artifactID: "hello-maven-plugin"}}
	if fmt.Sprint(m.plugins) != fmt.Sprint(want) || m.hasVersioning || m.groupID != "" || m.artifactID != "" {
		t.Errorf("plugin group document:\n%s", body)
	}
	for _, algo := range checksums {
		if sum := e.get("releases", acmePlugins+"."+algo, http.StatusOK); sum != hexSum(algo, []byte(body)) {
			t.Errorf(".%s = %q does not match the document", algo, sum)
		}
	}
	if rec := e.do(http.MethodHead, "releases", acmePlugins, tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD = %d with %d bytes", rec.Code, rec.Body.Len())
	}
	if got := pluginsOf(t, e.get("releases", "/com/acme/sub/maven-metadata.xml", http.StatusOK)); len(got) != 1 || got[0].prefix != "sub" {
		t.Errorf("subgroup's plugins = %v", got)
	}
	// Nothing internal reaches a client of the repository itself.
	if rec := e.do(http.MethodGet, "releases", acmePlugins, tokReader, nil); rec.Header().Get(format.HeaderMavenPluginGroup) != "" {
		t.Error("the group signal header reached a direct client")
	}

	// The newest version's jar decides: a new prefix shows at once, and a
	// version without a jar yet does not hide the plugin.
	e.deployPlugin("hello-maven-plugin", "1.1", pluginJar(t, "hi", "Hello Plugin"))
	e.put("releases", "/com/acme/hello-maven-plugin/1.2/hello-maven-plugin-1.2.pom", "<project/>", http.StatusCreated)
	if got := pluginsOf(t, e.get("releases", acmePlugins, http.StatusOK)); fmt.Sprint(got) != fmt.Sprint([]plugin{
		want[0], {name: "Hello Plugin", prefix: "hi", artifactID: "hello-maven-plugin"}, {name: "Late", prefix: "hello", artifactID: "zzz-maven-plugin"},
	}) {
		t.Errorf("after a new version: %v", got)
	}

	// Deleting the jars takes the plugins away.
	for _, p := range []string{"hello-maven-plugin/1.1/hello-maven-plugin-1.1.jar", "hello-maven-plugin/1.0/hello-maven-plugin-1.0.jar",
		"aaa-maven-plugin/1.0/aaa-maven-plugin-1.0.jar", "zzz-maven-plugin/1.0/zzz-maven-plugin-1.0.jar"} {
		if rec := e.do(http.MethodDelete, "releases", "/com/acme/"+p, tokDeleter, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("DELETE %s = %d", p, rec.Code)
		}
	}
	e.get("releases", acmePlugins, http.StatusNotFound)
}

// TestHostedPluginGroupSnapshot lists a SNAPSHOT plugin by its newest
// timestamped build, whichever was stored last.
func TestHostedPluginGroupSnapshot(t *testing.T) {
	e := newHostedEnv(t)
	dir := "/com/acme/snap-maven-plugin/1.0-SNAPSHOT/snap-maven-plugin-1.0-"
	e.put("releases", dir+"20261127.110000-2.jar", pluginJar(t, "second", "S"), http.StatusCreated)
	e.put("releases", dir+"20261127.100000-1.jar", pluginJar(t, "first", "S"), http.StatusCreated)
	e.put("releases", dir+"20261127.110000-2-sources.jar", pluginJar(t, "sources", "S"), http.StatusCreated)
	if got := pluginsOf(t, e.get("releases", acmePlugins, http.StatusOK)); len(got) != 1 || got[0].prefix != "second" {
		t.Errorf("snapshot plugin = %v", got)
	}
	// A release newer than the SNAPSHOT in Maven's order takes over.
	e.deployPlugin("snap-maven-plugin", "1.0", pluginJar(t, "released", "S"))
	if got := pluginsOf(t, e.get("releases", acmePlugins, http.StatusOK)); len(got) != 1 || got[0].prefix != "released" {
		t.Errorf("after the release = %v", got)
	}
	// A non-unique SNAPSHOT jar is read by its plain name.
	e.put("releases", "/com/acme/old-maven-plugin/2.0-SNAPSHOT/old-maven-plugin-2.0-SNAPSHOT.jar", pluginJar(t, "old", "O"), http.StatusCreated)
	if got := pluginsOf(t, e.get("releases", acmePlugins, http.StatusOK)); len(got) != 2 || got[0].prefix != "old" {
		t.Errorf("non-unique snapshot plugin = %v", got)
	}
}

// TestHostedPluginGroupAndArtifact covers the path that is both: the
// metadata of artifact com:acme and of plugin group com.acme are one
// document.
func TestHostedPluginGroupAndArtifact(t *testing.T) {
	e := newHostedEnv(t)
	e.deployPlugin("hello-maven-plugin", "1.0", pluginJar(t, "hello", "Hello"))
	e.put("releases", "/com/acme/2.0/acme-2.0.pom", "<project/>", http.StatusCreated)
	body := e.get("releases", acmePlugins, http.StatusOK)
	m := versionsOf(t, []byte(body))
	if m.groupID != "com" || m.artifactID != "acme" || fmt.Sprint(m.versions) != "[2.0]" || m.release != "2.0" ||
		len(m.plugins) != 1 || m.plugins[0].prefix != "hello" {
		t.Errorf("document of an artifact and a plugin group:\n%s", body)
	}
	// An artifactId with a dot is no part of a groupId: its metadata path
	// is not a plugin group's.
	if g, ok := pluginGroupOf(route{kind: routeMetadata, group: "com", artifact: "acme.tools"}); ok {
		t.Errorf("com/acme.tools is the plugin group %q", g)
	}
	if g, ok := pluginGroupOf(route{kind: routeMetadata, group: "com", artifact: "acme"}); !ok || g != "com.acme" {
		t.Errorf("com/acme is the plugin group %q, %v", g, ok)
	}
}

func TestHostedPluginGroupAuthorization(t *testing.T) {
	e := newHostedEnv(t)
	// mvn deploy of a plugin ends with the groupId's metadata and its
	// checksums. A token scoped to the groupId's artifacts may upload them
	// once it has deployed a plugin there, and no other path's.
	groupUploads := func(want int) {
		t.Helper()
		for _, p := range []string{acmePlugins, acmePlugins + ".sha1", acmePlugins + ".md5"} {
			if rec := e.do(http.MethodPut, "releases", p, tokScoped, []byte("<metadata/>")); rec.Code != want {
				t.Errorf("scoped PUT %s = %d, want %d", p, rec.Code, want)
			}
		}
	}
	groupUploads(http.StatusForbidden)
	jar := pluginJar(t, "hello", "Hello")
	if rec := e.do(http.MethodPut, "releases", "/com/acme/hello-maven-plugin/1.0/hello-maven-plugin-1.0.jar", tokScoped, []byte(jar)); rec.Code != http.StatusCreated {
		t.Fatalf("scoped deploy of the plugin = %d %s", rec.Code, rec.Body.String())
	}
	groupUploads(http.StatusCreated)
	if rec := e.do(http.MethodPut, "releases", acmePlugins, "", []byte("x")); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT of the groupId's metadata = %d", rec.Code)
	}
	if rec := e.do(http.MethodPut, "releases", acmePlugins, tokReader, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("reader PUT of the groupId's metadata = %d", rec.Code)
	}
	if rec := e.do(http.MethodPut, "frozen", acmePlugins, tokScoped, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("scoped PUT of the groupId's metadata where it deployed nothing = %d", rec.Code)
	}
	e.put("releases", "/org/example/tools/tool-maven-plugin/1.0/tool-maven-plugin-1.0.jar", pluginJar(t, "tool", "Tool"), http.StatusCreated)
	if rec := e.do(http.MethodPut, "releases", "/org/example/tools/maven-metadata.xml", tokScoped, []byte("x")); rec.Code != http.StatusForbidden {
		t.Errorf("scoped PUT of another groupId's metadata = %d", rec.Code)
	}
	status := func(repo, p, token string) int {
		t.Helper()
		return e.do(http.MethodGet, repo, p, token, nil).Code
	}
	for _, repo := range []string{"releases", "public"} {
		if code := status(repo, acmePlugins, ""); code != http.StatusUnauthorized {
			t.Errorf("%s: anonymous = %d", repo, code)
		}
		// The token may read com.acme:* but not the artifact com:acme: it
		// gets the plugins of the groupId it may read.
		rec := e.do(http.MethodGet, repo, acmePlugins, tokScoped, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: scoped read of its own groupId's plugins = %d %s", repo, rec.Code, rec.Body.String())
		}
		if got := pluginsOf(t, rec.Body.String()); len(got) != 1 || got[0].prefix != "hello" {
			t.Errorf("%s: scoped plugins = %v", repo, got)
		}
		if code := status(repo, "/org/example/tools/maven-metadata.xml", tokScoped); code != http.StatusForbidden {
			t.Errorf("%s: scoped read of another groupId's plugins = %d", repo, code)
		}
		if code := status(repo, "/org/example/tools/maven-metadata.xml", tokReader); code != http.StatusOK {
			t.Errorf("%s: reader = %d", repo, code)
		}
		if code := status(repo, "/org/example/none/maven-metadata.xml", tokScoped); code != http.StatusForbidden {
			t.Errorf("%s: scoped read of a path with nothing = %d", repo, code)
		}
	}
	// With the artifact com:acme stored too, the scoped token still sees
	// the plugins alone.
	e.put("releases", "/com/acme/2.0/acme-2.0.pom", "<project/>", http.StatusCreated)
	e.proxy.up.Add(t, mavenArtifact("com", "acme", "3.0"))
	for _, repo := range []string{"releases", "public"} {
		body := e.do(http.MethodGet, repo, acmePlugins, tokScoped, nil).Body.String()
		if m := versionsOf(t, []byte(body)); m.hasVersioning || len(m.versions) != 0 || m.artifactID != "" || len(m.plugins) != 1 {
			t.Errorf("%s: scoped token reads the artifact it may not:\n%s", repo, body)
		}
	}
}

func TestHostedPluginGroupFailures(t *testing.T) {
	e := newHostedEnv(t)
	e.deployPlugin("hello-maven-plugin", "1.0", pluginJar(t, "hello", "Hello"))
	e.store.listErr = errors.New("boom")
	// Releases need no file listing; the store failing for names does.
	e.get("releases", acmePlugins, http.StatusOK)
	e.store.listErr = nil
	e.store.err = errors.New("boom")
	e.raw["releases"].pluginGroups.drop("com.acme")
	if rec := e.do(http.MethodGet, "releases", acmePlugins, tokReader, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("store failure = %d", rec.Code)
	}
	e.store.err = nil

	// More artifacts than one document looks at: the first by name.
	defer func(n int) { listPage = n }(listPage)
	listPage = 2
	for _, a := range []string{"b-maven-plugin", "c-maven-plugin", "d-maven-plugin"} {
		e.deployPlugin(a, "1.0", pluginJar(t, a, a))
	}
	if got := pluginsOf(t, e.get("releases", acmePlugins, http.StatusOK)); len(got) != 4 {
		t.Errorf("paged plugins = %v", got)
	}
}

// TestGroupPluginGroup merges a hosted member's plugins with a proxy's
// plugin-group document.
func TestGroupPluginGroup(t *testing.T) {
	e := newHostedEnv(t)
	e.proxy.up.SetMetadata("com", "acme", []byte(`<metadata><plugins>
<plugin><name>Public hello</name><prefix>hello</prefix><artifactId>public-hello</artifactId></plugin>
<plugin><name>Public other</name><prefix>other</prefix><artifactId>other-maven-plugin</artifactId></plugin>
</plugins></metadata>`))
	// Without a hosted plugin the proxy's document passes through.
	if got := pluginsOf(t, e.get("public", acmePlugins, http.StatusOK)); len(got) != 2 || got[0].artifactID != "public-hello" {
		t.Errorf("proxy's plugins alone = %v", got)
	}
	e.deployPlugin("hello-maven-plugin", "1.0", pluginJar(t, "hello", "Hello"))
	rec := e.do(http.MethodGet, "public", acmePlugins, tokReader, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("merged = %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	m := versionsOf(t, []byte(body))
	want := []plugin{{name: "Hello", prefix: "hello", artifactID: "hello-maven-plugin"}, {name: "Public other", prefix: "other", artifactID: "other-maven-plugin"}}
	if fmt.Sprint(m.plugins) != fmt.Sprint(want) || m.groupID != "" || m.artifactID != "" || m.hasVersioning {
		t.Errorf("merged plugin group:\n%s", body)
	}
	if rec.Header().Get(format.HeaderMavenPluginGroup) != "" {
		t.Error("the group signal header reached the client")
	}
	if sum := e.get("public", acmePlugins+".sha1", http.StatusOK); sum != hexSum("sha1", []byte(body)) {
		t.Errorf(".sha1 = %q does not match the merged document", sum)
	}

	// The proxy has an artifact com:mixed: the hosted plugins of com.mixed
	// do not make it an internal name, in the metadata or for its files.
	e.proxy.up.Add(t, mavenArtifact("com", "mixed", "3.0"))
	e.proxy.up.SetMetadata("com", "mixed", []byte(`<metadata><groupId>com</groupId><artifactId>mixed</artifactId>
<versioning><latest>3.0</latest><release>3.0</release><versions><version>3.0</version></versions><lastUpdated>20240301120000</lastUpdated></versioning>
<plugins><plugin><name>Public other</name><prefix>other</prefix><artifactId>other-maven-plugin</artifactId></plugin></plugins></metadata>`))
	e.put("releases", "/com/mixed/m-maven-plugin/1.0/m-maven-plugin-1.0.jar", pluginJar(t, "m", "M"), http.StatusCreated)
	const mixed = "/com/mixed/maven-metadata.xml"
	body = e.get("public", mixed, http.StatusOK)
	if m := versionsOf(t, []byte(body)); fmt.Sprint(m.versions) != "[3.0]" || m.artifactID != "mixed" || len(m.plugins) != 2 || m.plugins[0].prefix != "m" {
		t.Errorf("an artifact from the proxy and plugins from both:\n%s", body)
	}
	e.get("public", "/"+fakeupstream.MavenFile("com", "mixed", "3.0", ".jar"), http.StatusOK)

	// Once a hosted member has the artifact, the proxy is not asked: its
	// versions and its plugins are gone.
	e.put("releases", "/com/mixed/2.0/mixed-2.0.pom", "<project/>", http.StatusCreated)
	body = e.get("public", mixed, http.StatusOK)
	if m := versionsOf(t, []byte(body)); fmt.Sprint(m.versions) != "[2.0]" || len(m.plugins) != 1 || m.plugins[0].artifactID != "m-maven-plugin" {
		t.Errorf("a hosted artifact hides the proxy:\n%s", body)
	}
}

// TestGroupPluginGroupExclusiveAndClaims: a proxy's plugin whose artifact
// is an exclusive name is left out, and a claimed artifact name keeps the
// proxies from being asked even when the member answers with plugins.
func TestGroupPluginGroupExclusiveAndClaims(t *testing.T) {
	e := newHostedEnv(t)
	e.proxy.up.SetMetadata("com", "internal", []byte(`<metadata><plugins>
<plugin><name>Squat</name><prefix>squat</prefix><artifactId>squat-maven-plugin</artifactId></plugin></plugins></metadata>`))
	e.put("releases", "/com/internal/own-maven-plugin/1.0/own-maven-plugin-1.0.jar", pluginJar(t, "own", "Own"), http.StatusCreated)
	// strict's exclusive pattern "com.internal*" covers com.internal:squat-maven-plugin.
	if got := pluginsOf(t, e.get("strict", "/com/internal/maven-metadata.xml", http.StatusOK)); len(got) != 1 || got[0].prefix != "own" {
		t.Errorf("strict group's plugins = %v", got)
	}
	// public has no exclusive pattern: the proxy's entry is merged.
	if got := pluginsOf(t, e.get("public", "/com/internal/maven-metadata.xml", http.StatusOK)); len(got) != 2 {
		t.Errorf("public group's plugins = %v", got)
	}

	// The artifact com:claimed was published once and deleted: claimed.
	e.put("releases", "/com/claimed/1.0/claimed-1.0.pom", "<project/>", http.StatusCreated)
	if rec := e.do(http.MethodDelete, "releases", "/com/claimed/1.0/claimed-1.0.pom", tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d", rec.Code)
	}
	e.put("releases", "/com/claimed/c-maven-plugin/1.0/c-maven-plugin-1.0.jar", pluginJar(t, "c", "C"), http.StatusCreated)
	e.proxy.up.Add(t, mavenArtifact("com", "claimed", "9.0"))
	body := e.get("public", "/com/claimed/maven-metadata.xml", http.StatusOK)
	if m := versionsOf(t, []byte(body)); len(m.versions) != 0 || len(m.plugins) != 1 {
		t.Errorf("a claimed name's plugin group reached the proxy:\n%s", body)
	}
	if reqs := e.proxy.upstreamRequests("com/claimed/maven-metadata.xml"); len(reqs) != 0 {
		t.Errorf("the proxy's upstream was asked: %v", reqs)
	}
}
