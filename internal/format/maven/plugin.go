package maven

// Plugin prefixes of a hosted repository (ADR 0049, amendment of
// 2026-12-19). `mvn <prefix>:<goal>` finds the plugin a prefix names in
// the groupId-level metadata of each plugin group,
// <group path>/maven-metadata.xml with <plugins>. A hosted repository
// generates that document from what is stored, as it generates every
// other maven-metadata.xml: for each artifact of the groupId, the goal
// prefix and name in META-INF/maven/plugin.xml of its newest version's
// main jar. Nothing is stored beside the jar, so a replicated or imported
// repository lists the same plugins as its source without the feed or the
// bundle carrying anything new.
//
// The jar is whatever a client uploaded, so it is read under limits: only
// its central directory and the one entry, through ranged reads within a
// byte budget; the descriptor only to its top-level elements, within a
// size and a depth limit. A jar that does not pass is not a plugin here.
// What a jar says is kept by its digest (descriptorCache), so each jar is
// opened once per replica.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// pluginDescriptorPath is the jar entry Maven reads a plugin's
	// descriptor from.
	pluginDescriptorPath = "META-INF/maven/plugin.xml"
	// maxPluginJarBytes is the largest jar looked into: the plugin jars on
	// Maven Central are well under it, and it bounds what archive/zip
	// allocates for a directory before reading it.
	maxPluginJarBytes = 64 << 20
	// maxJarReadBytes is the most read of one jar: its end record, its
	// central directory and the descriptor's entry.
	maxJarReadBytes = 4 << 20
	// jarChunk is the size of one ranged read of a jar.
	jarChunk = 256 << 10
	// maxDescriptorBytes is the most read of a descriptor before its
	// <mojos>; the elements read come first in a generated descriptor.
	maxDescriptorBytes = 1 << 20
	// maxDescriptorDepth is the deepest element nesting read.
	maxDescriptorDepth = 32
	// maxDescriptorText bounds the text of <goalPrefix> or <name>.
	maxDescriptorText = 1024
	// maxPluginName is the longest plugin name listed; a longer one is
	// replaced by the artifactId, as for a plugin without a name.
	maxPluginName = 255
	// maxGroupArtifacts is how many artifacts of one groupId are looked
	// at for a plugin-group document, in byte order of their artifactId.
	maxGroupArtifacts = 500
	// maxPluginVersions is how many of an artifact's versions, newest
	// first, are tried for a main jar.
	maxPluginVersions = 3
	// pluginGroupTTL is how long a groupId's plugin list is reused on a
	// replica; a deploy or delete on the same replica drops it at once.
	pluginGroupTTL = 5 * time.Second
	// maxCachedDescriptors and maxCachedPluginGroups bound the caches.
	maxCachedDescriptors  = 8192
	maxCachedPluginGroups = 1024
)

// errNotPlugin is wrapped by the errors of a jar that is not a plugin
// stowhouse lists: not a zip, without one descriptor, or with a
// descriptor that does not pass the limits.
var errNotPlugin = errors.New("maven: not a plugin jar")

// pluginDescriptor is what stowhouse reads of a META-INF/maven/plugin.xml.
type pluginDescriptor struct {
	// prefix is <goalPrefix>; name is <name>, or "" for none usable.
	prefix, name string
}

// parsePluginDescriptor reads the goal prefix and the name from a plugin
// descriptor: the direct children <goalPrefix> and <name> of the root
// <plugin>, up to <mojos> or <dependencies> (a generated descriptor has
// both before them, and the rest can be megabytes). An element repeated,
// nested deeper than maxDescriptorDepth, a prefix that is not 1 to 255
// letters, digits, '-', '_' and '.', or a document not well-formed within
// maxDescriptorBytes is an error wrapping errNotPlugin. encoding/xml
// expands no external entity and reads no DTD.
func parsePluginDescriptor(r io.Reader) (pluginDescriptor, error) {
	bad := func(format string, args ...any) (pluginDescriptor, error) {
		return pluginDescriptor{}, fmt.Errorf("%w: plugin.xml %s", errNotPlugin, fmt.Sprintf(format, args...))
	}
	dec := xml.NewDecoder(io.LimitReader(r, maxDescriptorBytes)) //nolint:gosec // See the function comment; the input is bounded.
	var (
		d     pluginDescriptor
		depth int
		field string
		text  strings.Builder
		seen  = map[string]bool{}
	)
read:
	for {
		tok, err := dec.Token()
		if err != nil {
			// The end of input before the root closes too: a document cut
			// at the limit is not read as far as it went.
			return bad("is not well-formed within %d bytes: %v", maxDescriptorBytes, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			name := t.Name.Local
			switch {
			case depth > maxDescriptorDepth:
				return bad("nests deeper than %d elements", maxDescriptorDepth)
			case depth == 1 && name != "plugin":
				return bad("has the root <%s>, not <plugin>", name)
			case depth == 2 && (name == "mojos" || name == "dependencies"):
				break read
			case depth == 2 && (name == "goalPrefix" || name == "name"):
				if seen[name] {
					return bad("repeats <%s>", name)
				}
				seen[name], field = true, name
				text.Reset()
			case depth > 2 && field != "":
				return bad("has an element inside <%s>", field)
			}
		case xml.EndElement:
			if depth == 2 && field != "" {
				if field == "goalPrefix" {
					d.prefix = strings.TrimSpace(text.String())
				} else {
					d.name = strings.TrimSpace(text.String())
				}
				field = ""
			}
			depth--
			if depth == 0 {
				break read
			}
		case xml.CharData:
			if depth == 2 && field != "" {
				if text.Len()+len(t) > maxDescriptorText {
					return bad("has a <%s> longer than %d bytes", field, maxDescriptorText)
				}
				text.Write(t)
			}
		}
	}
	if !validChars(d.prefix, "-_.") {
		return bad("has no usable <goalPrefix> (%q)", d.prefix)
	}
	if !validPluginName(d.name) {
		d.name = ""
	}
	return d, nil
}

// validPluginName reports whether s can be listed as a plugin's name: 1
// to maxPluginName bytes of printable UTF-8.
func validPluginName(s string) bool {
	if s == "" || len(s) > maxPluginName || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// errJarBudget stops a jar read past maxJarReadBytes.
var errJarBudget = errors.New("maven: jar needs more reads than the limit")

// jarReader is an io.ReaderAt over a stored jar that reads it in ranged
// chunks, each once, at most maxJarReadBytes in all.
type jarReader struct {
	ctx    context.Context //nolint:containedctx // An io.ReaderAt has no context of its own; the reader lives for one call.
	rg     blob.RangeGetter
	digest blob.Digest
	size   int64
	left   int64
	chunks map[int64][]byte
	// ioErr is the first error of the store, as opposed to errJarBudget
	// and whatever archive/zip makes of the bytes.
	ioErr error
}

func (j *jarReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("maven: negative jar offset")
	}
	n := 0
	for n < len(p) {
		if off >= j.size {
			return n, io.EOF
		}
		idx := off / jarChunk
		c, err := j.chunk(idx)
		if err != nil {
			return n, err
		}
		k := copy(p[n:], c[off-idx*jarChunk:])
		n += k
		off += int64(k)
	}
	return n, nil
}

func (j *jarReader) chunk(idx int64) ([]byte, error) {
	if c, ok := j.chunks[idx]; ok {
		return c, nil
	}
	start := idx * jarChunk
	length := min(jarChunk, j.size-start)
	if length > j.left {
		return nil, errJarBudget
	}
	j.left -= length
	rc, _, err := j.rg.GetRange(j.ctx, j.digest, start, length)
	if err != nil {
		j.ioErr = cmpErr(j.ioErr, err)
		return nil, err
	}
	defer rc.Close()
	c := make([]byte, length)
	if _, err := io.ReadFull(rc, c); err != nil {
		j.ioErr = cmpErr(j.ioErr, err)
		return nil, err
	}
	j.chunks[idx] = c
	return c, nil
}

// cmpErr returns first unless it is nil, then err.
func cmpErr(first, err error) error {
	if first != nil {
		return first
	}
	return err
}

// readPluginDescriptor reads the plugin descriptor of the stored jar f.
// A jar that is not a plugin stowhouse lists (larger than
// maxPluginJarBytes, not a zip readable within maxJarReadBytes, without
// exactly one descriptor entry, or with one parsePluginDescriptor
// refuses) is an error wrapping errNotPlugin; any other error is the
// blob store's.
func readPluginDescriptor(ctx context.Context, blobs blob.Store, f meta.HostedFile) (pluginDescriptor, error) {
	if f.Size > maxPluginJarBytes {
		return pluginDescriptor{}, fmt.Errorf("%w: %s has %d bytes, more than %d", errNotPlugin, f.Path, f.Size, maxPluginJarBytes)
	}
	var (
		ra io.ReaderAt
		jr *jarReader
	)
	if rg, ok := blobs.(blob.RangeGetter); ok {
		jr = &jarReader{ctx: ctx, rg: rg, digest: f.Digest, size: f.Size, left: maxJarReadBytes, chunks: map[int64][]byte{}}
		ra = jr
	} else {
		// A store without ranged reads: the whole jar, within the budget.
		if f.Size > maxJarReadBytes {
			return pluginDescriptor{}, fmt.Errorf("%w: %s has %d bytes, more than the %d read from a store without ranged reads",
				errNotPlugin, f.Path, f.Size, maxJarReadBytes)
		}
		rc, _, err := blobs.Get(ctx, f.Digest)
		if err != nil {
			return pluginDescriptor{}, fmt.Errorf("maven: reading %s: %w", f.Path, err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxJarReadBytes+1))
		_ = rc.Close()
		if err != nil {
			return pluginDescriptor{}, fmt.Errorf("maven: reading %s: %w", f.Path, err)
		}
		ra = bytes.NewReader(b)
	}
	d, err := descriptorFromZip(ra, f.Size)
	if err != nil {
		if jr != nil && jr.ioErr != nil {
			return pluginDescriptor{}, fmt.Errorf("maven: reading %s: %w", f.Path, jr.ioErr)
		}
		return pluginDescriptor{}, fmt.Errorf("%s: %w", f.Path, err)
	}
	return d, nil
}

// descriptorFromZip reads the plugin descriptor of the zip in ra. Every
// error wraps errNotPlugin.
func descriptorFromZip(ra io.ReaderAt, size int64) (pluginDescriptor, error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return pluginDescriptor{}, fmt.Errorf("%w: not a readable zip: %w", errNotPlugin, err)
	}
	var entry *zip.File
	for _, zf := range zr.File {
		if zf.Name != pluginDescriptorPath {
			continue
		}
		if entry != nil {
			// Which of two a client reads is its zip library's choice.
			return pluginDescriptor{}, fmt.Errorf("%w: more than one %s", errNotPlugin, pluginDescriptorPath)
		}
		entry = zf
	}
	if entry == nil {
		return pluginDescriptor{}, fmt.Errorf("%w: no %s", errNotPlugin, pluginDescriptorPath)
	}
	rc, err := entry.Open()
	if err != nil {
		return pluginDescriptor{}, fmt.Errorf("%w: %s: %w", errNotPlugin, pluginDescriptorPath, err)
	}
	defer rc.Close()
	return parsePluginDescriptor(rc)
}

// descriptorCache keeps what each inspected jar said, by digest: its
// descriptor, or that it is not a plugin. A digest names the bytes, so an
// entry never goes stale.
type descriptorCache struct {
	mu      sync.Mutex
	entries map[blob.Digest]pluginDescriptor
}

func (c *descriptorCache) get(d blob.Digest) (pluginDescriptor, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.entries[d]
	return p, ok
}

func (c *descriptorCache) put(d blob.Digest, p pluginDescriptor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil || len(c.entries) >= maxCachedDescriptors {
		c.entries = map[blob.Digest]pluginDescriptor{}
	}
	c.entries[d] = p
}

// pluginGroupCache keeps each groupId's plugin list for pluginGroupTTL.
type pluginGroupCache struct {
	mu      sync.Mutex
	entries map[string]pluginGroupEntry
}

type pluginGroupEntry struct {
	plugins []plugin
	expires time.Time
}

func (c *pluginGroupCache) get(group string, now time.Time) ([]plugin, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[group]
	if !ok || now.After(e.expires) {
		return nil, false
	}
	return e.plugins, true
}

func (c *pluginGroupCache) put(group string, plugins []plugin, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil || len(c.entries) >= maxCachedPluginGroups {
		c.entries = map[string]pluginGroupEntry{}
	}
	c.entries[group] = pluginGroupEntry{plugins: plugins, expires: now.Add(pluginGroupTTL)}
}

func (c *pluginGroupCache) drop(group string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, group)
}

// pluginGroupOf returns the groupId whose plugin-group document rt's path
// names besides an artifact's version list: <g>/<a>/maven-metadata.xml is
// the metadata of artifact a of group g and of the plugin group "g.a".
// ok is false when a cannot be part of a groupId.
func pluginGroupOf(rt route) (group string, ok bool) {
	if rt.kind != routeMetadata || !validGroupSegment(rt.artifact) {
		return "", false
	}
	return rt.group + "." + rt.artifact, true
}

// groupPlugins returns the plugins stored under groupId group, sorted by
// artifactId, one per prefix (the first artifactId's): for each of the
// first maxGroupArtifacts artifacts, the descriptor of the main jar of
// its newest version that has one.
func (h *HostedHandler) groupPlugins(ctx context.Context, group string) ([]plugin, error) {
	now := time.Now()
	if ps, ok := h.pluginGroups.get(group, now); ok {
		return ps, nil
	}
	var plugins []plugin
	prefixes := map[string]bool{}
	f := meta.HostedNameFilter{Repo: h.repo, Prefix: group + ":", Limit: listPage}
	for seen := 0; seen < maxGroupArtifacts; {
		names, err := h.deps.Hosted.ListHostedNames(ctx, f)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			if seen++; seen > maxGroupArtifacts {
				h.log.WarnContext(ctx, "maven: groupId has more artifacts than a plugin-group document looks at; the rest are left out",
					"repo", h.repo, "group", group, "limit", maxGroupArtifacts)
				break
			}
			artifact := strings.TrimPrefix(name, f.Prefix)
			if !validArtifactID(artifact) {
				continue
			}
			d, ok, err := h.artifactPlugin(ctx, route{group: group, artifact: artifact})
			if err != nil {
				return nil, err
			}
			if !ok || prefixes[d.prefix] {
				continue
			}
			prefixes[d.prefix] = true
			p := plugin{name: d.name, prefix: d.prefix, artifactID: artifact}
			if p.name == "" {
				// As Maven names a plugin whose project has no <name>.
				p.name = artifact
			}
			plugins = append(plugins, p)
		}
		if len(names) < listPage {
			break
		}
		f.After = names[len(names)-1]
	}
	h.pluginGroups.put(group, plugins, now)
	return plugins, nil
}

// artifactPlugin returns the plugin descriptor of rt's artifact: that of
// the main jar of its newest version (in Maven's order) that has one,
// among its newest maxPluginVersions. ok is false for an artifact that is
// not a plugin.
func (h *HostedHandler) artifactPlugin(ctx context.Context, rt route) (pluginDescriptor, bool, error) {
	stored, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, packageName(rt))
	if err != nil {
		return pluginDescriptor{}, false, err
	}
	stored = h.served(stored)
	versions := make([]string, 0, len(stored))
	for _, v := range stored {
		versions = append(versions, v.Version)
	}
	sortVersions(versions)
	for i := len(versions) - 1; i >= 0 && i >= len(versions)-maxPluginVersions; i-- {
		rt.version = versions[i]
		jar, ok, err := h.mainJar(ctx, rt)
		if err != nil {
			return pluginDescriptor{}, false, err
		}
		if !ok {
			continue
		}
		d, err := h.descriptor(ctx, jar)
		return d, err == nil && d.prefix != "", err
	}
	return pluginDescriptor{}, false, nil
}

// mainJar returns the stored main jar (no classifier) of rt's version:
// for a SNAPSHOT version the one of its newest timestamped build, as the
// version's metadata names it, else the one named with the plain version.
func (h *HostedHandler) mainJar(ctx context.Context, rt route) (meta.HostedFile, bool, error) {
	plain := rt.filePath(rt.artifact + "-" + rt.version + ".jar")
	if !isSnapshot(rt.version) {
		f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, plain)
		if errors.Is(err, meta.ErrNotFound) {
			return meta.HostedFile{}, false, nil
		}
		return f, err == nil, err
	}
	files, err := h.listFiles(ctx, meta.HostedFileFilter{Prefix: rt.dir() + "/" + rt.version + "/"})
	if err != nil {
		return meta.HostedFile{}, false, err
	}
	want := plain
	for _, sv := range snapshotMetadata(rt, files).snapshotVersions {
		if sv.classifier == "" && sv.extension == "jar" {
			want = rt.filePath(rt.artifact + "-" + sv.value + ".jar")
		}
	}
	for _, f := range files {
		if f.Path == want {
			return f, true, nil
		}
	}
	return meta.HostedFile{}, false, nil
}

// descriptor returns the plugin descriptor of the stored jar, from the
// cache or the jar; the zero descriptor for a jar that is not a plugin
// (cached too) or whose blob is not stored here yet (not cached).
func (h *HostedHandler) descriptor(ctx context.Context, jar meta.HostedFile) (pluginDescriptor, error) {
	if d, ok := h.descriptors.get(jar.Digest); ok {
		return d, nil
	}
	d, err := readPluginDescriptor(ctx, h.deps.Blobs, jar)
	switch {
	case errors.Is(err, errNotPlugin):
		h.log.DebugContext(ctx, "maven: jar is not listed as a plugin", "repo", h.repo, "path", jar.Path, "reason", err.Error())
		d = pluginDescriptor{}
	case errors.Is(err, blob.ErrNotFound):
		h.log.WarnContext(ctx, "maven: jar's content is not stored; not listed as a plugin", "repo", h.repo, "path", jar.Path)
		return pluginDescriptor{}, nil
	case err != nil:
		return pluginDescriptor{}, err
	}
	h.descriptors.put(jar.Digest, d)
	return d, nil
}
