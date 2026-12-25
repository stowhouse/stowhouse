package pub

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Bounds on an uploaded archive. pub.dev takes archives of up to 100 MiB,
// and 256 MiB unpacked.
const (
	maxArchiveBytes = 256 << 20
	maxArchiveFiles = 100_000
	maxPubspecBytes = 1 << 20

	pubspecName = "pubspec.yaml"
)

// errArchive is wrapped by errors for an archive that is not a package.
var errArchive = errors.New("not a pub package archive")

func badArchive(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errArchive}, args...)...)
}

// pubspec is a package's pubspec.yaml as JSON, which is how the API lists
// it.
type pubspec map[string]json.RawMessage

func (p pubspec) str(key string) string {
	var s string
	_ = json.Unmarshal(p[key], &s)
	return s
}

// readStored reads the pubspec of the stored archive d.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest) (pubspec, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("pub: reading the archive: %w", err)
	}
	defer rc.Close()
	return readArchive(rc)
}

// readArchive reads a package archive, a gzipped tar with the package's
// files at its root, and returns its pubspec.yaml. It checks what a client
// that unpacks the archive relies on: every entry is a file or a directory
// with a path inside the package, and the whole is within the bounds above.
// Links are refused: `dart pub publish` packs what they point to, and one
// that points outside is how an archive writes there.
func readArchive(r io.Reader) (pubspec, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, badArchive("not gzip: %w", err)
	}
	limited := &io.LimitedReader{R: zr, N: maxArchiveBytes + 1}
	tooLarge := badArchive("larger than %d MiB unpacked", maxArchiveBytes>>20)
	tr := tar.NewReader(limited)
	var spec pubspec
	for files := 0; ; files++ {
		hdr, err := tr.Next()
		if limited.N <= 0 {
			return nil, tooLarge
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, badArchive("not a tar archive: %w", err)
		}
		if files >= maxArchiveFiles {
			return nil, badArchive("more than %d files", maxArchiveFiles)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		if hdr.Typeflag == tar.TypeDir && (name == "." || name == "") {
			continue
		}
		switch {
		case name == "" || path.IsAbs(name) || strings.Contains("/"+name+"/", "/../") || strings.ContainsAny(name, "\x00\\"):
			return nil, badArchive("entry %.200q is not a path inside the package", hdr.Name)
		case hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir:
			return nil, badArchive("entry %.200q is a link or a special file", hdr.Name)
		}
		if path.Clean(name) != pubspecName || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if spec != nil {
			return nil, badArchive("two %s files", pubspecName)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxPubspecBytes+1))
		if limited.N <= 0 {
			return nil, tooLarge
		}
		if err != nil {
			return nil, badArchive("%s: %w", pubspecName, err)
		}
		if len(b) > maxPubspecBytes {
			return nil, badArchive("%s is larger than %d bytes", pubspecName, maxPubspecBytes)
		}
		if spec, err = parsePubspec(b); err != nil {
			return nil, badArchive("%s: %w", pubspecName, err)
		}
	}
	// The rest of the stream, where gzip checks its sum.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return nil, badArchive("%w", err)
	}
	switch {
	case limited.N <= 0:
		return nil, tooLarge
	case spec == nil:
		return nil, badArchive("it has no %s at its root", pubspecName)
	}
	return spec, nil
}

// parsePubspec reads a pubspec.yaml as the JSON object the API lists.
// Aliases are refused: a pubspec needs none, and expanding them is how a few
// hundred bytes of YAML become gigabytes.
func parsePubspec(doc []byte) (pubspec, error) {
	var n yaml.Node
	if err := yaml.Unmarshal(doc, &n); err != nil {
		return nil, err
	}
	if hasAlias(&n) {
		return nil, errors.New("YAML aliases are not accepted")
	}
	var v map[string]any
	if err := n.Decode(&v); err != nil {
		return nil, err
	}
	if v == nil {
		return nil, errors.New("it is not a mapping")
	}
	plain, err := jsonValue(v, 0)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(plain)
	if err != nil || strings.Contains(string(b), `\u0000`) {
		return nil, errors.New("it holds a value that JSON has no form for")
	}
	var spec pubspec
	if err := json.Unmarshal(b, &spec); err != nil {
		return nil, err
	}
	for _, key := range []string{"name", "version"} {
		if spec.str(key) == "" {
			return nil, fmt.Errorf("it has no %s, or one that is not a string", key)
		}
	}
	if name := spec.str("name"); !validName(name) {
		return nil, fmt.Errorf("name %.100q is not a package name: up to %d letters, digits and '_'", name, maxNameLen)
	}
	if vers := spec.str("version"); !validVersion(vers) {
		return nil, fmt.Errorf("version %.100q is not a semantic version such as 1.2.3 or 2.0.0-dev.1", vers)
	}
	return spec, nil
}

func hasAlias(n *yaml.Node) bool {
	return n.Kind == yaml.AliasNode || slices.ContainsFunc(n.Content, hasAlias)
}

// jsonValue returns v, a value decoded from YAML, as one that JSON has a
// form for: a mapping's keys are strings.
func jsonValue(v any, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("it is nested too deeply")
	}
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			e, err := jsonValue(e, depth+1)
			if err != nil {
				return nil, err
			}
			t[k] = e
		}
		return t, nil
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			e, err := jsonValue(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[fmt.Sprint(k)] = e
		}
		return out, nil
	case []any:
		for i, e := range t {
			e, err := jsonValue(e, depth+1)
			if err != nil {
				return nil, err
			}
			t[i] = e
		}
		return t, nil
	}
	return v, nil
}
