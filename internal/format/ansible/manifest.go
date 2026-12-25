package ansible

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// A collection's tarball states what it is in the MANIFEST.json at its
// root, which ansible-galaxy collection build writes from galaxy.yml: the
// namespace, the name, the version, the licences and the dependencies. The
// versions of ansible-core it runs on are in meta/runtime.yml.

const (
	manifestName = "MANIFEST.json"
	runtimeName  = "meta/runtime.yml"
)

// Bounds on reading a tarball, so that a hostile one costs little: the
// decompressed bytes read looking for the two files, and each of them.
var (
	maxScanBytes     int64 = 1 << 30
	maxManifestBytes int64 = 4 << 20
)

// errArchive is wrapped by the errors that are about a tarball's content.
var errArchive = errors.New("not a collection")

func badArchive(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errArchive}, args...)...)
}

// manifest is what a tarball says of its collection.
type manifest struct {
	Namespace string
	Name      string
	Version   string
	Metadata  Metadata
	// RequiresAnsible is the requires_ansible of meta/runtime.yml, or "".
	RequiresAnsible string
}

// stored is the metadata a hosted repository keeps with a version.
type stored struct {
	Metadata        Metadata `json:"metadata"`
	RequiresAnsible string   `json:"requires_ansible,omitempty"`
}

func (m *manifest) stored() ([]byte, error) {
	return json.Marshal(stored{Metadata: m.Metadata, RequiresAnsible: m.RequiresAnsible})
}

// readManifest reads the collection tarball r.
func readManifest(r io.Reader) (*manifest, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, badArchive("it is not a gzip-compressed tar archive: %v", err)
	}
	limited := &io.LimitedReader{R: zr, N: maxScanBytes}
	tr := tar.NewReader(limited)
	var m *manifest
	requires, haveRuntime := "", false
	for m == nil || !haveRuntime {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if limited.N <= 0 {
				return nil, badArchive("it unpacks to more than %d bytes", maxScanBytes)
			}
			return nil, badArchive("the archive cannot be read: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if name != manifestName && name != runtimeName {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
		switch {
		case err != nil:
			return nil, badArchive("%s cannot be read: %v", name, err)
		case int64(len(b)) > maxManifestBytes:
			return nil, badArchive("%s is larger than %d bytes", name, maxManifestBytes)
		}
		if name == runtimeName {
			haveRuntime = true
			var rt struct {
				RequiresAnsible string `yaml:"requires_ansible"`
			}
			// A runtime.yml that cannot be read is the collection's own
			// trouble: ansible-core reads it when the collection is used.
			if yaml.Unmarshal(b, &rt) == nil {
				requires = rt.RequiresAnsible
			}
			continue
		}
		if m, err = parseManifest(b); err != nil {
			return nil, err
		}
	}
	if m == nil {
		return nil, badArchive("it has no %s at its root: build it with ansible-galaxy collection build", manifestName)
	}
	m.RequiresAnsible = requires
	return m, nil
}

func parseManifest(b []byte) (*manifest, error) {
	var d struct {
		Info *struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
			Version   string `json:"version"`
			Metadata
		} `json:"collection_info"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, badArchive("its %s is not JSON: %v", manifestName, err)
	}
	if d.Info == nil {
		return nil, badArchive("its %s has no collection_info", manifestName)
	}
	m := &manifest{Namespace: d.Info.Namespace, Name: d.Info.Name, Version: d.Info.Version, Metadata: d.Info.Metadata}
	switch {
	case !validSegment(m.Namespace) || !validSegment(m.Name):
		return nil, badArchive("its %s names the collection %.100q.%.100q; a namespace and a name are lowercase letters, digits and '_', starting with a letter", manifestName, m.Namespace, m.Name)
	case !validVersion(m.Version):
		return nil, badArchive("its %s has the version %.100q, which is not a semantic version this repository can keep", manifestName, m.Version)
	}
	for dep, spec := range m.Metadata.Dependencies {
		if _, _, ok := SplitName(dep); !ok || len(spec) > maxVersionLen*4 {
			return nil, badArchive("its %s has the dependency %.100q, which is not a collection's name", manifestName, dep)
		}
	}
	m.Metadata.normalize()
	return m, nil
}

// readStored reads the manifest of the stored tarball d.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest) (*manifest, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("ansible: reading %s: %w", d, err)
	}
	defer rc.Close()
	er := &errReader{r: rc}
	m, err := readManifest(er)
	if er.err != nil {
		return nil, fmt.Errorf("ansible: reading %s: %w", d, er.err)
	}
	return m, err
}

// errReader keeps the first error of r that is not io.EOF, which is the
// blob store's and not the archive's.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

// checkManifest returns an error if m is not version vers of the
// collection namespace.name.
func checkManifest(m *manifest, namespace, name, vers string) error {
	if m.Namespace != namespace || m.Name != name || m.Version != vers {
		return badArchive("its %s says it is %s.%s %s, not %s.%s %s", manifestName, m.Namespace, m.Name, m.Version, namespace, name, vers)
	}
	return nil
}
