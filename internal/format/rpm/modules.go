package rpm

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

// What a hosted repository accepts as its module metadata
// (repodata/modules.yaml, ADR 0050's amendment): a stream of modulemd
// YAML documents, which dnf reads for `dnf module` and for the module
// filtering of its package set. No package header carries them; they are
// uploaded as updateinfo and comps are.

// maxModuleDocBytes bounds one YAML document of modules.yaml. The YAML
// decoder builds a node tree of about a hundred times the document's
// size, so the document is split at its `---` lines, which YAML allows
// nowhere inside a document, and each piece is held to this bound
// before it is decoded. One module stream's modulemd is some tens of
// kilobytes (hundreds for one that lists thousands of rpms). A variable
// so that tests can shrink it.
var maxModuleDocBytes = 2 << 20

// moduleDocTypes are the `document:` values a repository's modules.yaml
// holds (libmodulemd's repository index).
var moduleDocTypes = map[string]bool{
	"modulemd": true, "modulemd-defaults": true, "modulemd-translations": true, "modulemd-obsoletes": true,
}

// moduleDoc is the envelope every modulemd document has.
type moduleDoc struct {
	Document string    `yaml:"document"`
	Version  int       `yaml:"version"`
	Data     yaml.Node `yaml:"data"`
}

// checkModules reports whether b is a well-formed stream of modulemd
// documents: UTF-8 YAML (the decoder refuses anything else), at least
// one document, each with a known `document` type, a positive integer
// `version` and a mapping `data`. What a module stream contains is not
// interpreted, and nothing checks that the packages it lists are stored.
func checkModules(b []byte) error {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	docs := 0
	for len(b) > 0 {
		piece := b
		rest := []byte(nil)
		// The next document marker after the first line.
		if i := nextDocumentMarker(b); i >= 0 {
			piece, rest = b[:i], b[i:]
		}
		if len(piece) > maxModuleDocBytes {
			return fmt.Errorf("a YAML document is larger than %d bytes", maxModuleDocBytes)
		}
		n, err := checkModulePiece(piece)
		if err != nil {
			return err
		}
		docs += n
		b = rest
	}
	if docs == 0 {
		return errors.New("no modulemd document")
	}
	return nil
}

// nextDocumentMarker returns the offset of the first line of b after its
// first that is a document start marker (`---`), or -1. YAML forbids the
// marker at the start of a line inside a document, in any scalar.
func nextDocumentMarker(b []byte) int {
	for off := 0; ; {
		i := bytes.IndexByte(b[off:], '\n')
		if i < 0 {
			return -1
		}
		off += i + 1
		line := b[off:]
		if bytes.HasPrefix(line, []byte("---")) && (len(line) == 3 || line[3] == ' ' || line[3] == '\t' || line[3] == '\n' || line[3] == '\r') {
			return off
		}
	}
}

// checkModulePiece decodes the documents of one piece of the stream and
// returns how many it held.
func checkModulePiece(piece []byte) (int, error) {
	dec := yaml.NewDecoder(bytes.NewReader(piece))
	n := 0
	for {
		var d moduleDoc
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return 0, fmt.Errorf("not valid YAML: %w", err)
		}
		n++
		switch {
		case !moduleDocTypes[d.Document]:
			return 0, fmt.Errorf("document %d: `document` is %q, want modulemd, modulemd-defaults, modulemd-translations or modulemd-obsoletes", n, d.Document)
		case d.Version < 1:
			return 0, fmt.Errorf("document %d: `version` is missing or not a positive integer", n)
		case d.Data.Kind != yaml.MappingNode:
			return 0, fmt.Errorf("document %d: `data` is missing or not a mapping", n)
		}
	}
}
