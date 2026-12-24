package cargo

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.Describer = Format{}

// maxIndexLine bounds one line of an index file read for a description.
const maxIndexLine = 1 << 20

// Describe implements format.Describer for a cached upstream index file
// (key "index/<path>"): the crate's name as published and its last
// version that is not yanked, from the index's lines (one per version, in
// publish order). The index carries no description. Other documents
// (config.json) describe no crate.
func (Format) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	p, ok := strings.CutPrefix(key, "index/")
	if !ok || p == "" {
		return format.Description{}, false, nil
	}
	crate := p[strings.LastIndexByte(p, '/')+1:]
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	var d format.Description
	sc := bufio.NewScanner(rc)
	sc.Buffer(nil, maxIndexLine)
	for sc.Scan() {
		var line struct {
			Name   string `json:"name"`
			Vers   string `json:"vers"`
			Yanked bool   `json:"yanked"`
		}
		if json.Unmarshal(sc.Bytes(), &line) != nil || line.Name == "" {
			continue
		}
		if !strings.EqualFold(line.Name, crate) {
			return format.Description{}, false, fmt.Errorf("cargo: describe %s: index line for crate %q", crate, line.Name)
		}
		d.Name = line.Name
		if !line.Yanked {
			d.Version = line.Vers
		}
	}
	if err := sc.Err(); err != nil {
		return format.Description{}, false, fmt.Errorf("cargo: describe %s: %w", crate, err)
	}
	return d, d.Name != "", nil
}
