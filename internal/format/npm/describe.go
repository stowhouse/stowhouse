package npm

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.Describer = Format{}

// Describe implements format.Describer for a cached upstream packument
// (key "packument/<name>"): the name, the "latest" dist-tag, and the
// description and keywords of the packument, or of its latest version when
// the packument has none. Fields of an unexpected type are ignored rather
// than failing the description; a packument for another name than its key
// is an error, as the handler answers it 502.
func (Format) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	name, ok := strings.CutPrefix(key, "packument/")
	if !ok || name == "" {
		return format.Description{}, false, nil
	}
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	var p struct {
		Name        lenientString                  `json:"name"`
		Description lenientString                  `json:"description"`
		Keywords    lenientKeywords                `json:"keywords"`
		DistTags    lenientMap[lenientString]      `json:"dist-tags"`
		Versions    lenientMap[versionDescription] `json:"versions"`
	}
	if err := json.NewDecoder(rc).Decode(&p); err != nil {
		return format.Description{}, false, fmt.Errorf("npm: describe %s: %w", name, err)
	}
	if string(p.Name) != name {
		return format.Description{}, false, fmt.Errorf("npm: describe %s: packument is for %q", name, string(p.Name))
	}
	d := format.Description{Name: name, Version: string(p.DistTags["latest"]), Description: string(p.Description), Keywords: p.Keywords}
	if latest, ok := p.Versions[d.Version]; ok {
		if d.Description == "" {
			d.Description = string(latest.Description)
		}
		if len(d.Keywords) == 0 {
			d.Keywords = latest.Keywords
		}
	}
	return d, true, nil
}

// describeManifest describes a package published to a hosted repository
// from the manifest of its new "latest" version: its description and
// keywords.
func describeManifest(name, version string, raw []byte) format.Description {
	var m versionDescription
	_ = json.Unmarshal(raw, &m)
	return format.Description{Name: name, Version: version, Description: string(m.Description), Keywords: m.Keywords}
}

// lenientString is a JSON string, or "" for any other JSON value.
type lenientString string

func (s *lenientString) UnmarshalJSON(b []byte) error {
	var v string
	if json.Unmarshal(b, &v) == nil {
		*s = lenientString(v)
	}
	return nil
}

// lenientMap is a JSON object, or empty for any other JSON value.
type lenientMap[V any] map[string]V

func (m *lenientMap[V]) UnmarshalJSON(b []byte) error {
	var v map[string]V
	if json.Unmarshal(b, &v) == nil {
		*m = v
	}
	return nil
}

// lenientKeywords are npm keywords: an array (its strings kept, anything
// else in it ignored) or, in old packages, one string of comma- or
// space-separated words. Any other JSON value is no keywords.
type lenientKeywords []string

func (k *lenientKeywords) UnmarshalJSON(b []byte) error {
	var list []json.RawMessage
	if json.Unmarshal(b, &list) == nil {
		for _, raw := range list {
			var s string
			if json.Unmarshal(raw, &s) == nil && s != "" {
				*k = append(*k, s)
			}
		}
		return nil
	}
	var s string
	if json.Unmarshal(b, &s) == nil {
		*k = strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	}
	return nil
}

// versionDescription is the part of a version manifest search reads. A
// manifest that is not an object describes nothing.
type versionDescription struct {
	Description lenientString
	Keywords    lenientKeywords
}

func (v *versionDescription) UnmarshalJSON(b []byte) error {
	var m struct {
		Description lenientString   `json:"description"`
		Keywords    lenientKeywords `json:"keywords"`
	}
	if json.Unmarshal(b, &m) == nil {
		*v = versionDescription(m)
	}
	return nil
}
