package pypi

import (
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.Describer = Format{}

// Describe implements format.Describer for a cached upstream project page
// (key "simple/<project>"): the key names the normalized project, and the
// simple API carries no summary, so the body is never read. A project
// published to a hosted repository is indexed with its summary and
// keywords from the upload instead.
func (Format) Describe(key string, _ func() (io.ReadCloser, error)) (format.Description, bool, error) {
	project, ok := strings.CutPrefix(key, "simple/")
	if !ok || project == "" {
		return format.Description{}, false, nil
	}
	return format.Description{Name: project}, true, nil
}
