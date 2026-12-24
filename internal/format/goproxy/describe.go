package goproxy

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.Describer = Format{}

// Describe implements format.Describer for a cached upstream version list
// (key "list/<escaped module>"): the module path, decoded from the key,
// and the highest release in the list (the highest pre-release when it has
// no release). The proxy protocol carries no description. Other documents
// (a version's .info, the checksum database) describe no module.
func (Format) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	esc, ok := strings.CutPrefix(key, "list/")
	if !ok {
		return format.Description{}, false, nil
	}
	mod, err := module.UnescapePath(esc)
	if err != nil {
		return format.Description{}, false, fmt.Errorf("go: describe %s: %w", esc, err)
	}
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	var release, pre string
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		v := strings.TrimSpace(sc.Text())
		switch {
		case !semver.IsValid(v):
		case semver.Prerelease(v) == "":
			if release == "" || semver.Compare(v, release) > 0 {
				release = v
			}
		case pre == "" || semver.Compare(v, pre) > 0:
			pre = v
		}
	}
	if err := sc.Err(); err != nil {
		return format.Description{}, false, fmt.Errorf("go: describe %s: %w", mod, err)
	}
	if release == "" {
		release = pre
	}
	return format.Description{Name: mod, Version: release}, true, nil
}
