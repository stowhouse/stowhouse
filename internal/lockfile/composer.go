package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/stowhouse/stowhouse/internal/version"
)

var commit = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

// readComposer reads composer.lock.
func readComposer(b []byte, r *result) error {
	var top object
	if err := json.Unmarshal(b, &top); err != nil {
		return err
	}
	if top["packages"] == nil {
		return errors.New("no packages; Composer writes the file with `composer update --no-install`")
	}
	for _, list := range []string{"packages", "packages-dev"} {
		if top[list] == nil {
			continue
		}
		var packages []object
		if err := json.Unmarshal(top[list], &packages); err != nil {
			return fmt.Errorf("%s: %w", list, err)
		}
		for i, p := range packages {
			if err := readComposerPackage(p, r); err != nil {
				return fmt.Errorf("%s[%d]: %w", list, i, err)
			}
		}
	}
	return nil
}

func readComposerPackage(p object, r *result) error {
	name, err := p.str("name")
	if err != nil {
		return err
	}
	if name == "" {
		return errors.New("a package without a name")
	}
	vers, err := p.str("version")
	if err != nil {
		return err
	}
	from, err := p.str("notification-url")
	if err != nil {
		return err
	}
	var dist struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
	}
	if raw := p["dist"]; raw != nil {
		if err := json.Unmarshal(raw, &dist); err != nil {
			return fmt.Errorf("dist: %w", err)
		}
	}
	switch {
	case dist.Type == "path":
		return r.skip(name, local)
	case dist.URL == "" && p["source"] != nil:
		return r.skip(name, "from a source repository")
	case dist.URL == "":
		return r.skip(name, "without files: a metapackage")
	case from == "":
		// Packagist's packages are on GitHub and say so with the URL that
		// Composer reports an installation to. A repository of stowhouse has
		// its packages itself.
		from = dist.URL
	}
	if version.ComposerBranch(vers) && commit.MatchString(dist.Reference) {
		vers += "#" + dist.Reference
	}
	return r.from(from, name, vers)
}
