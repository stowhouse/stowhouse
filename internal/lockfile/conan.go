package lockfile

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// readConan reads conan.lock. It names no remote, so every reference is
// taken for one of the repository's.
func readConan(b []byte, r *result) error {
	var top object
	if err := json.Unmarshal(b, &top); err != nil {
		return err
	}
	if top["version"] == nil {
		return errors.New("no version; Conan 2 writes the file with `conan lock create`")
	}
	for _, list := range []string{"requires", "build_requires", "python_requires", "config_requires"} {
		if top[list] == nil {
			continue
		}
		var refs []json.RawMessage
		if err := json.Unmarshal(top[list], &refs); err != nil {
			return fmt.Errorf("%s: %w", list, err)
		}
		for i, raw := range refs {
			var ref string
			if json.Unmarshal(raw, &ref) != nil {
				// With binaries: the reference, then theirs.
				var pair []json.RawMessage
				if err := json.Unmarshal(raw, &pair); err != nil || len(pair) == 0 || json.Unmarshal(pair[0], &ref) != nil {
					return fmt.Errorf("%s[%d]: not a reference", list, i)
				}
			}
			name, vers, err := conanReference(ref)
			if err == nil {
				err = r.add(name, vers)
			}
			if err != nil {
				return fmt.Errorf("%s[%d]: %w", list, i, err)
			}
		}
	}
	return nil
}

// conanReference reads "name/version@user/channel#revision%time" as the
// name and version of coordinates (ADR 0110).
func conanReference(ref string) (name, vers string, err error) {
	s, _, _ := strings.Cut(ref, "%")
	s, rrev, revised := strings.Cut(s, "#")
	s, at, _ := strings.Cut(s, "@")
	name, vers, ok := strings.Cut(s, "/")
	if !ok || name == "" || vers == "" || strings.Contains(vers, "/") {
		return "", "", fmt.Errorf("%.200q is not a reference", ref)
	}
	user, channel, _ := strings.Cut(at, "/")
	user, channel = cmp.Or(user, "_"), cmp.Or(channel, "_")
	if user != "_" || channel != "_" {
		name = user + "/" + channel + "/" + name
	}
	if revised {
		vers += "#" + rrev
	}
	return name, vers, nil
}
