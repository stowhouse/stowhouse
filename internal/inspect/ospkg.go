package inspect

import (
	"bufio"
	"bytes"
	"strings"
)

// maxFieldBytes bounds a name, a version or a licence read from a file:
// longer is not a package's.
const maxFieldBytes = 512

func okField(vs ...string) bool {
	for _, v := range vs {
		if v == "" || len(v) > maxFieldBytes || strings.ContainsAny(v, "\x00\n\r") {
			return false
		}
	}
	return true
}

// lines calls line with each line of data, without its end, whatever its
// length.
func lines(data []byte, line func(l string)) {
	for len(data) > 0 {
		l, rest, _ := bytes.Cut(data, []byte("\n"))
		line(strings.TrimSuffix(string(l), "\r"))
		data = rest
	}
}

// parseDpkg reads a dpkg status file (var/lib/dpkg/status), or one file of
// status.d as distroless images have them: RFC 822 paragraphs, one per
// package. A package counts when it is installed: its Status ends in
// "installed", or it has none (status.d). Source names the source package,
// with its version in brackets when that differs.
func parseDpkg(data []byte) []Component {
	var out []Component
	var name, version, arch, source, status string
	hasStatus := false
	flush := func() {
		installed := !hasStatus || strings.HasSuffix(strings.TrimSpace(status), " installed")
		if installed && okField(name, version) {
			c := Component{Type: typeDeb, Name: name, Version: version, arch: arch}
			src, rest, _ := strings.Cut(source, " ")
			if okField(src) {
				c.source = src
				if v := strings.Trim(strings.TrimSpace(rest), "()"); v != "" && okField(v) {
					c.sourceVersion = v
				}
			}
			out = append(out, c)
		}
		name, version, arch, source, status, hasStatus = "", "", "", "", "", false
	}
	lines(data, func(l string) {
		if strings.TrimSpace(l) == "" {
			flush()
			return
		}
		if l[0] == ' ' || l[0] == '\t' {
			return // A continuation: of a field that is not read.
		}
		key, value, ok := strings.Cut(l, ":")
		if !ok {
			return
		}
		value = strings.TrimSpace(value)
		switch key {
		case "Package":
			name = value
		case "Version":
			version = value
		case "Architecture":
			arch = value
		case "Source":
			source = value
		case "Status":
			status, hasStatus = value, true
		}
	})
	flush()
	return out
}

// parseAPKInstalled reads apk's installed database (lib/apk/db/installed):
// paragraphs of "<letter>:<value>" lines, P the name, V the version, A the
// architecture, o the origin (the source package) and L the licence.
func parseAPKInstalled(data []byte) []Component {
	var out []Component
	var c Component
	flush := func() {
		if okField(c.Name, c.Version) {
			c.Type = typeAPK
			out = append(out, c)
		}
		c = Component{}
	}
	lines(data, func(l string) {
		if l == "" {
			flush()
			return
		}
		if len(l) < 2 || l[1] != ':' {
			return
		}
		v := l[2:]
		switch l[0] {
		case 'P':
			c.Name = v
		case 'V':
			c.Version = v
		case 'A':
			c.arch = v
		case 'o':
			if okField(v) {
				c.source = v
			}
		case 'L':
			if okField(v) {
				c.Licences = []string{v}
			}
		}
	})
	flush()
	return out
}

// parseOSRelease reads os-release(5): KEY=value lines, the value plain or
// in quotes. ok is false without an ID.
func parseOSRelease(data []byte) (o OS, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	var pretty, name string
	for sc.Scan() {
		key, value, found := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !found || strings.HasPrefix(key, "#") {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if !okField(value) {
			continue
		}
		switch key {
		case "ID":
			o.ID = value
		case "VERSION_ID":
			o.VersionID = value
		case "PRETTY_NAME":
			pretty = value
		case "NAME":
			name = value
		}
	}
	if o.Name = pretty; o.Name == "" {
		o.Name = name
	}
	// An ID is lower-case letters, digits and ".", "_", "-"; anything else
	// would not make a package URL.
	for _, c := range o.ID + o.VersionID {
		plain := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !plain {
			return OS{}, false
		}
	}
	return o, o.ID != ""
}
