// Package inspect looks inside stored artifacts (ADR 0140): it unpacks an
// archive or the layers of a container image and lists the packages it
// finds there, as an inventory that becomes a CycloneDX SBOM, and the
// secrets it recognises in the files.
//
// Everything it reads is hostile input: an archive anyone with a write
// token uploaded, or an image an upstream sent. Nothing is written to disk
// under a name the archive chose, nothing is executed, and no link is
// followed: a tree is read as the stream of its regular files. The work is
// bounded by Limits: the bytes decompressed in all, the entries read, how
// deep archives nest, the size of one file that is parsed, and the ratio of
// a compressed stream to what it expands to. A limit that is passed fails
// the whole inspection with an error wrapping ErrLimit, since half an
// inventory would read as a whole one. A file inside that is malformed (a
// package database that does not parse, a nested archive that is cut short)
// is left out and the rest is read.
//
// What is recognised:
//
//   - distribution packages of an image: dpkg (var/lib/dpkg/status and
//     status.d), apk (lib/apk/db/installed), named for the release in
//     etc/os-release. rpm databases are not read;
//   - Python (*.dist-info/METADATA, *.egg-info/PKG-INFO), npm
//     (node_modules/**/package.json), Java (pom.properties in jars, wars and
//     ears, nested ones included, with the manifest as a fallback), Go
//     (the build information of binaries), Ruby (specifications/*.gemspec),
//     .NET (*.deps.json) and PHP (vendor/composer/installed.json).
package inspect

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

var (
	// ErrLimit is wrapped by the error for content that passes one of the
	// Limits.
	ErrLimit = errors.New("inspect: limit exceeded")
	// ErrFormat is wrapped by the error for an artifact that cannot be read
	// at its top level: a compressed stream or an archive that is damaged.
	ErrFormat = errors.New("inspect: malformed content")
)

// Limits bound one inspection.
type Limits struct {
	// MaxUnpackedBytes bounds the bytes that come out of decompressors and
	// archive entries, nested ones counted again.
	MaxUnpackedBytes int64
	// MaxEntries bounds the archive entries read, nested ones included.
	MaxEntries int
	// MaxDepth is how deep archives may nest: 1 reads the artifact itself
	// and no archive inside it. An archive deeper is not opened.
	MaxDepth int
	// MaxFileBytes is the largest file read whole to be parsed (a package
	// database) or spooled to be opened (a jar, a binary). A larger one is
	// left out.
	MaxFileBytes int64
	// MaxRatio is the most a compressed stream may expand to, as a multiple
	// of its compressed size, once it has produced ratioSlack bytes.
	MaxRatio int64
	// MaxComponents and MaxSecrets bound what is reported.
	MaxComponents int
	MaxSecrets    int
}

// ratioSlack is how much a compressed stream may produce before MaxRatio
// applies: a small file of zeros compresses a thousandfold and is no bomb.
const ratioSlack = 64 << 20

// DefaultLimits are the limits of an inspection that sets none.
func DefaultLimits() Limits {
	return Limits{
		MaxUnpackedBytes: 8 << 30,
		MaxEntries:       2_000_000,
		MaxDepth:         4,
		MaxFileBytes:     512 << 20,
		MaxRatio:         500,
		MaxComponents:    50000,
		MaxSecrets:       1000,
	}
}

// Component is one package found in an artifact.
type Component struct {
	// Type is the package URL type: deb, apk, pypi, npm, maven, golang, gem,
	// nuget or composer.
	Type    string
	Name    string
	Version string
	// PURL is the package URL, or "" for a package whose coordinates are
	// not all known (a jar identified by its manifest alone).
	PURL string
	// Licences are what the package's own metadata declares, as written.
	Licences []string
	// Path is the file the package was read from, inside the artifact or
	// the image's file system; a file inside a nested archive is
	// "<archive>!/<file>".
	Path string
	// Layer is the digest of the image layer the file is in, or "".
	Layer string

	// What a distribution package's URL is made of once the release is
	// known.
	arch, source, sourceVersion string
}

// Secret is one secret recognised in a file. It never holds the secret.
type Secret struct {
	// Rule is the rule that matched (Rules).
	Rule string
	// Path and Layer are as Component's; Line is the line the match starts
	// on, from 1.
	Path  string
	Layer string
	Line  int
	// Excerpt says what was matched without the secret: its kind and the
	// public prefix of its format.
	Excerpt string
}

// OS is the distribution an image's etc/os-release names.
type OS struct {
	// ID and VersionID are os-release's ID and VERSION_ID ("debian",
	// "12"); Name is its PRETTY_NAME or NAME.
	ID, VersionID, Name string
}

// Inventory is what an inspection found.
type Inventory struct {
	// OS is the image's distribution, or nil when it names none.
	OS *OS
	// Components are sorted by package URL, name, version and path.
	Components []Component
	// Secrets are sorted by path, rule and layer.
	Secrets []Secret
	// Skipped says what was left out and why, one line each, sorted: a file
	// over MaxFileBytes, an archive nested too deep, a database that does
	// not parse.
	Skipped []string
	// Entries and UnpackedBytes count the work done.
	Entries       int
	UnpackedBytes int64
}

// Options configure an inspection.
type Options struct {
	Limits Limits
	// Secrets also looks for secrets.
	Secrets bool
	// TempDir is where files that must be opened at random (jars,
	// binaries) and are too large for memory are spooled; "" is the
	// system's.
	TempDir string
}

func limitErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrLimit, fmt.Sprintf(format, args...))
}

// maxSkipped bounds Inventory.Skipped.
const maxSkipped = 100

// finish sorts inv and gives the distribution packages their package URLs.
func (inv *Inventory) finish() {
	for i := range inv.Components {
		c := &inv.Components[i]
		if c.PURL == "" && (c.Type == typeDeb || c.Type == typeAPK) {
			c.PURL = distroPURL(*c, inv.OS)
		}
	}
	sort.SliceStable(inv.Components, func(i, j int) bool {
		a, b := inv.Components[i], inv.Components[j]
		for _, p := range [][2]string{{a.PURL, b.PURL}, {a.Name, b.Name}, {a.Version, b.Version}, {a.Path, b.Path}, {a.Layer, b.Layer}} {
			if p[0] != p[1] {
				return p[0] < p[1]
			}
		}
		return false
	})
	// The same package read from the same file twice (a database listing a
	// package again) is one component.
	out := inv.Components[:0]
	for i, c := range inv.Components {
		if i > 0 {
			p := out[len(out)-1]
			if p.PURL == c.PURL && p.Name == c.Name && p.Version == c.Version && p.Path == c.Path && p.Layer == c.Layer {
				continue
			}
		}
		out = append(out, c)
	}
	inv.Components = out
	sort.SliceStable(inv.Secrets, func(i, j int) bool {
		a, b := inv.Secrets[i], inv.Secrets[j]
		for _, p := range [][2]string{{a.Path, b.Path}, {a.Rule, b.Rule}, {a.Layer, b.Layer}} {
			if p[0] != p[1] {
				return p[0] < p[1]
			}
		}
		return a.Line < b.Line
	})
	sort.Strings(inv.Skipped)
	if len(inv.Skipped) > maxSkipped {
		inv.Skipped = append(inv.Skipped[:maxSkipped:maxSkipped], fmt.Sprintf("and %d more", len(inv.Skipped)-maxSkipped))
	}
}

// cleanPath returns the path of an archive entry as a clean relative path
// with forward slashes, or false for one that is empty, names the root, or
// leaves it with "..": such an entry is not read.
func cleanPath(p string) (string, bool) {
	p = strings.ReplaceAll(p, "\\", "/")
	var out []string
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "", ".":
		case "..":
			return "", false
		default:
			out = append(out, seg)
		}
	}
	if len(out) == 0 {
		return "", false
	}
	p = strings.Join(out, "/")
	if strings.ContainsRune(p, 0) || len(p) > maxPathBytes {
		return "", false
	}
	return p, true
}

// maxPathBytes bounds the path of an entry that is read.
const maxPathBytes = 4096
