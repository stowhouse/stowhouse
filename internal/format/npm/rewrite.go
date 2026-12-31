package npm

import (
	"bytes"
	"encoding/json/jsontext"
	"io"

	"github.com/stowhouse/stowhouse/internal/version"
)

// view is everything the second pass needs to know to write the client's
// version of a packument.
type view struct {
	// abbreviated writes the abbreviated ("corgi") form npm requests with
	// Accept: application/vnd.npm.install-v1+json: top-level name,
	// dist-tags, versions and modified, and per version only the fields
	// listed in corgiFields.
	abbreviated bool
	// refused holds the versions to remove from versions and time.
	refused map[string]bool
	// latest replaces a "latest" dist-tag that points at a refused
	// version; "" removes the tag instead.
	latest string
	// modified is written as the top-level "modified" of an abbreviated
	// document when the source has none (a full packument keeps it in
	// time.modified).
	modified string
	// tarballURL returns the stowhouse URL of a version's tarball.
	tarballURL func(version string) string
	// attestationsURL returns the stowhouse URL of a version's
	// attestations (/-/npm/v1/attestations/<pkg>@<version>), which
	// replaces dist.attestations.url.
	attestationsURL func(version string) string
}

// corgiFields are the version manifest fields of an abbreviated packument,
// as the npm registry derives them from the full manifest; like the
// registry, the derivation leaves out a field whose value is an empty
// object ("dependencies": {}). Two more are
// derived rather than copied: _hasShrinkwrap is kept only when true, and
// hasInstallScript is set when the manifest declares a preinstall, install
// or postinstall script or a gypfile (node-gyp's implicit install), as the
// registry does.
var corgiFields = map[string]bool{
	"name":                 true,
	"version":              true,
	"deprecated":           true,
	"dependencies":         true,
	"optionalDependencies": true,
	"devDependencies":      true,
	"bundleDependencies":   true,
	"bundledDependencies":  true,
	"peerDependencies":     true,
	"peerDependenciesMeta": true,
	"acceptDependencies":   true,
	"bin":                  true,
	"engines":              true,
	"os":                   true,
	"cpu":                  true,
	"libc":                 true,
	"funding":              true,
	"dist":                 true,
}

// rewrite writes v's view of the packument read from r to w, streaming: the
// only values held whole are one version manifest at a time, the dist-tags
// object, and single JSON strings. r must hold a document scan accepted.
//
// Changes made: refused versions are dropped from "versions" and "time";
// every kept manifest's dist.tarball points at stowhouse (tarballURL); a
// manifest whose "version" member disagrees with its key is dropped, since
// the client could then install a version policy never evaluated; dist-tags
// pointing at a refused version are repointed ("latest", to v.latest) or
// removed. Everything else is copied, member order included, in compact
// form.
func rewrite(r io.Reader, w io.Writer, v *view) error {
	dec := newDecoder(r)
	enc := jsontext.NewEncoder(w)
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	wroteModified := false
	err := members(dec, func(name string) error {
		switch {
		case name == "versions":
			if err := enc.WriteToken(jsontext.String(name)); err != nil {
				return err
			}
			return v.versions(dec, enc)
		case name == "dist-tags":
			if err := enc.WriteToken(jsontext.String(name)); err != nil {
				return err
			}
			return v.distTags(dec, enc)
		case name == "time" && !v.abbreviated:
			if err := enc.WriteToken(jsontext.String(name)); err != nil {
				return err
			}
			return v.time(dec, enc)
		case !v.abbreviated, name == "name", name == "modified":
			wroteModified = wroteModified || name == "modified"
			if err := enc.WriteToken(jsontext.String(name)); err != nil {
				return err
			}
			return copyValue(dec, enc)
		default:
			return dec.SkipValue()
		}
	})
	if err != nil {
		return err
	}
	if err := end(dec); err != nil {
		return err
	}
	if v.abbreviated && !wroteModified && v.modified != "" {
		if err := enc.WriteToken(jsontext.String("modified")); err != nil {
			return err
		}
		if err := enc.WriteToken(jsontext.String(v.modified)); err != nil {
			return err
		}
	}
	return enc.WriteToken(jsontext.EndObject)
}

// copyValue copies the next value token by token, so a large value (a
// "users" map, a long readme array) is never held whole.
func copyValue(dec *jsontext.Decoder, enc *jsontext.Encoder) error {
	depth := dec.StackDepth()
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return wrapSyntax(err)
		}
		if err := enc.WriteToken(tok); err != nil {
			return err
		}
		if dec.StackDepth() <= depth {
			return nil
		}
	}
}

func (v *view) versions(dec *jsontext.Decoder, enc *jsontext.Encoder) error {
	if dec.PeekKind() == 'n' {
		return copyValue(dec, enc)
	}
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	var buf bytes.Buffer
	manifest := jsontext.NewEncoder(&buf)
	err := members(dec, func(ver string) error {
		if v.refused[ver] {
			return dec.SkipValue()
		}
		buf.Reset()
		manifest.Reset(&buf)
		keep, err := v.manifest(dec, manifest, ver)
		if err != nil || !keep {
			return err
		}
		if err := enc.WriteToken(jsontext.String(ver)); err != nil {
			return err
		}
		return enc.WriteValue(buf.Bytes())
	})
	if err != nil {
		return err
	}
	return enc.WriteToken(jsontext.EndObject)
}

// manifest reads one version manifest and writes its rewritten form to enc.
// keep is false when the manifest must be dropped (its "version" disagrees
// with its key).
func (v *view) manifest(dec *jsontext.Decoder, enc *jsontext.Encoder, ver string) (keep bool, err error) {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return false, err
	}
	keep = true
	installScript, wroteInstallScript, wroteDist := false, false, false
	err = members(dec, func(name string) error {
		switch {
		case name == "version":
			if dec.PeekKind() == '"' {
				tok, err := dec.ReadToken()
				if err != nil {
					return err
				}
				keep = keep && tok.String() == ver
				return writeMember(enc, name, tok)
			}
			keep = false
			return dec.SkipValue()
		case name == "dist":
			wroteDist = true
			if err := enc.WriteToken(jsontext.String(name)); err != nil {
				return err
			}
			return v.dist(dec, enc, ver)
		case !v.abbreviated:
			if err := enc.WriteToken(jsontext.String(name)); err != nil {
				return err
			}
			return copyValue(dec, enc)
		case corgiFields[name]:
			// The registry leaves out empty objects ("dependencies": {}).
			val, err := dec.ReadValue()
			if err != nil || isEmptyObject(val) {
				return err
			}
			if err := enc.WriteToken(jsontext.String(name)); err != nil {
				return err
			}
			return enc.WriteValue(val)
		case name == "hasInstallScript", name == "_hasShrinkwrap", name == "gypfile":
			// Another value is skipped whole: with only its first token
			// read, what is in an object would be taken for members of the
			// manifest, and what follows it for versions no policy judged.
			if dec.PeekKind() != 't' {
				return dec.SkipValue()
			}
			tok, err := dec.ReadToken()
			if err != nil {
				return err
			}
			if name == "gypfile" {
				installScript = true
				return nil
			}
			wroteInstallScript = wroteInstallScript || name == "hasInstallScript"
			return writeMember(enc, name, tok)
		case name == "scripts":
			has, err := hasInstallScript(dec)
			installScript = installScript || has
			return err
		default:
			return dec.SkipValue()
		}
	})
	if err != nil || !keep {
		return false, err
	}
	if !wroteDist {
		if err := enc.WriteToken(jsontext.String("dist")); err != nil {
			return false, err
		}
		if err := writeObject(enc, "tarball", v.tarballURL(ver)); err != nil {
			return false, err
		}
	}
	if v.abbreviated && installScript && !wroteInstallScript {
		if err := writeMember(enc, "hasInstallScript", jsontext.True); err != nil {
			return false, err
		}
	}
	return true, enc.WriteToken(jsontext.EndObject)
}

// dist copies a manifest's dist object with tarball replaced by the
// stowhouse URL (added if missing) and attestations by attestations.
func (v *view) dist(dec *jsontext.Decoder, enc *jsontext.Encoder, ver string) error {
	if dec.PeekKind() != '{' {
		if err := dec.SkipValue(); err != nil {
			return err
		}
		return writeObject(enc, "tarball", v.tarballURL(ver))
	}
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	wrote := false
	err := members(dec, func(name string) error {
		switch name {
		case "tarball":
			wrote = true
			if err := dec.SkipValue(); err != nil {
				return err
			}
			return writeMember(enc, name, jsontext.String(v.tarballURL(ver)))
		case "attestations":
			return v.attestations(dec, enc, ver)
		}
		if err := enc.WriteToken(jsontext.String(name)); err != nil {
			return err
		}
		return copyValue(dec, enc)
	})
	if err != nil {
		return err
	}
	if !wrote {
		if err := writeMember(enc, "tarball", jsontext.String(v.tarballURL(ver))); err != nil {
			return err
		}
	}
	return enc.WriteToken(jsontext.EndObject)
}

// attestations copies dist.attestations with its url replaced by the
// stowhouse URL of the version's attestations, so that clients fetch the
// bundles through stowhouse (npm audit signatures resolves the URL's path
// against the registry it uses). A value that is not an object is
// dropped: it lists nothing a client could fetch.
func (v *view) attestations(dec *jsontext.Decoder, enc *jsontext.Encoder, ver string) error {
	if dec.PeekKind() != '{' {
		return dec.SkipValue()
	}
	if err := enc.WriteToken(jsontext.String("attestations")); err != nil {
		return err
	}
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	err := members(dec, func(name string) error {
		if name == "url" {
			return dec.SkipValue()
		}
		if err := enc.WriteToken(jsontext.String(name)); err != nil {
			return err
		}
		return copyValue(dec, enc)
	})
	if err != nil {
		return err
	}
	if err := writeMember(enc, "url", jsontext.String(v.attestationsURL(ver))); err != nil {
		return err
	}
	return enc.WriteToken(jsontext.EndObject)
}

// isEmptyObject reports whether v is "{}", allowing whitespace inside.
func isEmptyObject(v jsontext.Value) bool {
	return v.Kind() == '{' && len(bytes.TrimSpace(v[1:len(v)-1])) == 0
}

// hasInstallScript reads a manifest's "scripts" value and reports whether
// it declares a script npm runs on install.
func hasInstallScript(dec *jsontext.Decoder) (bool, error) {
	if dec.PeekKind() != '{' {
		return false, dec.SkipValue()
	}
	has := false
	err := members(dec, func(name string) error {
		switch name {
		case "preinstall", "install", "postinstall":
			has = true
		}
		return dec.SkipValue()
	})
	return has, err
}

// time copies the time object without refused versions' entries.
func (v *view) time(dec *jsontext.Decoder, enc *jsontext.Encoder) error {
	if dec.PeekKind() != '{' {
		return copyValue(dec, enc)
	}
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	err := members(dec, func(k string) error {
		if v.refused[k] {
			return dec.SkipValue()
		}
		if err := enc.WriteToken(jsontext.String(k)); err != nil {
			return err
		}
		return copyValue(dec, enc)
	})
	if err != nil {
		return err
	}
	return enc.WriteToken(jsontext.EndObject)
}

// distTags copies dist-tags, repointing "latest" away from a refused
// version and removing any other tag that points at one. Non-string tag
// values are dropped.
func (v *view) distTags(dec *jsontext.Decoder, enc *jsontext.Encoder) error {
	if dec.PeekKind() != '{' {
		return copyValue(dec, enc)
	}
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	err := members(dec, func(tag string) error {
		if dec.PeekKind() != '"' {
			return dec.SkipValue()
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		target := tok.String()
		if v.refused[target] {
			if tag != "latest" || v.latest == "" {
				return nil
			}
			target = v.latest
		}
		return writeMember(enc, tag, jsontext.String(target))
	})
	if err != nil {
		return err
	}
	return enc.WriteToken(jsontext.EndObject)
}

func writeMember(enc *jsontext.Encoder, name string, val jsontext.Token) error {
	if err := enc.WriteToken(jsontext.String(name)); err != nil {
		return err
	}
	return enc.WriteToken(val)
}

func writeObject(enc *jsontext.Encoder, name, val string) error {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	if err := writeMember(enc, name, jsontext.String(val)); err != nil {
		return err
	}
	return enc.WriteToken(jsontext.EndObject)
}

// PickLatest is the version npm resolves without a "latest" dist-tag:
// the highest release, or the highest prerelease when there is no
// release. Retention protects it (ADR 0040).
func PickLatest(versions []string) string { return pickLatest(versions, nil) }

// pickLatest returns the version "latest" should point at when upstream's
// target is refused: the highest kept version by SemVer that is not a
// prerelease, or, when every kept version is a prerelease, the highest
// prerelease. Versions that are not valid SemVer are never chosen. It
// returns "" when no kept version qualifies.
func pickLatest(versions []string, refused map[string]bool) string {
	var best, bestPre string
	var bv, bp version.SemVer
	for _, s := range versions {
		if refused[s] {
			continue
		}
		sv, err := version.ParseSemVer(s)
		if err != nil || sv.String() != s {
			continue
		}
		if sv.Pre == nil {
			if best == "" || sv.Compare(bv) > 0 {
				best, bv = s, sv
			}
		} else if bestPre == "" || sv.Compare(bp) > 0 {
			bestPre, bp = s, sv
		}
	}
	if best != "" {
		return best
	}
	return bestPre
}
