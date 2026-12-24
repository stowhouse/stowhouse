package cargo

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Bounds on a publish request's metadata: the JSON document (it carries
// the crate's readme) and what an index line is built from.
const (
	maxPublishJSON  = 8 << 20
	maxDeps         = 2048
	maxFeatures     = 4096
	maxFeatureItems = 65536
	maxFieldLen     = 512
)

// publishRequest is the JSON metadata of `cargo publish`
// (https://doc.rust-lang.org/cargo/reference/registry-web-api.html#publish):
// the members an index line is built from, and the description for
// search. The others (authors, readme, keywords, ...) are not kept.
type publishRequest struct {
	Name        string              `json:"name"`
	Vers        string              `json:"vers"`
	Deps        []publishDep        `json:"deps"`
	Features    map[string][]string `json:"features"`
	Description *string             `json:"description"`
	Links       *string             `json:"links"`
	RustVersion *string             `json:"rust_version"`
}

// publishDep is one dependency of a publish request.
type publishDep struct {
	Name               string   `json:"name"`
	VersionReq         string   `json:"version_req"`
	Features           []string `json:"features"`
	Optional           bool     `json:"optional"`
	DefaultFeatures    bool     `json:"default_features"`
	Target             *string  `json:"target"`
	Kind               *string  `json:"kind"`
	Registry           *string  `json:"registry"`
	ExplicitNameInToml *string  `json:"explicit_name_in_toml"`
}

// indexLine is one line of an index file
// (https://doc.rust-lang.org/cargo/reference/registry-index.html#json-schema).
type indexLine struct {
	Name        string              `json:"name"`
	Vers        string              `json:"vers"`
	Deps        []indexDep          `json:"deps"`
	Cksum       string              `json:"cksum"`
	Features    map[string][]string `json:"features"`
	Yanked      bool                `json:"yanked"`
	Links       *string             `json:"links"`
	V           int                 `json:"v"`
	Features2   map[string][]string `json:"features2,omitempty"`
	RustVersion string              `json:"rust_version,omitempty"`
	Pubtime     string              `json:"pubtime,omitempty"`
}

// indexDep is one dependency of an index line.
type indexDep struct {
	Name            string   `json:"name"`
	Req             string   `json:"req"`
	Features        []string `json:"features"`
	Optional        bool     `json:"optional"`
	DefaultFeatures bool     `json:"default_features"`
	Target          *string  `json:"target"`
	Kind            string   `json:"kind"`
	Registry        *string  `json:"registry"`
	Package         *string  `json:"package"`
}

// storedCrate is the metadata stored with a hosted version: its index
// line as published (yanked and pubtime are the store's to say, see
// renderLine) and the licence its Cargo.toml declares.
type storedCrate struct {
	Index    indexLine `json:"index"`
	Licences []string  `json:"licences,omitempty"`
}

// line builds the index line of a publish request, without its checksum.
// The differences between the two schemas are the registry index
// documentation's: a dependency's "version_req" is the line's "req", and a
// renamed dependency (explicit_name_in_toml) is listed under its new name
// with the crate's own as "package". Features that use the "dep:" or
// "pkg?/feat" syntax go to features2, which makes the line schema 2, as
// crates.io writes them.
func (p *publishRequest) line() (indexLine, error) {
	switch {
	case !validName(p.Name):
		return indexLine{}, fmt.Errorf("%q is not a crate name: 1 to %d ASCII letters, digits, '-' and '_', starting with a letter", p.Name, maxNameLen)
	case !validVersion(p.Vers):
		return indexLine{}, fmt.Errorf("%q is not a SemVer version", p.Vers)
	case len(p.Deps) > maxDeps:
		return indexLine{}, fmt.Errorf("more than %d dependencies", maxDeps)
	case len(p.Features) > maxFeatures:
		return indexLine{}, fmt.Errorf("more than %d features", maxFeatures)
	}
	l := indexLine{Name: p.Name, Vers: p.Vers, Deps: make([]indexDep, 0, len(p.Deps)), Features: map[string][]string{}, Links: p.Links, V: 1}
	if p.RustVersion != nil {
		l.RustVersion = *p.RustVersion
	}
	for _, s := range []*string{p.Links, p.RustVersion} {
		if s != nil && !plainField(*s) {
			return indexLine{}, errors.New("links and rust_version must be short printable text")
		}
	}
	for _, d := range p.Deps {
		dep := indexDep{Name: d.Name, Req: d.VersionReq, Features: d.Features, Optional: d.Optional,
			DefaultFeatures: d.DefaultFeatures, Target: d.Target, Kind: "normal", Registry: d.Registry}
		if d.Kind != nil {
			dep.Kind = *d.Kind
		}
		if dep.Features == nil {
			dep.Features = []string{}
		}
		if d.ExplicitNameInToml != nil {
			pkg := d.Name
			dep.Name, dep.Package = *d.ExplicitNameInToml, &pkg
		}
		ok := validName(d.Name) && validDepAlias(dep.Name) && plainField(dep.Req) && dep.Req != "" &&
			(dep.Kind == "normal" || dep.Kind == "dev" || dep.Kind == "build") && len(dep.Features) <= maxFeatureItems
		for _, s := range dep.Features {
			ok = ok && plainField(s)
		}
		for _, s := range []*string{dep.Target, dep.Registry} {
			ok = ok && (s == nil || plainField(*s))
		}
		if !ok {
			return indexLine{}, fmt.Errorf("dependency %q is not valid", d.Name)
		}
		l.Deps = append(l.Deps, dep)
	}
	items := 0
	for name, vals := range p.Features {
		if vals == nil {
			vals = []string{}
		}
		items += len(vals)
		if !plainField(name) || name == "" || items > maxFeatureItems {
			return indexLine{}, fmt.Errorf("feature %q is not valid", name)
		}
		newSyntax := false
		for _, v := range vals {
			if !plainField(v) {
				return indexLine{}, fmt.Errorf("feature %q is not valid", name)
			}
			newSyntax = newSyntax || strings.HasPrefix(v, "dep:") || strings.Contains(v, "?/")
		}
		if !newSyntax {
			l.Features[name] = vals
			continue
		}
		if l.Features2 == nil {
			l.Features2 = map[string][]string{}
		}
		l.Features2[name], l.V = vals, 2
	}
	return l, nil
}

// validDepAlias reports whether s can name a dependency in a manifest: a
// crate name, or one starting with '_' (a renamed dependency may).
func validDepAlias(s string) bool {
	return validName(s) || (strings.HasPrefix(s, "_") && validName("a"+s))
}

// plainField reports whether s is short text without control characters.
func plainField(s string) bool {
	if len(s) > maxFieldLen {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// errTruncated is a publish body that ends before what its lengths say.
var errTruncated = hosted.Invalid("the publish body is not cargo's: a 32-bit length and the JSON metadata, then a 32-bit length and the .crate file")

// readLength reads one little-endian 32-bit length.
func readLength(r io.Reader) (int64, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, errTruncated
	}
	return int64(binary.LittleEndian.Uint32(b[:])), nil
}

// readPublish reads the metadata of a publish body and returns it with
// the length of the .crate file that follows in body.
func readPublish(body io.Reader) (*publishRequest, int64, error) {
	n, err := readLength(body)
	if err != nil {
		return nil, 0, err
	}
	if n > maxPublishJSON {
		return nil, 0, &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge,
			Msg: fmt.Sprintf("the publish metadata is larger than %d bytes", maxPublishJSON)}
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(body, raw); err != nil {
		return nil, 0, errTruncated
	}
	var p publishRequest
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, 0, hosted.Invalid("the publish metadata is not valid JSON: %v", err)
	}
	size, err := readLength(body)
	if err != nil {
		return nil, 0, err
	}
	return &p, size, nil
}

// publish answers `cargo publish`.
func (h *HostedHandler) publish(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var c coord.Coordinates
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	p, size, err := readPublish(r.Body)
	if err != nil {
		fail(err)
		return
	}
	line, err := p.line()
	if err != nil {
		fail(hosted.Invalid("%v", err))
		return
	}
	c = coords(p.Name, p.Vers)
	if err := h.hosted.Authorize(r, auth.ActionWrite, p.Name); err != nil {
		fail(err)
		return
	}
	if size > h.hosted.MaxUploadBytes() {
		fail(h.hosted.TooLarge())
		return
	}
	if err := h.checkName(r, p.Name, p.Vers); err != nil {
		fail(err)
		return
	}
	path := cratePath(p.Name, p.Vers)
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, size); err != nil {
			fail(err)
			return
		}
		if err := h.hosted.CheckAbsent(ctx, path); err != nil {
			fail(err)
			return
		}
	}
	stored, err := h.hosted.Upload(ctx, io.LimitReader(r.Body, size), hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	if stored.Size != size {
		fail(errTruncated)
		return
	}
	// The crate must hold its manifest, which also states the licence the
	// rules judge, as for a crate a proxy serves.
	rc, _, err := h.deps.Blobs.Get(ctx, stored.Digest)
	if err != nil {
		fail(fmt.Errorf("cargo: reading the uploaded crate: %w", err))
		return
	}
	licences, err := crateLicences(rc, p.Name+"-"+p.Vers)
	_ = rc.Close()
	if err != nil {
		fail(hosted.Invalid("not the .crate file of %s %s: %v", p.Name, p.Vers, err))
		return
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: stored.Digest.String(), Licences: licences})
	if err != nil {
		fail(err)
		return
	}
	line.Cksum = stored.Digest.Hex()
	md, err := json.Marshal(storedCrate{Index: line, Licences: licences})
	if err != nil {
		fail(err)
		return
	}
	_, err = h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:    p.Name,
		Version: &meta.HostedVersion{Version: p.Vers, Metadata: md},
		Files:   []meta.HostedFile{stored.File(path, crateContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		fail(err)
		return
	}
	d := format.Description{Name: p.Name, Version: p.Vers}
	if p.Description != nil {
		d.Description = *p.Description
	}
	h.hosted.Index(ctx, d)
	// The web API's success body: no warnings.
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bytes.TrimSpace([]byte(`{"warnings":{"invalid_categories":[],"invalid_badges":[],"other":[]}}`)))
}

// checkName refuses a publish of name at vers that StoredConflict names a
// conflict of.
func (h *HostedHandler) checkName(r *http.Request, name, vers string) error {
	msg, err := StoredConflict(r.Context(), h.deps.Hosted, h.repo, name, vers)
	if err != nil || msg == "" {
		return err
	}
	return &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict, Msg: msg}
}
