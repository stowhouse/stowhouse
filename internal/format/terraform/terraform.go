// Package terraform serves registries of Terraform and OpenTofu providers
// and modules (ADR 0097).
//
// Under /repository/<name>/ every kind of repository answers GET and HEAD of
//
//   - .well-known/terraform.json: where the registry protocols are, for a
//     client whose configuration names the repository, and for another
//     stowhouse that proxies it.
//   - v1/providers/<namespace>/<type>/versions and
//     v1/providers/<namespace>/<type>/<version>/download/<os>/<arch>: the
//     provider registry protocol.
//   - v1/providers/<namespace>/<type>/<version>/<file>: a provider's zip,
//     and the list of checksums and its signature that come with it.
//   - <hostname>/<namespace>/<type>/index.json, <version>.json and
//     <version>/<file>: the provider network mirror protocol. The
//     repository's URL, with a slash at its end, is the mirror's.
//
// A hosted repository and a group also answer the module registry protocol,
// v1/modules/<namespace>/<name>/<system>/versions and <version>/download,
// with the archive at <version>/module.tar.gz or module.zip. A proxy does
// not: a registry may send a client anywhere for a module, to a git server
// more often than not, and states no checksum of what is there.
//
// Links in answers are relative, so that they do not depend on a Host
// header and a group can pass its members' answers on as they are. Clients
// fetch what they link to without credentials; in a repository that needs
// some the links carry a permission of their own (auth.LinkQuery).
//
// Policy coordinates are terraform:<namespace>/<type>@<version> for a
// provider and terraform:<namespace>/<name>/<system>@<version> for a module,
// in lowercase, with a SemVer version without a leading 'v'.
package terraform

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatTerraform

const (
	// DiscoveryPath is where a client looks for a registry's services,
	// below a host and below a repository.
	DiscoveryPath = ".well-known/terraform.json"

	providersDir = "v1/providers/"
	modulesDir   = "v1/modules/"

	zipSuffix  = ".zip"
	sumsSuffix = "_SHA256SUMS"
	sigSuffix  = "_SHA256SUMS.sig"

	// ZipContentType and TarContentType are what archives are stored and
	// served as.
	ZipContentType = "application/zip"
	// TarContentType is that of a module.tar.gz.
	TarContentType = "application/gzip"

	maxVersionLen = 128
	maxHostLen    = 255
)

// Module archives are stored under one of these names.
const (
	moduleTar = "module.tar.gz"
	moduleZip = "module.zip"
)

// Format is the terraform format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.Format       = Format{}
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatTerraform }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

func coords(name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// kind is what a path asks for.
type kind int

const (
	kindNone kind = iota
	kindDiscovery
	kindProviderVersions
	kindProviderDownload
	kindProviderFile
	kindMirrorIndex
	kindMirrorVersion
	kindModuleVersions
	kindModuleDownload
	kindModuleFile
)

// part is which file of a provider's platform a path names.
type part int

const (
	partZip part = iota
	partSums
	partSig
)

// platform is what a provider's zip is built for.
type platform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

func (p platform) valid() bool { return validWord(p.OS) && validWord(p.Arch) }

func (p platform) String() string { return p.OS + "_" + p.Arch }

// ref is a parsed path. Its names are in lowercase.
type ref struct {
	kind kind
	// host is the registry's host name in a path of the mirror protocol.
	host string
	// name is "<namespace>/<type>" of a provider, or
	// "<namespace>/<name>/<system>" of a module.
	name     string
	version  string
	platform platform
	part     part
	// archive is the name of a module's archive.
	archive string
}

func (f ref) coords() coord.Coordinates { return coords(f.name, f.version) }

// typeName is the last part of a provider's name.
func typeName(provider string) string { return provider[strings.LastIndexByte(provider, '/')+1:] }

// fileName is the name of a provider's file.
func fileName(provider, vers string, p platform, what part) string {
	s := "terraform-provider-" + typeName(provider) + "_" + vers + "_" + p.String()
	switch what {
	case partSums:
		return s + sumsSuffix
	case partSig:
		return s + sigSuffix
	default:
		return s + zipSuffix
	}
}

// providerPath is where a provider's file is stored and served.
func providerPath(provider, vers string, p platform, what part) string {
	return providersDir + provider + "/" + vers + "/" + fileName(provider, vers, p, what)
}

func modulePath(module, vers, archive string) string {
	return modulesDir + module + "/" + vers + "/" + archive
}

// path is the path of the file f names, below the repository.
func (f ref) path() string {
	if f.kind == kindModuleFile {
		return modulePath(f.name, f.version, f.archive)
	}
	return providerPath(f.name, f.version, f.platform, f.part)
}

// parsePath parses p, a decoded path below a repository. The kind of a path
// that names nothing is kindNone.
func parsePath(p string) ref {
	if p == DiscoveryPath {
		return ref{kind: kindDiscovery}
	}
	if len(p) > 1024 {
		return ref{}
	}
	seg := strings.Split(p, "/")
	if len(seg) > 2 && seg[0] == "v1" {
		switch seg[1] {
		case "providers":
			return parseProvider(seg[2:])
		case "modules":
			return parseModule(seg[2:])
		}
		return ref{}
	}
	return parseMirror(seg)
}

func parseProvider(seg []string) ref {
	if len(seg) < 3 {
		return ref{}
	}
	name, ok := joinNames(seg[:2])
	if !ok {
		return ref{}
	}
	f := ref{name: name, version: seg[2]}
	switch {
	case len(seg) == 3 && seg[2] == "versions":
		return ref{kind: kindProviderVersions, name: name}
	case !validVersion(f.version):
	case len(seg) == 6 && seg[3] == "download":
		if f.platform = (platform{seg[4], seg[5]}); f.platform.valid() {
			f.kind = kindProviderDownload
			return f
		}
	case len(seg) == 4:
		if f.platform, f.part, ok = parseFile(name, f.version, seg[3]); ok {
			f.kind = kindProviderFile
			return f
		}
	}
	return ref{}
}

func parseModule(seg []string) ref {
	if len(seg) < 4 {
		return ref{}
	}
	name, ok := joinNames(seg[:3])
	switch {
	case !ok:
	case len(seg) == 4 && seg[3] == "versions":
		return ref{kind: kindModuleVersions, name: name}
	case len(seg) != 5 || !validVersion(seg[3]):
	case seg[4] == "download":
		return ref{kind: kindModuleDownload, name: name, version: seg[3]}
	case seg[4] == moduleTar || seg[4] == moduleZip:
		return ref{kind: kindModuleFile, name: name, version: seg[3], archive: seg[4]}
	}
	return ref{}
}

func parseMirror(seg []string) ref {
	if len(seg) < 4 || len(seg) > 5 {
		return ref{}
	}
	host := strings.ToLower(seg[0])
	name, ok := joinNames(seg[1:3])
	if !ok || !validHost(host) {
		return ref{}
	}
	f := ref{kind: kindMirrorVersion, host: host, name: name}
	if len(seg) == 5 {
		f.kind, f.version = kindProviderFile, seg[3]
		if !validVersion(f.version) {
			return ref{}
		}
		if f.platform, f.part, ok = parseFile(name, f.version, seg[4]); !ok || f.part != partZip {
			return ref{}
		}
		return f
	}
	if seg[3] == "index.json" {
		f.kind = kindMirrorIndex
		return f
	}
	if f.version, ok = strings.CutSuffix(seg[3], ".json"); !ok || !validVersion(f.version) {
		return ref{}
	}
	return f
}

// parseFile parses the name of a file of version vers of a provider.
func parseFile(provider, vers, file string) (platform, part, bool) {
	rest, ok := strings.CutPrefix(file, "terraform-provider-"+typeName(provider)+"_"+vers+"_")
	if !ok {
		return platform{}, 0, false
	}
	what := partZip
	if s, ok := strings.CutSuffix(rest, sigSuffix); ok {
		rest, what = s, partSig
	} else if s, ok := strings.CutSuffix(rest, sumsSuffix); ok {
		rest, what = s, partSums
	} else if rest, ok = strings.CutSuffix(rest, zipSuffix); !ok {
		return platform{}, 0, false
	}
	goos, arch, _ := strings.Cut(rest, "_")
	p := platform{goos, arch}
	return p, what, p.valid()
}

// joinNames returns the parts of a name joined, in lowercase, if each is
// valid.
func joinNames(parts []string) (string, bool) {
	s := strings.ToLower(strings.Join(parts, "/"))
	for part := range strings.SplitSeq(s, "/") {
		if !validName(part) {
			return "", false
		}
	}
	return s, true
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// validName reports whether s can be a part of a provider's or a module's
// name: up to 64 letters, digits, '-' and '_', starting and ending with a
// letter or digit.
func validName(s string) bool {
	if s == "" || len(s) > 64 || !alnum(s[0]) || !alnum(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !alnum(s[i]) && s[i] != '-' && s[i] != '_' {
			return false
		}
	}
	return true
}

// validWord reports whether s can be the name of an operating system or an
// architecture.
func validWord(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !alnum(s[i]) {
			return false
		}
	}
	return true
}

// validVersion reports whether s is a version as the protocols spell it:
// SemVer 2 without a leading 'v'.
func validVersion(s string) bool {
	if s == "" || len(s) > maxVersionLen || s[0] < '0' || s[0] > '9' || strings.TrimSpace(s) != s {
		return false
	}
	_, err := version.ParseSemVer(s)
	return err == nil
}

// validHost reports whether s, in lowercase, is a host name with an optional
// port. It has a dot, a port or is localhost, so it is never taken for the
// first segment of another path.
func validHost(s string) bool {
	host, port, hasPort := strings.Cut(s, ":")
	if n, err := strconv.ParseUint(port, 10, 16); hasPort && (err != nil || n == 0) {
		return false
	}
	if len(s) > maxHostLen || !hasPort && host != "localhost" && !strings.Contains(host, ".") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || !alnum(label[0]) || !alnum(label[len(label)-1]) {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !alnum(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return true
}

// relPath returns the request's path below mount. ok is false for a
// request outside it or with an escaped '/'.
func relPath(r *http.Request, mount string) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, mount)
	return rest, ok && !strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f")
}

// services is the document of DiscoveryPath: the URL of each protocol.
type services struct {
	Modules   string `json:"modules.v1,omitempty"`
	Providers string `json:"providers.v1,omitempty"`
}

// servicesOf returns the protocols that repo, a terraform repository, speaks,
// with their URLs below base.
func servicesOf(repo config.Repository, base string) services {
	var s services
	// A proxy has no modules, and without a key a hosted repository cannot
	// sign, as the provider protocol requires.
	if repo.Type != config.TypeHosted || repo.Terraform != nil && repo.Terraform.SigningKeyEnv != "" {
		s.Providers = base + "/" + providersDir
	}
	if repo.Type != config.TypeProxy {
		s.Modules = base + "/" + modulesDir
	}
	return s
}

// ServeDiscovery answers DiscoveryPath for repo, which is served at base, a
// URL without a slash at its end. The server uses it for the document of its
// own host (ADR 0097).
func ServeDiscovery(w http.ResponseWriter, r *http.Request, repo config.Repository, base string) {
	writeDocument(w, r, servicesOf(repo, base), "")
}

// ownBase is a repository's root, relative to its DiscoveryPath.
const ownBase = ".."

// The documents of the protocols, as clients read them.

type providerVersions struct {
	Versions []providerVersion `json:"versions"`
}

type providerVersion struct {
	Version   string     `json:"version"`
	Protocols []string   `json:"protocols,omitempty"`
	Platforms []platform `json:"platforms"`
}

type providerDownload struct {
	Protocols    []string `json:"protocols,omitempty"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Filename     string   `json:"filename"`
	URL          string   `json:"download_url"`
	SumsURL      string   `json:"shasums_url"`
	SignatureURL string   `json:"shasums_signature_url"`
	SHASum       string   `json:"shasum"`
	SigningKeys  keys     `json:"signing_keys"`
}

type keys struct {
	GPG []gpgKey `json:"gpg_public_keys"`
}

type gpgKey struct {
	KeyID          string `json:"key_id"`
	ASCIIArmor     string `json:"ascii_armor"`
	TrustSignature string `json:"trust_signature"`
	Source         string `json:"source"`
	SourceURL      string `json:"source_url"`
}

type mirrorIndex struct {
	Versions map[string]struct{} `json:"versions"`
}

type mirrorVersion struct {
	Archives map[string]mirrorArchive `json:"archives"`
}

type mirrorArchive struct {
	URL    string   `json:"url"`
	Hashes []string `json:"hashes,omitempty"`
}

type moduleVersions struct {
	Modules []moduleList `json:"modules"`
}

type moduleList struct {
	Source   string          `json:"source"`
	Versions []moduleVersion `json:"versions"`
}

type moduleVersion struct {
	Version string `json:"version"`
}

// linkTo returns the link to target, a path below the repository, in the
// answer to a request for from, another one. It is relative, and carries
// the permission to follow it where one is needed.
func linkTo(r *http.Request, deps format.Deps, repo, from, target string) string {
	return strings.Repeat("../", strings.Count(from, "/")) + target + deps.Auth.LinkQuery(r, repo, target)
}

// writeDocument answers a request with v as JSON. Clients refuse another
// content type. links is one of the links in v, which says whether they
// carry a permission: such an answer is for its reader alone.
func writeDocument(w http.ResponseWriter, r *http.Request, v any, links string) {
	b, err := json.Marshal(v)
	if err != nil {
		format.WriteTextError(w, http.StatusInternalServerError, "internal error")
		return
	}
	b = append(b, '\n')
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json")
	if strings.Contains(links, "?") {
		hdr.Set("Cache-Control", "no-store")
	} else {
		// A 304 must not confirm another dry-run header.
		sum := sha256.Sum256(append(b[:len(b):len(b)], hdr.Get(format.PolicyHeader)...))
		tag := `"` + hex.EncodeToString(sum[:]) + `"`
		hdr.Set("Cache-Control", "no-cache")
		hdr.Set("ETag", tag)
		if hosted.ETagMatches(r.Header.Get("If-None-Match"), tag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// refusedMessage is what a client is told of a version policy refuses.
func refusedMessage(c coord.Coordinates, res policy.Result) string {
	why := string(res.Verdict)
	if res.Rule != "" {
		why = "rule " + res.Rule
	}
	return c.Name + " " + c.Version + " is refused by stowhouse policy " + why + ": " + res.Reason
}
