package fakeupstream

import (
	"archive/zip"
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/version"
)

// NuGet is a fake NuGet v3 feed laid out as nuget.org is: a service index,
// a gzipped registration hive whose entries point at catalog documents,
// which alone have a package's hash, a flat container and vulnerability
// data. Its packages are listed in the order added.
type NuGet struct {
	requestLog
	// URL is the service index, as a client is configured with it.
	URL string
	// Base is the server's URL, without a trailing slash.
	Base string

	mu       sync.Mutex
	pageSize int // versions per registration page; 0 inlines one page
	packages []NuGetPackage
	bodies   map[string][]byte // .nupkg by "<id>/<version>", in lowercase
	files    map[string][]byte // overrides by path
	vulns    string            // the base page
	down     map[string]bool   // path prefixes that answer 500
}

// NuGetPackage is one version of a package.
type NuGetPackage struct {
	ID, Version string
	// Published is the time of publish; zero is a year ago.
	Published time.Time
	// Unlisted lists it as nuget.org does an unlisted version: published
	// in 1900, with the true time as created in its catalog document.
	Unlisted bool
	// License is an SPDX expression.
	License string
	// Dependencies is "<id> <range>" for each dependency, for any framework.
	Dependencies []string
	// Hash replaces the base64 SHA-512 in the catalog; "-" states none.
	Hash string
	// Content replaces the URL of the .nupkg.
	Content string
	// Body replaces the .nupkg.
	Body []byte
}

// NewNuGet starts a fake feed.
func NewNuGet(t testing.TB) *NuGet {
	t.Helper()
	n := &NuGet{bodies: map[string][]byte{}, files: map[string][]byte{}, down: map[string]bool{}}
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	n.Base, n.URL = srv.URL, srv.URL+"/v3/index.json"
	return n
}

// flat is the version as the flat container has it.
func (p NuGetPackage) flat() string {
	v, err := version.ParseNuGet(p.Version)
	if err != nil {
		return strings.ToLower(p.Version)
	}
	return strings.ToLower(v.Normalized())
}

// Nuspec returns the manifest of p.
func (p NuGetPackage) Nuspec() []byte {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\">\n  <metadata>\n")
	fmt.Fprintf(&b, "    <id>%s</id>\n    <version>%s</version>\n    <authors>Fake</authors>\n    <description>The %s package</description>\n    <tags>fake feed</tags>\n", p.ID, p.Version, p.ID)
	if p.License != "" {
		fmt.Fprintf(&b, "    <license type=\"expression\">%s</license>\n", p.License)
	}
	b.WriteString("    <dependencies>\n      <group targetFramework=\"netstandard2.0\">\n")
	for _, d := range p.Dependencies {
		id, rng, _ := strings.Cut(d, " ")
		fmt.Fprintf(&b, "        <dependency id=\"%s\" version=\"%s\" />\n", id, rng)
	}
	b.WriteString("      </group>\n    </dependencies>\n  </metadata>\n</package>\n")
	return []byte(b.String())
}

// Nupkg returns a package of p with one content file.
func (p NuGetPackage) Nupkg(t testing.TB) []byte {
	t.Helper()
	return Zip(t, "[Content_Types].xml", `<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`+
		`<Default Extension="nuspec" ContentType="application/octet" /><Default Extension="txt" ContentType="application/octet" /></Types>`,
		p.ID+".nuspec", string(p.Nuspec()), "lib/netstandard2.0/_._", "", "content.txt", p.ID+" "+p.Version+"\n")
}

// Zip returns a zip archive of files, name and content in turn.
func Zip(t testing.TB, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i := 0; i+1 < len(files); i += 2 {
		w, err := zw.Create(files[i])
		if err == nil {
			_, err = w.Write([]byte(files[i+1]))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Add publishes p and returns its .nupkg.
func (n *NuGet) Add(t testing.TB, p NuGetPackage) []byte {
	t.Helper()
	b := p.Body
	if b == nil {
		b = p.Nupkg(t)
	}
	if p.Published.IsZero() {
		p.Published = time.Now().Add(-365 * 24 * time.Hour)
	}
	if p.Hash == "" {
		sum := sha512.Sum512(b)
		p.Hash = base64.StdEncoding.EncodeToString(sum[:])
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.packages = append(n.packages, p)
	n.bodies[strings.ToLower(p.ID)+"/"+p.flat()] = b
	return b
}

// Page puts registrations on pages of size versions each, which the index
// only names.
func (n *NuGet) Page(size int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pageSize = size
}

// SetFile serves b at path, which starts with '/', whatever else is there.
func (n *NuGet) SetFile(path string, b []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.files[path] = b
}

// SetVulnerabilities gives the feed vulnerability data: page is its one
// page.
func (n *NuGet) SetVulnerabilities(page string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.vulns = page
}

// SetDown makes every path that starts with prefix answer 500, or not.
func (n *NuGet) SetDown(prefix string, down bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.down[prefix] = down
}

func (n *NuGet) catalogPath(p NuGetPackage) string {
	return "/v3/catalog0/data/2024.01.01/" + strings.ToLower(p.ID) + "." + p.flat() + ".json"
}

func (n *NuGet) contentURL(p NuGetPackage) string {
	if p.Content != "" {
		return p.Content
	}
	id, v := strings.ToLower(p.ID), p.flat()
	return n.Base + "/v3-flatcontainer/" + id + "/" + v + "/" + id + "." + v + ".nupkg"
}

func (p NuGetPackage) listing() string {
	if p.Unlisted {
		return "1900-01-01T00:00:00+00:00"
	}
	return p.Published.UTC().Format(time.RFC3339Nano)
}

// ServeHTTP implements http.Handler.
func (n *NuGet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.add(r.URL.Path)
	n.mu.Lock()
	defer n.mu.Unlock()
	for prefix, down := range n.down {
		if down && strings.HasPrefix(r.URL.Path, prefix) {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
	}
	if b, ok := n.files[r.URL.Path]; ok {
		_, _ = w.Write(b)
		return
	}
	var doc any
	switch p := r.URL.Path; {
	case p == "/v3/index.json":
		doc = n.service()
	case p == "/v3/vulnerabilities/index.json" && n.vulns != "":
		doc = []map[string]string{{"@name": "base", "@id": n.Base + "/v3/vulnerabilities/base.json", "@updated": "2024-01-01T00:00:00Z", "comment": "The base data"}}
	case p == "/v3/vulnerabilities/base.json" && n.vulns != "":
		_, _ = w.Write([]byte(n.vulns))
		return
	case strings.HasPrefix(p, "/v3/registration5-gz-semver2/"):
		doc = n.registration(strings.Split(strings.TrimPrefix(p, "/v3/registration5-gz-semver2/"), "/"))
	case strings.HasPrefix(p, "/v3/catalog0/"):
		for _, pkg := range n.packages {
			if n.catalogPath(pkg) == p {
				d := map[string]any{"@id": n.Base + p, "@type": []string{"PackageDetails", "catalog:Permalink"}, "id": pkg.ID, "version": pkg.Version,
					"created": pkg.Published.UTC().Format(time.RFC3339Nano), "published": pkg.listing(), "listed": !pkg.Unlisted}
				if pkg.Hash != "-" {
					d["packageHash"], d["packageHashAlgorithm"] = pkg.Hash, "SHA512"
				}
				doc = d
			}
		}
	case strings.HasPrefix(p, "/v3-flatcontainer/"):
		segs := strings.Split(strings.TrimPrefix(p, "/v3-flatcontainer/"), "/")
		if len(segs) != 3 {
			break
		}
		for _, pkg := range n.packages {
			if !strings.EqualFold(pkg.ID, segs[0]) || pkg.flat() != segs[1] {
				continue
			}
			if strings.HasSuffix(segs[2], ".nuspec") {
				_, _ = w.Write(pkg.Nuspec())
			} else {
				_, _ = w.Write(n.bodies[strings.ToLower(pkg.ID)+"/"+pkg.flat()])
			}
			return
		}
	}
	if doc == nil {
		http.NotFound(w, r)
		return
	}
	b, err := json.Marshal(doc)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeBody(w, "application/json", b)
}

func (n *NuGet) service() any {
	type resource struct {
		ID   string `json:"@id"`
		Type string `json:"@type"`
	}
	res := []resource{
		{n.Base + "/v3-flatcontainer/", "PackageBaseAddress/3.0.0"},
		{n.Base + "/v3/registration5-semver1/", "RegistrationsBaseUrl"},
		{n.Base + "/v3/registration5-gz-semver2/", "RegistrationsBaseUrl/3.6.0"},
		{n.Base + "/query", "SearchQueryService"},
	}
	if n.vulns != "" {
		res = append(res, resource{n.Base + "/v3/vulnerabilities/index.json", "VulnerabilityInfo/6.7.0"})
	}
	return map[string]any{"version": "3.0.0", "resources": res}
}

// registration answers <id>/index.json, or <id>/page/<number>.json.
func (n *NuGet) registration(segs []string) any {
	id := segs[0]
	base := n.Base + "/v3/registration5-gz-semver2/" + id + "/"
	var items []map[string]any
	for _, p := range n.packages {
		if strings.ToLower(p.ID) != id {
			continue
		}
		e := map[string]any{"@id": n.Base + n.catalogPath(p), "@type": "PackageDetails", "id": p.ID, "version": p.Version, "authors": "Fake",
			"description": "The " + p.ID + " package", "tags": []string{"fake", "feed"}, "listed": !p.Unlisted, "published": p.listing(),
			"licenseExpression": p.License, "packageContent": n.contentURL(p)}
		var deps []map[string]string
		for _, d := range p.Dependencies {
			dep, rng, _ := strings.Cut(d, " ")
			deps = append(deps, map[string]string{"@type": "PackageDependency", "id": dep, "range": "[" + rng + ", )"})
		}
		e["dependencyGroups"] = []map[string]any{{"targetFramework": ".NETStandard2.0", "dependencies": deps}}
		items = append(items, map[string]any{"@id": base + p.flat() + ".json", "catalogEntry": e, "packageContent": n.contentURL(p)})
	}
	if len(items) == 0 {
		return nil
	}
	size := n.pageSize
	if size == 0 {
		size = len(items)
	}
	var pages []map[string]any
	for i := 0; i < len(items); i += size {
		part := items[i:min(i+size, len(items))]
		version := func(item map[string]any) any { return item["catalogEntry"].(map[string]any)["version"] }
		page := map[string]any{"@id": fmt.Sprintf("%spage/%d.json", base, len(pages)), "count": len(part),
			"lower": version(part[0]), "upper": version(part[len(part)-1]), "items": part}
		if len(segs) == 3 && segs[1] == "page" && segs[2] == fmt.Sprintf("%d.json", len(pages)) {
			return page
		}
		if n.pageSize > 0 {
			page = map[string]any{"@id": page["@id"], "count": page["count"], "lower": page["lower"], "upper": page["upper"]}
		}
		pages = append(pages, page)
	}
	if len(segs) != 2 || segs[1] != "index.json" {
		return nil
	}
	return map[string]any{"count": len(pages), "items": pages}
}
