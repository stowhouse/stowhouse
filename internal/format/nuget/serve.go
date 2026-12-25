package nuget

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
)

// serveDocument answers body, a document stowhouse generated for r, with
// an ETag of its bytes and gzipped for a client that takes it, as NuGet
// clients do. baseURL and trusted are the server's: without a fixed base
// URL the document depends on the request's host.
func serveDocument(w http.ResponseWriter, r *http.Request, baseURL string, trusted []netip.Prefix, contentType string, body []byte) {
	sum := sha256.Sum256(body)
	tag := hex.EncodeToString(sum[:16])
	gz := acceptsGzip(r.Header.Values("Accept-Encoding"))
	hdr := w.Header()
	format.SetMetadataCaching(hdr, baseURL, trusted)
	hdr.Set("Cache-Control", "no-cache")
	if baseURL != "" {
		hdr.Set("Vary", "Accept-Encoding")
	}
	hdr.Set("X-Content-Type-Options", "nosniff")
	// Two representations of one document have two strong validators.
	etag := `"` + tag + `"`
	if gz {
		etag = `"` + tag + `-gzip"`
	}
	hdr.Set("ETag", etag)
	if inm := r.Header.Get("If-None-Match"); hosted.ETagMatches(inm, `"`+tag+`"`) || hosted.ETagMatches(inm, `"`+tag+`-gzip"`) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", contentType)
	if gz {
		hdr.Set("Content-Encoding", "gzip")
		body = hosted.Gzip(body)
	}
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// acceptsGzip reports whether an Accept-Encoding names gzip, and does not
// refuse it with q=0.
func acceptsGzip(values []string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			enc, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
				continue
			}
			q, isQ := strings.CutPrefix(strings.ReplaceAll(params, " ", ""), "q=")
			f, err := strconv.ParseFloat(q, 64)
			return !isQ || err == nil && f > 0
		}
	}
	return false
}

type serviceIndex struct {
	Version   string            `json:"version"`
	Resources []serviceResource `json:"resources"`
}

type serviceResource struct {
	URL     string `json:"@id"`
	Type    string `json:"@type"`
	Comment string `json:"comment,omitempty"`
}

// The resource types stowhouse advertises. Clients look for the newest
// they know, so each lists what its document answers. There is one
// registration hive: its gzip is negotiated, and it has SemVer 2 versions
// under the types of clients that predate them too, so that no version is
// missing from what they show.
var (
	registrationTypes = []string{"RegistrationsBaseUrl", "RegistrationsBaseUrl/3.0.0-beta", "RegistrationsBaseUrl/3.0.0-rc",
		"RegistrationsBaseUrl/3.4.0", "RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl/Versioned"}
	searchTypes = []string{"SearchQueryService", "SearchQueryService/3.0.0-beta", "SearchQueryService/3.0.0-rc", "SearchQueryService/3.5.0"}
)

const (
	flatType            = "PackageBaseAddress/3.0.0"
	publishType         = "PackagePublish/2.0.0"
	symbolPublishType   = "SymbolPackagePublish/4.9.0"
	vulnerabilitiesType = "VulnerabilityInfo/6.7.0"
)

// renderService writes the service index of the repository at base, which
// ends in '/'. push and vulnerabilities say whether it takes packages and
// has vulnerability data.
func renderService(base string, push, vulnerabilities bool) ([]byte, error) {
	idx := serviceIndex{Version: "3.0.0"}
	idx.Resources = append(idx.Resources, serviceResource{URL: base + flatDir, Type: flatType, Comment: "Packages and their versions."})
	for _, t := range registrationTypes {
		idx.Resources = append(idx.Resources, serviceResource{URL: base + registrationDir, Type: t, Comment: "Package metadata, SemVer 2 versions included."})
	}
	for _, t := range searchTypes {
		idx.Resources = append(idx.Resources, serviceResource{URL: base + searchPath, Type: t, Comment: "Search of the packages in this repository."})
	}
	if push {
		idx.Resources = append(idx.Resources, serviceResource{URL: base + publishPath, Type: publishType, Comment: "Push, unlist and relist."})
		idx.Resources = append(idx.Resources, serviceResource{URL: base + symbolPublishPath, Type: symbolPublishType, Comment: "Push of symbol packages (.snupkg)."})
	}
	if vulnerabilities {
		idx.Resources = append(idx.Resources, serviceResource{URL: base + vulnerabilitiesDir + "index.json", Type: vulnerabilitiesType, Comment: "The upstream's known vulnerabilities, for NuGetAudit."})
	}
	return json.Marshal(idx)
}

// vulnerabilityPage is an entry of the vulnerability index.
type vulnerabilityPage struct {
	Name    string `json:"@name"`
	URL     string `json:"@id"`
	Updated string `json:"@updated"`
	Comment string `json:"comment,omitempty"`
}

// maxVulnerabilityPages bounds the vulnerability index; nuget.org has two.
const maxVulnerabilityPages = 64

// parseVulnerabilityIndex reads a vulnerability index, leaving out pages
// whose name is no path segment.
func parseVulnerabilityIndex(b []byte) ([]vulnerabilityPage, error) {
	var pages []vulnerabilityPage
	if err := decode(strings.NewReader(string(b)), &pages); err != nil {
		return nil, err
	}
	kept := pages[:0]
	for _, p := range pages {
		if validID(p.Name) && p.URL != "" && len(kept) < maxVulnerabilityPages {
			kept = append(kept, p)
		}
	}
	return kept, nil
}
