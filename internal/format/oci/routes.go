package oci

import (
	"net/http"
	"net/url"
	"strings"
)

// Kind is what a request under an image name addresses.
type Kind int

// Route kinds.
const (
	// KindManifest is <name>/manifests/<reference>.
	KindManifest Kind = iota + 1
	// KindBlob is <name>/blobs/<digest>.
	KindBlob
	// KindTags is <name>/tags/list.
	KindTags
	// KindUploads is <name>/blobs/uploads/ and <name>/blobs/uploads/<id>.
	KindUploads
	// KindReferrers is <name>/referrers/<digest>.
	KindReferrers
)

// Route is a parsed request path below a repository's mount.
type Route struct {
	// Name is the image name (ValidName holds).
	Name string
	Kind Kind
	// Reference is the manifest reference (KindManifest), the digest
	// (KindBlob, KindReferrers) or the upload session id, "" for a new
	// session (KindUploads), as the client sent it: the handler parses
	// it.
	Reference string
}

// ParseRoute parses rest, the escaped request path after a repository's
// mount ("/v2/<repo>/"). The image name may itself contain "manifests",
// "blobs" or "tags" components, so the route is recognised from the end
// of the path, where a reference or digest never contains '/'. Each
// segment is unescaped on its own, so an encoded slash never splits one.
//
// It returns an *Error NAME_UNKNOWN (404) for a path that is no route and
// NAME_INVALID (400) for a route whose image name is not valid.
func ParseRoute(rest string) (Route, error) {
	segs := strings.Split(rest, "/")
	for i, s := range segs {
		u, err := url.PathUnescape(s)
		if err != nil || strings.Contains(u, "/") {
			return Route{}, errorf(http.StatusNotFound, CodeNameUnknown, "no such route")
		}
		segs[i] = u
	}
	n := len(segs)
	var rt Route
	var name []string
	switch {
	case n >= 4 && segs[n-3] == "blobs" && segs[n-2] == "uploads":
		rt, name = Route{Kind: KindUploads, Reference: segs[n-1]}, segs[:n-3]
	case n >= 3 && segs[n-2] == "blobs" && segs[n-1] == "uploads":
		rt, name = Route{Kind: KindUploads}, segs[:n-2]
	case n >= 3 && segs[n-2] == "tags" && segs[n-1] == "list":
		rt, name = Route{Kind: KindTags}, segs[:n-2]
	case n >= 3 && segs[n-2] == "manifests" && segs[n-1] != "":
		rt, name = Route{Kind: KindManifest, Reference: segs[n-1]}, segs[:n-2]
	case n >= 3 && segs[n-2] == "blobs" && segs[n-1] != "":
		rt, name = Route{Kind: KindBlob, Reference: segs[n-1]}, segs[:n-2]
	case n >= 3 && segs[n-2] == "referrers" && segs[n-1] != "":
		rt, name = Route{Kind: KindReferrers, Reference: segs[n-1]}, segs[:n-2]
	default:
		return Route{}, errorf(http.StatusNotFound, CodeNameUnknown, "no such route")
	}
	rt.Name = strings.Join(name, "/")
	if !ValidName(rt.Name) {
		return Route{}, errorf(http.StatusBadRequest, CodeNameInvalid, "invalid image name "+quote(rt.Name))
	}
	return rt, nil
}
