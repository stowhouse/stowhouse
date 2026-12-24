package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Downloads answered with a redirect to a signed URL of the blob store (ADR
// 0126).

// Defaults and bounds of BlobSignedURLs.
const (
	DefaultSignedURLLifetime = 5 * time.Minute
	MinSignedURLLifetime     = time.Minute
	MaxSignedURLLifetime     = time.Hour
	DefaultSignedURLMinSize  = 1 << 20
)

// BlobSignedURLs lets stowhouse sign URLs with which a client reads one blob
// from the store itself. Alone it changes nothing: a repository asks for it
// with OCISettings.RedirectDownloads.
type BlobSignedURLs struct {
	// Endpoint is the absolute URL, with no path, at which clients reach the
	// store. The signature covers its host, so it cannot be changed on the
	// way, and it is often not the endpoint stowhouse itself uses. It must
	// be https, except on a loopback address: a signed URL is a credential.
	// Not a private IP address, to which some clients follow no redirect.
	// Required.
	Endpoint string `yaml:"endpoint"`
	// Lifetime is how long a URL may be used to start a download.
	Lifetime Duration `yaml:"lifetime"`
	// MinSize is the size in bytes of the smallest blob worth a second
	// request; smaller ones are served by stowhouse. Zero means the default.
	MinSize int64 `yaml:"min_size"`
}

func (s *BlobSignedURLs) applyDefaults() {
	if s.Lifetime == 0 {
		s.Lifetime = Duration(DefaultSignedURLLifetime)
	}
	if s.MinSize == 0 {
		s.MinSize = DefaultSignedURLMinSize
	}
}

// signedHost returns the host name of b's signed URLs, "" when it has none
// or the block is not valid.
func (b *Blob) signedHost() string {
	if b.SignedURLs == nil {
		return ""
	}
	u, err := url.Parse(b.SignedURLs.Endpoint)
	if err != nil || u.Host == "" {
		return ""
	}
	if b.Type == BlobS3 && b.S3 != nil && !b.S3.PathStyle {
		return b.S3.Bucket + "." + u.Hostname()
	}
	return u.Hostname()
}

// KeepsCredentials reports whether an HTTP client that is redirected from
// host from to host to may take its Authorization header along: to is the
// same host or below it. That is what Go's net/http does, and so most clients
// of a registry. The port does not matter to it.
func KeepsCredentials(from, to string) bool {
	from, to = strings.ToLower(strings.TrimSuffix(from, ".")), strings.ToLower(strings.TrimSuffix(to, "."))
	return from != "" && (to == from || strings.HasSuffix(to, "."+from))
}

// privateAddress reports whether the host of the URL s is a private or
// link-local IP address.
func privateAddress(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && (ip.Unmap().IsPrivate() || ip.Unmap().IsLinkLocalUnicast())
}

// signedURLs checks the signed_urls block of the store block b at path p.
func (v *validator) signedURLs(p string, b *Blob, baseURL string) {
	s := b.SignedURLs
	if s == nil {
		return
	}
	switch {
	case b.Type == BlobFS:
		v.add(p, "a store of type %s has no URLs: clients can read only an object store (%s, %s or %s) themselves", BlobFS, BlobS3, BlobAzure, BlobGCS)
		return
	case b.Type == BlobGCS && b.GCS != nil && b.GCS.Credentials == GCSMetadataServer:
		v.add(p, "needs storage credentials that can sign: with credentials: %s there is no key. Only %s works", GCSMetadataServer, GCSServiceAccountKey)
	}
	if s.Endpoint == "" {
		v.add(p+".endpoint", "required: the address at which clients reach the store, for example https://s3.eu-west-1.amazonaws.com")
	} else if msg := checkURL(s.Endpoint, false); msg != "" {
		v.add(p+".endpoint", "%s", msg)
	} else if !httpsOrLoopback(s.Endpoint) {
		v.add(p+".endpoint", "%q must be https: whoever sees a signed URL can read the blob", s.Endpoint)
	} else if privateAddress(s.Endpoint) {
		v.add(p+".endpoint", "%q must be a host name: crane, cosign and others refuse a redirect to a private IP address", s.Endpoint)
	} else if u, err := url.Parse(baseURL); err == nil && KeepsCredentials(u.Hostname(), b.signedHost()) {
		v.add(p+".endpoint", "%s must not be the host of server.base_url (%s) or a name below it: clients would send their stowhouse token along with the redirect", b.signedHost(), u.Hostname())
	}
	if l := s.Lifetime.Std(); l < MinSignedURLLifetime || l > MaxSignedURLLifetime {
		v.add(p+".lifetime", "must be from %s to %s, got %s", MinSignedURLLifetime, MaxSignedURLLifetime, l)
	}
	if s.MinSize < 0 {
		v.add(p+".min_size", "must not be negative")
	}
}

// redirects checks the repositories that ask for redirects.
func (v *validator) redirects(c *Config) {
	can := false
	for _, b := range c.Storage.Blobs() {
		can = can || b.SignedURLs != nil
	}
	for i := range c.Repositories {
		r := &c.Repositories[i]
		if r.OCI == nil || !r.OCI.RedirectDownloads || r.Format != FormatOCI {
			continue
		}
		p := fmt.Sprintf("repositories[%d].oci.redirect_downloads", i)
		switch {
		case r.Type == TypeGroup:
			v.add(p, "not on a group: a download through it does what the member that has the file is set to do")
		case !can:
			v.add(p, "needs %s.signed_urls, which says where clients reach the blob store", BlobSetting)
		}
	}
}
