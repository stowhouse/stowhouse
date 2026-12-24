package config

import (
	"strings"
	"testing"
	"time"
)

const signedConfig = `version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
server: {base_url: "https://packages.example.com"}
storage:
  blob:
    type: s3
    s3: {region: eu-west-1, bucket: blobs}
    signed_urls: {endpoint: "https://s3.eu-west-1.amazonaws.com"}
repositories:
  - {name: images, format: oci, type: hosted, oci: {redirect_downloads: true}}
  - {name: hub, format: oci, type: proxy, upstream: {url: "https://registry-1.docker.io"}, oci: {redirect_downloads: true}}
`

func TestSignedURLsDefaults(t *testing.T) {
	cfg := mustParse(t, signedConfig)
	s := cfg.Storage.Blob.SignedURLs
	if s.Lifetime.Std() != 5*time.Minute || s.MinSize != 1<<20 {
		t.Errorf("defaults = %+v", s)
	}
	if got := cfg.Storage.Blob.signedHost(); got != "blobs.s3.eu-west-1.amazonaws.com" {
		t.Errorf("virtual-hosted: %s", got)
	}
	cfg.Storage.Blob.S3.PathStyle = true
	if got := cfg.Storage.Blob.signedHost(); got != "s3.eu-west-1.amazonaws.com" {
		t.Errorf("path style: %s", got)
	}
	if mustParse(t, minimal).Storage.Blob.SignedURLs != nil {
		t.Error("signed_urls is on by default")
	}
}

func TestSignedURLsValidation(t *testing.T) {
	azure := &AzureBlob{Endpoint: "https://stowblobs.blob.core.windows.net", Account: "stowblobs", Container: "blobs", Credentials: AzureWorkloadIdentity, AccountKeyEnv: "AZURE_KEY"}
	gcs := func(creds string) *Blob {
		g := &GCSBlob{Endpoint: "https://storage.googleapis.com", Bucket: "blobs", Credentials: creds}
		if creds == GCSServiceAccountKey {
			g.KeyFile = "/secrets/key.json"
		}
		return &Blob{Type: BlobGCS, GCS: g}
	}
	signed := func(b *Blob) *Blob {
		b.SignedURLs = &BlobSignedURLs{Endpoint: "https://store.example.net", Lifetime: Duration(time.Hour), MinSize: 1}
		return b
	}
	for _, tt := range []struct {
		name  string
		tweak func(*Config)
		want  string // A part of the error; empty when valid.
	}{
		{"valid", func(*Config) {}, ""},
		{"without a repository that uses it", func(c *Config) { c.Repositories[0].OCI, c.Repositories[1].OCI = nil, nil }, ""},
		{"azure", func(c *Config) { c.Storage.Blob = *signed(&Blob{Type: BlobAzure, Azure: azure}) }, ""},
		{"gcs with a key", func(c *Config) { c.Storage.Blob = *signed(gcs(GCSServiceAccountKey)) }, ""},
		{"gcs without a key", func(c *Config) { c.Storage.Blob = *signed(gcs(GCSMetadataServer)) }, "credentials that can sign"},
		{"fs", func(c *Config) { c.Storage.Blob = *signed(&Blob{Type: BlobFS, FS: &FSBlob{Path: "/data"}}) }, "a store of type fs has no URLs"},
		{"no endpoint", func(c *Config) { c.Storage.Blob.SignedURLs.Endpoint = "" }, "storage.blob.signed_urls.endpoint: required"},
		{"endpoint with a path", func(c *Config) { c.Storage.Blob.SignedURLs.Endpoint = "https://s3.example.net/x" }, "signed_urls.endpoint"},
		{"http", func(c *Config) { c.Storage.Blob.SignedURLs.Endpoint = "http://s3.example.net" }, "must be https"},
		{"http on loopback", func(c *Config) {
			c.Storage.Blob.S3.PathStyle, c.Storage.Blob.SignedURLs.Endpoint = true, "http://127.0.0.1:9000"
		}, ""},
		{"a private address", func(c *Config) {
			c.Storage.Blob.S3.PathStyle, c.Storage.Blob.SignedURLs.Endpoint = true, "https://10.0.0.7:9000"
		}, "must be a host name"},
		{"the registry's host", func(c *Config) {
			c.Storage.Blob.S3.PathStyle, c.Storage.Blob.SignedURLs.Endpoint = true, "https://packages.example.com:9000"
		}, "must not be the host of server.base_url"},
		{"below the registry's host", func(c *Config) { c.Storage.Blob.SignedURLs.Endpoint = "https://packages.example.com" }, "blobs.packages.example.com must not be"},
		{"beside the registry's host", func(c *Config) { c.Storage.Blob.SignedURLs.Endpoint = "https://s3.example.com" }, ""},
		{"lifetime too short", func(c *Config) { c.Storage.Blob.SignedURLs.Lifetime = Duration(59 * time.Second) }, "signed_urls.lifetime"},
		{"lifetime too long", func(c *Config) { c.Storage.Blob.SignedURLs.Lifetime = Duration(61 * time.Minute) }, "signed_urls.lifetime"},
		{"negative min_size", func(c *Config) { c.Storage.Blob.SignedURLs.MinSize = -1 }, "signed_urls.min_size"},
		{"no signed_urls", func(c *Config) { c.Storage.Blob.SignedURLs = nil }, "repositories[0].oci.redirect_downloads: needs storage.blob.signed_urls"},
		{"only the store moved to has them", func(c *Config) {
			c.Storage.BlobMove = &BlobMove{To: signed(&Blob{Type: BlobAzure, Azure: azure})}
			c.Storage.Blob.SignedURLs = nil
		}, ""},
		{"a move's store is checked", func(c *Config) {
			c.Storage.BlobMove = &BlobMove{From: signed(&Blob{Type: BlobFS, FS: &FSBlob{Path: "/data"}})}
		}, "storage.blob_move.from.signed_urls"},
		{"a group", func(c *Config) {
			c.Repositories = append(c.Repositories, Repository{Name: "all", Format: FormatOCI, Type: TypeGroup, Group: &Group{Members: []string{"images"}},
				OCI: &OCISettings{RedirectDownloads: true}})
		}, "redirect_downloads: not on a group"},
		{"another format", func(c *Config) {
			c.Repositories = append(c.Repositories, Repository{Name: "js", Format: FormatNPM, Type: TypeHosted, OCI: &OCISettings{RedirectDownloads: true}})
		}, "repositories[2].oci"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParse(t, signedConfig)
			tt.tweak(cfg)
			err := cfg.Validate()
			if tt.want == "" {
				if err != nil {
					t.Errorf("Validate = %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestKeepsCredentials(t *testing.T) {
	for _, tt := range []struct {
		from, to string
		want     bool
	}{
		{"a.example", "a.example", true},
		{"A.example", "b.a.Example.", true},
		{"a.example", "ba.example", false},
		{"b.a.example", "a.example", false},
		{"", "a.example", false},
	} {
		if got := KeepsCredentials(tt.from, tt.to); got != tt.want {
			t.Errorf("KeepsCredentials(%q, %q) = %t", tt.from, tt.to, got)
		}
	}
}
