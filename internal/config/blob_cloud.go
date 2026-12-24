package config

import (
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The Azure Blob Storage and Google Cloud Storage blob stores (ADR 0082).

// Clouds of AzureBlob.
const (
	AzureCloudPublic       = "public"
	AzureCloudUSGovernment = "us-government"
	AzureCloudChina        = "china"
)

// AzureSharedKey is the source of AzureBlob credentials that signs with the
// storage account's key. The others are AzureWorkloadIdentity and
// AzureManagedIdentity.
const AzureSharedKey = "shared-key"

const defaultAzureAccountKeyEnv = "AZURE_STORAGE_KEY" //nolint:gosec // An environment variable name, not a credential.

// AzureBlob configures the Azure Blob Storage blob store.
type AzureBlob struct {
	// Account is the storage account's name. Required.
	Account string `yaml:"account"`
	// Container is the container's name. It must exist. Required.
	Container string `yaml:"container"`
	// Prefix, when set, is prepended to every blob name. It does not start
	// with '/'.
	Prefix string `yaml:"prefix"`
	// Cloud is the Azure cloud of the account: AzureCloudPublic (the
	// default), AzureCloudUSGovernment or AzureCloudChina. It decides the
	// default endpoint and where Entra tokens come from.
	Cloud string `yaml:"cloud"`
	// Endpoint is the absolute URL of the blob service, with no path, query
	// or user info, for a custom domain or an emulator. Empty means
	// https://<account>.blob.<suffix of the cloud>, which is also the name
	// of a private endpoint. It must be https, except on a loopback address
	// or with AzureSharedKey, whose key is never sent.
	Endpoint string `yaml:"endpoint"`
	// PathStyle addresses blobs as <endpoint>/<account>/<container>/<name>,
	// which emulators need.
	PathStyle bool `yaml:"path_style"`
	// Credentials names where the authorization comes from:
	// AzureWorkloadIdentity, AzureManagedIdentity or AzureSharedKey.
	// Required: there is no chain.
	Credentials string `yaml:"credentials"`
	// TenantID, ClientID, TokenFile and MetadataEndpoint are as in
	// AzureACRCredentials.
	TenantID         string `yaml:"tenant_id"`
	ClientID         string `yaml:"client_id"`
	TokenFile        string `yaml:"token_file"`
	MetadataEndpoint string `yaml:"metadata_endpoint"`
	// AccountKeyEnv names the environment variable holding the account key
	// of AzureSharedKey. Default "AZURE_STORAGE_KEY".
	AccountKeyEnv string `yaml:"account_key_env"`
	// TempDir is as in S3Blob.
	TempDir string `yaml:"temp_dir"`
}

// azureClouds are the blob endpoint suffix and the Entra authority of each
// cloud.
var azureClouds = map[string]struct{ suffix, authority string }{
	AzureCloudPublic:       {"blob.core.windows.net", "https://login.microsoftonline.com"},
	AzureCloudUSGovernment: {"blob.core.usgovcloudapi.net", "https://login.microsoftonline.us"},
	AzureCloudChina:        {"blob.core.chinacloudapi.cn", "https://login.chinacloudapi.cn"},
}

// EndpointURL returns Endpoint or the account's default one.
func (a *AzureBlob) EndpointURL() string {
	if a.Endpoint != "" {
		return a.Endpoint
	}
	return "https://" + a.Account + "." + azureClouds[a.cloud()].suffix
}

// Authority returns the base URL of the Microsoft Entra endpoint of the
// account's cloud, without a trailing slash.
func (a *AzureBlob) Authority() string { return azureClouds[a.cloud()].authority }

func (a *AzureBlob) cloud() string {
	if a.Cloud == "" {
		return AzureCloudPublic
	}
	return a.Cloud
}

// Sources of GCSBlob credentials.
const (
	GCSMetadataServer    = "metadata-server"
	GCSServiceAccountKey = "service-account-key"
)

// DefaultGCSEndpoint is the endpoint of Google Cloud Storage.
const DefaultGCSEndpoint = "https://storage.googleapis.com"

// GCSBlob configures the Google Cloud Storage blob store.
type GCSBlob struct {
	// Bucket is the bucket's name. It must exist. Required.
	Bucket string `yaml:"bucket"`
	// Prefix, when set, is prepended to every object name. It does not
	// start with '/'.
	Prefix string `yaml:"prefix"`
	// Endpoint is the absolute URL of the JSON API, with no path, query or
	// user info, for a Private Service Connect endpoint or an emulator.
	// Empty means DefaultGCSEndpoint. It must be https, except on a
	// loopback address.
	Endpoint string `yaml:"endpoint"`
	// Credentials names where the access token comes from:
	// GCSMetadataServer (the attached service account: GKE Workload
	// Identity, Compute Engine, Cloud Run) or GCSServiceAccountKey.
	// Required: there is no chain.
	Credentials string `yaml:"credentials"`
	// MetadataEndpoint is the metadata server's http URL on a link-local
	// address, with no path, for GCSMetadataServer. Empty means
	// http://169.254.169.254.
	MetadataEndpoint string `yaml:"metadata_endpoint"`
	// KeyFile is the absolute path of a service account's JSON key file,
	// for GCSServiceAccountKey. Empty means
	// $GOOGLE_APPLICATION_CREDENTIALS.
	KeyFile string `yaml:"key_file"`
	// TempDir is as in S3Blob.
	TempDir string `yaml:"temp_dir"`
}

func (b *Blob) applyDefaults() {
	if b.SignedURLs != nil {
		b.SignedURLs.applyDefaults()
	}
	if s3 := b.S3; s3 != nil {
		if s3.Credentials == "" {
			s3.Credentials = S3CredentialsEnv
		}
		if s3.AccessKeyIDEnv == "" {
			s3.AccessKeyIDEnv = "AWS_ACCESS_KEY_ID"
		}
		if s3.SecretAccessKeyEnv == "" {
			s3.SecretAccessKeyEnv = "AWS_SECRET_ACCESS_KEY"
		}
		if s3.SessionTokenEnv == "" {
			s3.SessionTokenEnv = "AWS_SESSION_TOKEN"
		}
	}
	if a := b.Azure; a != nil {
		a.Cloud = a.cloud()
		if a.AccountKeyEnv == "" {
			a.AccountKeyEnv = defaultAzureAccountKeyEnv
		}
	}
}

var (
	azureAccountRE = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	// azureContainerRE leaves the length to its user, and $web and $root
	// out: the first is served to the public.
	azureContainerRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	gcsBucketRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
)

// blobPrefix checks the prefix of a cloud store's object names.
func (v *validator) blobPrefix(path, s string) {
	switch {
	case strings.HasPrefix(s, "/"):
		v.add(path, "must not start with '/'")
	case s != "" && !isToken(s):
		v.add(path, "%q contains whitespace or control characters", s)
	case strings.Contains(s, `\`) || slices.ContainsFunc(strings.Split(s, "/"), func(seg string) bool { return seg == "." || seg == ".." }):
		v.add(path, `%q must not contain '\' or a "." or ".." segment`, s)
	}
}

// blobEndpoint checks the endpoint of a cloud store. bearer says that an
// access token is sent to it.
func (v *validator) blobEndpoint(path, s string, bearer bool) {
	if s == "" {
		return
	}
	if msg := checkURL(s, false); msg != "" {
		v.add(path, "%s", msg)
		return
	}
	if u, err := url.Parse(s); bearer && err == nil && u.Scheme != "https" {
		if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.IsLoopback() {
			v.add(path, "%q must be https: the requests carry an access token", s)
		}
	}
}

func (v *validator) absPath(path, s string) {
	if s != "" && !filepath.IsAbs(s) {
		v.add(path, "%q must be an absolute path", s)
	}
}

func (v *validator) azureBlob(p string, a *AzureBlob) {
	switch {
	case a.Account == "":
		v.add(p+"account", "required")
	case !azureAccountRE.MatchString(a.Account):
		v.add(p+"account", "%q must be 3 to 24 lowercase letters and digits", a.Account)
	}
	switch {
	case a.Container == "":
		v.add(p+"container", "required")
	case len(a.Container) < 3 || len(a.Container) > 63 || !azureContainerRE.MatchString(a.Container):
		v.add(p+"container", "%q must be 3 to 63 lowercase letters, digits and single '-', starting and ending with a letter or digit", a.Container)
	}
	v.blobPrefix(p+"prefix", a.Prefix)
	if _, ok := azureClouds[a.cloud()]; !ok {
		v.add(p+"cloud", "%q must be one of %q, %q or %q", a.Cloud, AzureCloudPublic, AzureCloudUSGovernment, AzureCloudChina)
	}
	v.blobEndpoint(p+"endpoint", a.Endpoint, a.Credentials != AzureSharedKey)
	if !isEnvName(a.AccountKeyEnv) {
		v.add(p+"account_key_env", "%q is not an environment variable name", a.AccountKeyEnv)
	}
	v.absPath(p+"temp_dir", a.TempDir)
	v.azureIdentity(p, "credentials", a.Credentials, []string{AzureWorkloadIdentity, AzureManagedIdentity, AzureSharedKey},
		a.TenantID, a.ClientID, a.TokenFile, a.MetadataEndpoint)
	if a.MetadataEndpoint != "" {
		if msg := checkMetadataOrigin(a.MetadataEndpoint); msg != "" {
			v.add(p+"metadata_endpoint", "%s", msg)
		}
	}
}

func (v *validator) gcsBlob(p string, g *GCSBlob) {
	switch {
	case g.Bucket == "":
		v.add(p+"bucket", "required")
	case !gcsBucketRE.MatchString(g.Bucket) || strings.Contains(g.Bucket, ".."):
		v.add(p+"bucket", "%q must be 3 to 222 lowercase letters, digits, '-', '_' and '.', starting and ending with a letter or digit", g.Bucket)
	}
	v.blobPrefix(p+"prefix", g.Prefix)
	v.blobEndpoint(p+"endpoint", g.Endpoint, true)
	v.absPath(p+"temp_dir", g.TempDir)
	v.absPath(p+"key_file", g.KeyFile)
	switch g.Credentials {
	case GCSMetadataServer:
		if g.KeyFile != "" {
			v.add(p+"key_file", "is only used with credentials: %s", GCSServiceAccountKey)
		}
		if g.MetadataEndpoint != "" {
			if msg := checkMetadataOrigin(g.MetadataEndpoint); msg != "" {
				v.add(p+"metadata_endpoint", "%s", msg)
			}
		}
	case GCSServiceAccountKey:
		if g.MetadataEndpoint != "" {
			v.add(p+"metadata_endpoint", "is only used with credentials: %s", GCSMetadataServer)
		}
	default:
		v.add(p+"credentials", "%q must be one of %q or %q", g.Credentials, GCSMetadataServer, GCSServiceAccountKey)
	}
}
