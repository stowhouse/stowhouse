package config

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Upstream authentication for the registries of cloud providers (ADR
// 0079). Their credentials are short-lived and come from the identity the
// server runs with, so a block of UpstreamCredentials names where that
// identity comes from instead of an environment variable. The identity is
// the server's own: it is used for a registry whose host matches the
// provider's exact pattern and nothing else, and never for a runtime
// repository.

// AWSECRCredentials authenticate to Amazon ECR private registries with the
// token of GetAuthorizationToken, called with the AWS credentials Source
// names. The sources and their settings are those of S3Blob.
type AWSECRCredentials struct {
	// Source is S3CredentialsEnv, S3CredentialsWebIdentity,
	// S3CredentialsPodIdentity or S3CredentialsInstanceMetadata. Required:
	// there is no chain.
	Source string `yaml:"source"`
	// WebIdentity, PodIdentity and InstanceMetadata tune the source of
	// that name.
	WebIdentity      S3WebIdentity      `yaml:"web_identity,omitempty"`
	PodIdentity      S3PodIdentity      `yaml:"pod_identity,omitempty"`
	InstanceMetadata S3InstanceMetadata `yaml:"instance_metadata,omitempty"`
	// AccessKeyIDEnv, SecretAccessKeyEnv and SessionTokenEnv name the
	// environment variables of the env source (KeyEnvs has the defaults).
	AccessKeyIDEnv     string `yaml:"access_key_id_env,omitempty"`
	SecretAccessKeyEnv string `yaml:"secret_access_key_env,omitempty"`
	SessionTokenEnv    string `yaml:"session_token_env,omitempty"`
}

// KeyEnvs returns the environment variables of the env source: the access
// key ID, the secret access key and the optional session token. They
// default to the names S3Blob's default to.
func (a *AWSECRCredentials) KeyEnvs() (id, secret, session string) {
	return cmp.Or(a.AccessKeyIDEnv, "AWS_ACCESS_KEY_ID"), cmp.Or(a.SecretAccessKeyEnv, "AWS_SECRET_ACCESS_KEY"),
		cmp.Or(a.SessionTokenEnv, "AWS_SESSION_TOKEN")
}

// GoogleArtifactRegistryCredentials authenticate to Google Artifact
// Registry (and gcr.io) with the access token of the attached service
// account, which the metadata server hands out on Compute Engine and Cloud
// Run and, with Workload Identity Federation for GKE, on GKE.
type GoogleArtifactRegistryCredentials struct {
	// MetadataEndpoint is the metadata server's http URL on a link-local
	// address, with no path. Empty means http://169.254.169.254.
	MetadataEndpoint string `yaml:"metadata_endpoint,omitempty"`
}

// Sources of AzureACRCredentials.
const (
	AzureWorkloadIdentity = "workload-identity"
	AzureManagedIdentity  = "managed-identity"
)

// AzureACRCredentials authenticate to Azure Container Registry with a
// refresh token of the registry, for which a Microsoft Entra token of the
// identity Source names is exchanged.
type AzureACRCredentials struct {
	// Source is AzureWorkloadIdentity (AKS workload identity: a projected
	// service account token exchanged at Microsoft Entra) or
	// AzureManagedIdentity (the instance metadata service). Required.
	Source string `yaml:"source"`
	// TenantID and ClientID are the Entra tenant and the client ID of the
	// application or user-assigned identity. For workload-identity empty
	// means $AZURE_TENANT_ID and $AZURE_CLIENT_ID; for managed-identity
	// an empty ClientID means the system-assigned identity, or the only
	// user-assigned one, and TenantID is not used.
	TenantID string `yaml:"tenant_id,omitempty"`
	ClientID string `yaml:"client_id,omitempty"`
	// TokenFile is the absolute path of the projected service account
	// token of workload-identity. Empty means
	// $AZURE_FEDERATED_TOKEN_FILE.
	TokenFile string `yaml:"token_file,omitempty"`
	// MetadataEndpoint is the instance metadata service's http URL on a
	// link-local address, with no path, for managed-identity. Empty means
	// http://169.254.169.254.
	MetadataEndpoint string `yaml:"metadata_endpoint,omitempty"`
}

// Cloud reports whether c takes its credentials from a cloud identity
// rather than from environment variables holding them.
func (c *UpstreamCredentials) Cloud() bool {
	return c != nil && (c.AWSECR != nil || c.GoogleArtifactRegistry != nil || c.AzureACR != nil)
}

func (c *UpstreamCredentials) clone() *UpstreamCredentials {
	if c == nil {
		return nil
	}
	out := *c
	if c.AWSECR != nil {
		a := *c.AWSECR
		out.AWSECR = &a
	}
	if c.GoogleArtifactRegistry != nil {
		g := *c.GoogleArtifactRegistry
		out.GoogleArtifactRegistry = &g
	}
	if c.AzureACR != nil {
		a := *c.AzureACR
		out.AzureACR = &a
	}
	return &out
}

var (
	ecrHostRE = regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr(-fips)?\.([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2})\.amazonaws\.com(\.cn)?$`)
	garHostRE = regexp.MustCompile(`^(?:(?:(?:us|eu|asia|marketplace)\.)?gcr\.io|[a-z]+(?:-[a-z]+[0-9]+)?-docker\.pkg\.dev|docker\.[a-z]+-[a-z]+[0-9]+\.rep\.pkg\.dev)$`)
	acrHostRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)?(?:\.[a-z0-9]+\.geo)?\.azurecr\.(io|cn|us)$`)
	uuidRE    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
)

// ECRRegistry is what the host of an Amazon ECR private registry says.
type ECRRegistry struct {
	Host, Region string
	// FIPS is a FIPS endpoint; China a region of the AWS China partition.
	FIPS, China bool
}

// LayerHost is the S3 host the registry redirects image layers to: the
// layer bucket AWS names for the region.
func (r ECRRegistry) LayerHost() string {
	suffix := ".amazonaws.com"
	if r.China {
		suffix += ".cn"
	}
	return "prod-" + r.Region + "-starport-layer-bucket.s3." + r.Region + suffix
}

// ParseECRURL reads the upstream URL of an ECR private registry:
// https://<account>.dkr.ecr[-fips].<region>.amazonaws.com[.cn].
func ParseECRURL(rawURL string) (ECRRegistry, error) {
	host, err := registryHost(rawURL)
	if err != nil {
		return ECRRegistry{}, err
	}
	m := ecrHostRE.FindStringSubmatch(host)
	if m == nil || (m[3] != "") != strings.HasPrefix(m[2], "cn-") {
		return ECRRegistry{}, fmt.Errorf("host %q is not an Amazon ECR private registry (<account>.dkr.ecr.<region>.amazonaws.com)", host)
	}
	return ECRRegistry{Host: host, Region: m[2], FIPS: m[1] != "", China: m[3] != ""}, nil
}

// ParseGoogleRegistryURL reads the upstream URL of a Google Artifact
// Registry (https://<location>-docker.pkg.dev) or gcr.io registry and
// returns its host.
func ParseGoogleRegistryURL(rawURL string) (host string, err error) {
	if host, err = registryHost(rawURL); err != nil {
		return "", err
	}
	if !garHostRE.MatchString(host) {
		return "", fmt.Errorf("host %q is not a Google Artifact Registry (<location>-docker.pkg.dev) or gcr.io registry", host)
	}
	return host, nil
}

// ACRRegistry is what the host of an Azure container registry says.
type ACRRegistry struct {
	Host string
	// Authority is the base URL of the Microsoft Entra endpoint of the
	// registry's cloud, without a trailing slash.
	Authority string
}

// ParseACRURL reads the upstream URL of an Azure Container Registry:
// https://<name>.azurecr.io, or .cn and .us for Azure operated by 21Vianet
// and Azure Government.
func ParseACRURL(rawURL string) (ACRRegistry, error) {
	host, err := registryHost(rawURL)
	if err != nil {
		return ACRRegistry{}, err
	}
	m := acrHostRE.FindStringSubmatch(host)
	if m == nil {
		return ACRRegistry{}, fmt.Errorf("host %q is not an Azure Container Registry (<name>.azurecr.io)", host)
	}
	return ACRRegistry{Host: host, Authority: map[string]string{
		"io": "https://login.microsoftonline.com",
		"cn": "https://login.chinacloudapi.cn",
		"us": "https://login.microsoftonline.us",
	}[m[1]]}, nil
}

// registryHost returns the host of rawURL, which must be https on the
// default port with nothing but a host: a cloud credential goes to exactly
// the registry the host names.
func registryHost(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	switch {
	case err != nil || u.Host == "":
		return "", errors.New("not a URL with a host")
	case u.Scheme != "https":
		return "", errors.New("must be https")
	case u.Host != u.Hostname():
		return "", errors.New("must not name a port")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/":
		return "", errors.New("must hold only a scheme and a host")
	}
	return u.Host, nil
}

// cloudCredentials validates the cloud block of c, the credentials at
// path p of upstream u of a repository of format.
func (v *validator) cloudCredentials(p, format string, u *Upstream, c *UpstreamCredentials) {
	n := 0
	for _, set := range []bool{c.UsernameEnv != "" || c.PasswordEnv != "" || c.TokenEnv != "", c.Name != "",
		c.AWSECR != nil, c.GoogleArtifactRegistry != nil, c.AzureACR != nil} {
		if set {
			n++
		}
	}
	if n > 1 {
		v.add(p, "set one of username_env and password_env, token_env, name, aws_ecr, google_artifact_registry and azure_acr")
		return
	}
	if format != FormatOCI {
		v.add(p, "aws_ecr, google_artifact_registry and azure_acr are for %s repositories only", FormatOCI)
		return
	}
	if len(u.TokenRealmHosts) > 0 {
		v.add(p, "must not be combined with token_realm_hosts: the server's cloud identity is sent to its registry only, which is its own token realm")
	}
	endpoint := func(path, s string) {
		if s == "" {
			return
		}
		if msg := checkMetadataOrigin(s); msg != "" {
			v.add(path, "%s", msg)
		}
	}
	var hostErr error
	switch {
	case c.AWSECR != nil:
		a := c.AWSECR
		p += ".aws_ecr"
		_, hostErr = ParseECRURL(u.URL)
		v.awsSource(p+".", "source", a.Source, &a.WebIdentity, &a.PodIdentity, &a.InstanceMetadata)
		for _, f := range []struct{ name, env string }{
			{"access_key_id_env", a.AccessKeyIDEnv}, {"secret_access_key_env", a.SecretAccessKeyEnv}, {"session_token_env", a.SessionTokenEnv},
		} {
			switch {
			case f.env == "":
			case a.Source != S3CredentialsEnv:
				v.add(p+"."+f.name, "is only used with source: %s", S3CredentialsEnv)
			case !isEnvName(f.env):
				v.add(p+"."+f.name, "%q is not an environment variable name", f.env)
			}
		}
	case c.GoogleArtifactRegistry != nil:
		p += ".google_artifact_registry"
		_, hostErr = ParseGoogleRegistryURL(u.URL)
		endpoint(p+".metadata_endpoint", c.GoogleArtifactRegistry.MetadataEndpoint)
	default:
		p += ".azure_acr"
		_, hostErr = ParseACRURL(u.URL)
		v.azureACR(p, c.AzureACR)
		endpoint(p+".metadata_endpoint", c.AzureACR.MetadataEndpoint)
	}
	if hostErr != nil && checkURL(u.URL, true) == "" {
		v.add(p, "the server's cloud identity is sent only to its own provider's registry: url: %v", hostErr)
	}
}

func (v *validator) azureACR(p string, a *AzureACRCredentials) {
	v.azureIdentity(p+".", "source", a.Source, []string{AzureWorkloadIdentity, AzureManagedIdentity},
		a.TenantID, a.ClientID, a.TokenFile, a.MetadataEndpoint)
}

// azureIdentity checks source, the field of the block at prefix p that
// names an Azure identity or another of sources, and the settings of the
// identities. A setting of a source that is not selected is refused.
func (v *validator) azureIdentity(p, field, source string, sources []string, tenant, client, tokenFile, metadata string) {
	if !slices.Contains(sources, source) {
		quoted := make([]string, len(sources))
		for i, s := range sources {
			quoted[i] = strconv.Quote(s)
		}
		last := len(quoted) - 1
		v.add(p+field, "%q must be one of %s or %s", source, strings.Join(quoted[:last], ", "), quoted[last])
		return
	}
	only := func(name, val string, sources ...string) {
		if val != "" && !slices.Contains(sources, source) {
			v.add(p+name, "is only used with %s: %s", field, strings.Join(sources, " or "))
		}
	}
	only("tenant_id", tenant, AzureWorkloadIdentity)
	only("client_id", client, AzureWorkloadIdentity, AzureManagedIdentity)
	only("token_file", tokenFile, AzureWorkloadIdentity)
	only("metadata_endpoint", metadata, AzureManagedIdentity)
	if tenant != "" && !IsUUID(tenant) {
		v.add(p+"tenant_id", "%q is not a tenant ID (a UUID)", tenant)
	}
	if client != "" && !IsUUID(client) {
		v.add(p+"client_id", "%q is not a client ID (a UUID)", client)
	}
	v.absTokenFile(p+"token_file", tokenFile)
}

// IsUUID reports whether s is a UUID in its usual form, as Entra tenant
// and client IDs are.
func IsUUID(s string) bool { return uuidRE.MatchString(s) }

// runtimeCloudMsg is the error for a cloud identity on a runtime
// repository.
const runtimeCloudMsg = "only repositories in the configuration file may use the server's cloud identity (aws_ecr, google_artifact_registry, azure_acr): " +
	"with it, a runtime repository could serve every private image that identity may pull"
