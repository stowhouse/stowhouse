package config

import (
	"strings"
	"testing"
)

const (
	ecrURL = "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com"
	garURL = "https://europe-west1-docker.pkg.dev"
	acrURL = "https://acme.azurecr.io"
	uuid   = "11111111-2222-3333-4444-555555555555"
)

func TestCloudRegistryURLs(t *testing.T) {
	kind := func(u string) string {
		var out []string
		if _, err := ParseECRURL(u); err == nil {
			out = append(out, "ecr")
		}
		if _, err := ParseGoogleRegistryURL(u); err == nil {
			out = append(out, "google")
		}
		if _, err := ParseACRURL(u); err == nil {
			out = append(out, "acr")
		}
		return strings.Join(out, ",")
	}
	for want, urls := range map[string][]string{
		"ecr": {ecrURL, ecrURL + "/", "https://123456789012.dkr.ecr-fips.us-gov-west-1.amazonaws.com", "https://123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn"},
		"google": {garURL, "https://us-docker.pkg.dev", "https://northamerica-northeast1-docker.pkg.dev", "https://docker.us-central1.rep.pkg.dev",
			"https://gcr.io", "https://eu.gcr.io"},
		"acr": {acrURL, "https://acme.azurecr.us", "https://acme.azurecr.cn", "https://acme-a1b2c3.azurecr.io", "https://acme.westeurope.geo.azurecr.io"},
		"": {
			// Another scheme, port, path, user info or spelling.
			"http://123456789012.dkr.ecr.eu-west-1.amazonaws.com", ecrURL + ":443", ecrURL + ":8443", ecrURL + "/v2/x", ecrURL + "?a=b", ecrURL + "#f",
			"https://u:p@123456789012.dkr.ecr.eu-west-1.amazonaws.com", "https://123456789012.DKR.ecr.eu-west-1.amazonaws.com", ecrURL + ".",
			garURL + ":444", "http://gcr.io", acrURL + "/acme", "http://acme.azurecr.io", "",
			// Hosts that only contain, start or end with a registry's.
			"https://123456789012.dkr.ecr.eu-west-1.amazonaws.com.evil.example", "https://evil.example/123456789012.dkr.ecr.eu-west-1.amazonaws.com",
			"https://x.123456789012.dkr.ecr.eu-west-1.amazonaws.com", "https://123456789012.dkr.ecr.eu-west-1.evil.amazonaws.com",
			"https://123456789012.dkr.ecr.eu-west-1.amazonaws.com%2eevil.example", "https://bucket.s3.eu-west-1.amazonaws.com",
			"https://12345.dkr.ecr.eu-west-1.amazonaws.com", "https://123456789012.dkr.ecr.cn-north-1.amazonaws.com", "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com.cn",
			"https://public.ecr.aws", "https://123456789012xdkr.ecr.eu-west-1.amazonaws.com",
			"https://docker.pkg.dev", "https://evil-docker.pkg.dev.example", "https://npm.pkg.dev", "https://europe-west1-npm.pkg.dev", "https://evil.gcr.io", "https://gcrxio",
			"https://azurecr.io", "https://acme.azurecr.io.evil.example", "https://acme.evil.azurecr.io", "https://acme.privatelink.azurecr.io", "https://acmeazurecr.io",
		},
	} {
		for _, u := range urls {
			if got := kind(u); got != want {
				t.Errorf("%q is %q, want %q", u, got, want)
			}
		}
	}
	r, _ := ParseECRURL("https://123456789012.dkr.ecr-fips.us-gov-west-1.amazonaws.com")
	if r.Region != "us-gov-west-1" || !r.FIPS || r.China {
		t.Errorf("ParseECRURL = %+v", r)
	}
	if a, _ := ParseACRURL("https://acme.azurecr.us"); a.Authority != "https://login.microsoftonline.us" || a.Host != "acme.azurecr.us" {
		t.Errorf("ParseACRURL = %+v", a)
	}
}

func cloudRepo(format, url, creds, extra string) string {
	return `version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: cloud
    format: ` + format + `
    type: proxy
    upstream:
      url: ` + url + `
      credentials: ` + creds + `
` + extra
}

func TestCloudCredentialsValidation(t *testing.T) {
	for name, tc := range map[string]struct{ format, url, creds, extra, want string }{
		"ecr env":           {"oci", ecrURL, `{aws_ecr: {source: env}}`, "", ""},
		"ecr env named":     {"oci", ecrURL, `{aws_ecr: {source: env, access_key_id_env: K, secret_access_key_env: S, session_token_env: T}}`, "", ""},
		"ecr web identity":  {"oci", ecrURL, `{aws_ecr: {source: web-identity, web_identity: {role_arn: "arn:aws:iam::1:role/r"}}}`, "", ""},
		"ecr pod identity":  {"oci", ecrURL, `{aws_ecr: {source: pod-identity}}`, "", ""},
		"ecr instance role": {"oci", ecrURL, `{aws_ecr: {source: instance-metadata, instance_metadata: {endpoint: "http://[fd00:ec2::254]"}}}`, "", ""},
		"google":            {"oci", garURL, `{google_artifact_registry: {}}`, "", ""},
		"google endpoint":   {"oci", garURL, `{google_artifact_registry: {metadata_endpoint: "http://169.254.169.254"}}`, "", ""},
		"acr workload":      {"oci", acrURL, `{azure_acr: {source: workload-identity, tenant_id: ` + uuid + `, client_id: ` + uuid + `, token_file: /var/run/t}}`, "", ""},
		"acr managed":       {"oci", acrURL, `{azure_acr: {source: managed-identity}}`, "", ""},

		"no source":          {"oci", ecrURL, `{aws_ecr: {}}`, "", `upstream.credentials.aws_ecr.source: "" must be one of`},
		"unknown source":     {"oci", acrURL, `{azure_acr: {source: env}}`, "", `azure_acr.source: "env" must be one of`},
		"unknown key":        {"oci", ecrURL, `{aws_ecr: {source: env, secret_access_key: x}}`, "", "secret_access_key"},
		"two blocks":         {"oci", ecrURL, `{aws_ecr: {source: env}, google_artifact_registry: {}}`, "", "set one of"},
		"with a name":        {"oci", ecrURL, `{aws_ecr: {source: env}, name: ecr}`, "", "set one of"},
		"with basic":         {"oci", ecrURL, `{aws_ecr: {source: env}, username_env: U, password_env: P}`, "", "set one of"},
		"with token":         {"oci", garURL, `{google_artifact_registry: {}, token_env: T}`, "", "set one of"},
		"another format":     {"npm", "https://europe-west1-npm.pkg.dev/p/r", `{google_artifact_registry: {}}`, "", "for oci repositories only"},
		"ecr elsewhere":      {"oci", "https://registry.example.com", `{aws_ecr: {source: env}}`, "", `"registry.example.com" is not an Amazon ECR private registry`},
		"ecr lookalike":      {"oci", ecrURL + ".evil.example", `{aws_ecr: {source: env}}`, "", "is not an Amazon ECR"},
		"google on ecr":      {"oci", ecrURL, `{google_artifact_registry: {}}`, "", "is not a Google Artifact Registry"},
		"acr on google":      {"oci", garURL, `{azure_acr: {source: managed-identity}}`, "", "is not an Azure Container Registry"},
		"loopback":           {"oci", "http://127.0.0.1:5000", `{google_artifact_registry: {}}`, "", "must be https"},
		"port":               {"oci", acrURL + ":8443", `{azure_acr: {source: managed-identity}}`, "", "must not name a port"},
		"realm host":         {"oci", garURL, `{google_artifact_registry: {}}`, "      token_realm_hosts: [auth.example.com]\n", "must not be combined with token_realm_hosts"},
		"metadata elsewhere": {"oci", garURL, `{google_artifact_registry: {metadata_endpoint: "http://10.0.0.1"}}`, "", "link-local"},
		"metadata by name":   {"oci", garURL, `{google_artifact_registry: {metadata_endpoint: "http://metadata.google.internal"}}`, "", "must name an IP address"},
		"metadata path":      {"oci", acrURL, `{azure_acr: {source: managed-identity, metadata_endpoint: "http://169.254.169.254/x"}}`, "", "must not have a path"},
		"unused block":       {"oci", ecrURL, `{aws_ecr: {source: env, web_identity: {role_arn: "arn:aws:iam::1:role/r"}}}`, "", "web_identity: is only used with source: web-identity"},
		"unused env":         {"oci", ecrURL, `{aws_ecr: {source: pod-identity, access_key_id_env: K}}`, "", "is only used with source: env"},
		"sts over http":      {"oci", ecrURL, `{aws_ecr: {source: web-identity, web_identity: {sts_endpoint: "http://sts.example"}}}`, "", "must be an https URL"},
		"tenant not a uuid":  {"oci", acrURL, `{azure_acr: {source: workload-identity, tenant_id: "../x"}}`, "", "is not a tenant ID"},
		"client not a uuid":  {"oci", acrURL, `{azure_acr: {source: managed-identity, client_id: "a&b"}}`, "", "is not a client ID"},
		"relative token":     {"oci", acrURL, `{azure_acr: {source: workload-identity, token_file: t}}`, "", "must be an absolute path"},
		"managed tenant":     {"oci", acrURL, `{azure_acr: {source: managed-identity, tenant_id: ` + uuid + `}}`, "", "is only used with source: workload-identity"},
		"empty block":        {"oci", garURL, `{google_artifact_registry: }`, "", "credentials: set username_env and password_env"},
		"key for runtime": {"oci", ecrURL, `{aws_ecr: {source: env}}`,
			"runtime_repositories: {enabled: true, credential_env: [AWS_SECRET_ACCESS_KEY]}\n", `holds the AWS secret access key of repository "cloud"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(cloudRepo(tc.format, tc.url, tc.creds, tc.extra)))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestCloudCredentialsRuntime: no runtime repository gets the server's
// cloud identity, whatever runtime_repositories.credential_env allows, and
// a copy of a repository shares no block with it.
func TestCloudCredentialsRuntime(t *testing.T) {
	cfg := mustParse(t, cloudRepo("oci", ecrURL, `{aws_ecr: {source: env, access_key_id_env: ID, secret_access_key_env: SECRET}}`,
		"runtime_repositories: {enabled: true, credential_env: [AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY]}\n"))
	for name, up := range map[string]Upstream{
		"ecr":    {URL: ecrURL, Credentials: &UpstreamCredentials{AWSECR: &AWSECRCredentials{Source: S3CredentialsEnv}}},
		"google": {URL: garURL, Credentials: &UpstreamCredentials{GoogleArtifactRegistry: &GoogleArtifactRegistryCredentials{}}},
		"acr":    {URL: acrURL, Credentials: &UpstreamCredentials{AzureACR: &AzureACRCredentials{Source: AzureManagedIdentity}}},
	} {
		_, err := cfg.MergeRuntimeRepository(Repository{Name: "rt", Format: FormatOCI, Type: TypeProxy, Upstream: up})
		if err == nil || !strings.Contains(err.Error(), "only repositories in the configuration file may use the server's cloud identity") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	r := cfg.Repositories[0]
	c := r.Clone()
	c.Upstream.Credentials.AWSECR.Source = "changed"
	if r.Upstream.Credentials.AWSECR.Source != S3CredentialsEnv {
		t.Error("Clone shares the aws_ecr block")
	}
}

// TestECRArtifactHostsDefault: layers come from the region's layer bucket,
// which only an omitted artifact_hosts of an aws_ecr upstream allows.
func TestECRArtifactHostsDefault(t *testing.T) {
	for _, tc := range []struct{ url, creds, extra, want string }{
		{ecrURL, `{aws_ecr: {source: env}}`, "", "prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com"},
		{"https://123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn", `{aws_ecr: {source: env}}`, "", "prod-cn-north-1-starport-layer-bucket.s3.cn-north-1.amazonaws.com.cn"},
		{ecrURL, `{aws_ecr: {source: env}}`, "      artifact_hosts: []\n", ""},
		{ecrURL, `{aws_ecr: {source: env}}`, "      artifact_hosts: [layers.example]\n", "layers.example"},
		{ecrURL, `{username_env: U, password_env: P}`, "", ""},
		{garURL, `{google_artifact_registry: {}}`, "", ""},
	} {
		cfg := mustParse(t, cloudRepo("oci", tc.url, tc.creds, tc.extra))
		if got := strings.Join(cfg.Repositories[0].Upstream.ArtifactHosts, ","); got != tc.want {
			t.Errorf("%s %s%s: artifact_hosts = %q, want %q", tc.url, tc.creds, tc.extra, got, tc.want)
		}
	}
}
