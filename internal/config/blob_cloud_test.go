package config

import (
	"slices"
	"strings"
	"testing"
)

func validAzure() *AzureBlob {
	return &AzureBlob{Account: "stowblobs", Container: "stowhouse-blobs", Credentials: AzureWorkloadIdentity, AccountKeyEnv: "AZURE_STORAGE_KEY"} //nolint:gosec // A variable name.
}

func validGCS() *GCSBlob {
	return &GCSBlob{Bucket: "stowhouse_blobs.example.com", Credentials: GCSMetadataServer}
}

func TestCloudBlobValidation(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	azure := func(f func(*AzureBlob)) Blob {
		a := validAzure()
		f(a)
		return Blob{Type: BlobAzure, Azure: a}
	}
	gcs := func(f func(*GCSBlob)) Blob {
		g := validGCS()
		f(g)
		return Blob{Type: BlobGCS, GCS: g}
	}
	for _, tt := range []struct {
		name string
		blob Blob
		want []string // Keys under storage.blob.
	}{
		{"azure ok", azure(func(*AzureBlob) {}), nil},
		{"azure workload identity settings", azure(func(a *AzureBlob) {
			a.Cloud, a.TenantID, a.ClientID, a.TokenFile, a.TempDir, a.Prefix = AzureCloudChina, uuid, uuid, "/var/run/token", "/tmp/x", "prod/eu/"
		}), nil},
		{"azure managed identity settings", azure(func(a *AzureBlob) {
			a.Credentials, a.ClientID, a.MetadataEndpoint = AzureManagedIdentity, uuid, "http://169.254.169.254"
		}), nil},
		{"azure emulator", azure(func(a *AzureBlob) {
			a.Credentials, a.Endpoint, a.PathStyle = AzureSharedKey, "http://azurite.dev:10000", true
		}), nil},
		{"azure token to a loopback endpoint", azure(func(a *AzureBlob) { a.Endpoint = "http://127.0.0.1:10000" }), nil},
		{"azure without a block", Blob{Type: BlobAzure}, []string{"azure"}},
		{"azure block of another type", Blob{Type: BlobGCS, GCS: validGCS(), Azure: validAzure()}, []string{"azure"}},
		{"azure nothing set", Blob{Type: BlobAzure, Azure: &AzureBlob{}}, []string{"azure.account", "azure.container", "azure.account_key_env", "azure.credentials"}},
		{"azure names", azure(func(a *AzureBlob) { a.Account, a.Container = "My-Account", "a--b" }), []string{"azure.account", "azure.container"}},
		{"azure public container", azure(func(a *AzureBlob) { a.Container = "$web" }), []string{"azure.container"}},
		{"azure cloud", azure(func(a *AzureBlob) { a.Cloud = "germany" }), []string{"azure.cloud"}},
		{"azure credentials", azure(func(a *AzureBlob) { a.Credentials = "default" }), []string{"azure.credentials"}},
		{"azure token over http", azure(func(a *AzureBlob) { a.Endpoint = "http://blobs.example.com" }), []string{"azure.endpoint"}},
		{"azure endpoint path", azure(func(a *AzureBlob) { a.Endpoint = "https://blobs.example.com/acct" }), []string{"azure.endpoint"}},
		{"azure settings of another source", azure(func(a *AzureBlob) {
			a.Credentials, a.TenantID, a.ClientID, a.TokenFile, a.MetadataEndpoint = AzureSharedKey, uuid, uuid, "/t", "http://169.254.169.254"
		}), []string{"azure.tenant_id", "azure.client_id", "azure.token_file", "azure.metadata_endpoint"}},
		{"azure bad values", azure(func(a *AzureBlob) {
			a.TenantID, a.ClientID, a.TokenFile, a.TempDir, a.Prefix = "contoso", "app", "t", "tmp", "/p"
		}), []string{"azure.prefix", "azure.temp_dir", "azure.tenant_id", "azure.client_id", "azure.token_file"}},
		{"azure metadata elsewhere", azure(func(a *AzureBlob) {
			a.Credentials, a.MetadataEndpoint = AzureManagedIdentity, "http://metadata.example.com"
		}), []string{"azure.metadata_endpoint"}},
		{"azure dot segment", azure(func(a *AzureBlob) { a.Prefix = "a/../b/" }), []string{"azure.prefix"}},

		{"gcs ok", gcs(func(*GCSBlob) {}), nil},
		{"gcs key file", gcs(func(g *GCSBlob) { g.Credentials, g.KeyFile = GCSServiceAccountKey, "/etc/gcs/key.json" }), nil},
		{"gcs endpoint", gcs(func(g *GCSBlob) { g.Endpoint = "https://storage-psc.p.googleapis.com" }), nil},
		{"gcs without a block", Blob{Type: BlobGCS}, []string{"gcs"}},
		{"gcs block with fs", Blob{Type: BlobFS, FS: &FSBlob{Path: "/b"}, GCS: validGCS()}, []string{"gcs"}},
		{"gcs nothing set", Blob{Type: BlobGCS, GCS: &GCSBlob{}}, []string{"gcs.bucket", "gcs.credentials"}},
		{"gcs bucket", gcs(func(g *GCSBlob) { g.Bucket = "Bucket/x" }), []string{"gcs.bucket"}},
		{"gcs token over http", gcs(func(g *GCSBlob) { g.Endpoint = "http://localhost:4443" }), []string{"gcs.endpoint"}},
		{"gcs key with the metadata server", gcs(func(g *GCSBlob) { g.KeyFile = "/k" }), []string{"gcs.key_file"}},
		{"gcs metadata with a key", gcs(func(g *GCSBlob) {
			g.Credentials, g.MetadataEndpoint = GCSServiceAccountKey, "http://169.254.169.254"
		}), []string{"gcs.metadata_endpoint"}},
		{"gcs bad values", gcs(func(g *GCSBlob) { g.KeyFile, g.TempDir, g.Prefix = "k", "t", "a b" }),
			[]string{"gcs.prefix", "gcs.temp_dir", "gcs.key_file", "gcs.key_file"}},
		{"gcs metadata elsewhere", gcs(func(g *GCSBlob) { g.MetadataEndpoint = "http://10.0.0.1" }), []string{"gcs.metadata_endpoint"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var v validator
			s := Storage{Blob: tt.blob, Metadata: Metadata{Type: MetadataPostgres, Postgres: &PostgresMetadata{
				DSNEnv: "DSN", MaxConns: 2, ConnMaxLifetime: 1, Schema: "public"}}}
			v.storage(&s)
			var got []string
			for _, e := range v.errs {
				key, _, _ := strings.Cut(strings.TrimPrefix(e.Error(), "config: "), ": ")
				got = append(got, strings.TrimPrefix(key, "storage.blob."))
			}
			slices.Sort(got)
			slices.Sort(tt.want)
			if !slices.Equal(got, tt.want) {
				t.Errorf("errors at %q, want %q: %v", got, tt.want, v.errs)
			}
		})
	}
}

func TestCloudBlobDefaults(t *testing.T) {
	const head = "version: 1\nfile_definitions_enabled: true\nauth: {anonymous_read: true}\nosv: {enabled: false}\n" +
		"repositories: [{name: r, format: generic, type: hosted}]\nstorage:\n  blob: "
	cfg, err := Parse(strings.NewReader(head + "{type: azure, azure: {account: stowblobs, container: blobs, credentials: shared-key}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Storage.Blob.Azure
	if a.Cloud != AzureCloudPublic || a.AccountKeyEnv != "AZURE_STORAGE_KEY" {
		t.Errorf("defaults = %+v", a)
	}
	for cloud, want := range map[string][2]string{
		"":                     {"https://stowblobs.blob.core.windows.net", "https://login.microsoftonline.com"},
		AzureCloudUSGovernment: {"https://stowblobs.blob.core.usgovcloudapi.net", "https://login.microsoftonline.us"},
		AzureCloudChina:        {"https://stowblobs.blob.core.chinacloudapi.cn", "https://login.chinacloudapi.cn"},
	} {
		a := AzureBlob{Account: "stowblobs", Cloud: cloud}
		if got := [2]string{a.EndpointURL(), a.Authority()}; got != want {
			t.Errorf("cloud %q: %q, want %q", cloud, got, want)
		}
	}
	if a := (&AzureBlob{Account: "a", Endpoint: "https://blobs.example.com"}); a.EndpointURL() != "https://blobs.example.com" {
		t.Errorf("EndpointURL = %q", a.EndpointURL())
	}
	if _, err := Parse(strings.NewReader(head + "{type: gcs, gcs: {bucket: blobs}}\n")); err == nil || !strings.Contains(err.Error(), "storage.blob.gcs.credentials") {
		t.Errorf("gcs without credentials: %v", err)
	}
}
