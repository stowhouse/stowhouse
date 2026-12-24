package cloudtoken

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/credcache"
)

// Environment variables the AKS workload identity webhook injects. They
// are the defaults of the matching settings. AZURE_AUTHORITY_HOST is not
// read: the authority follows from the cloud of what the token is for.
const (
	envAzureTenantID  = "AZURE_TENANT_ID"
	envAzureClientID  = "AZURE_CLIENT_ID"
	envAzureTokenFile = "AZURE_FEDERATED_TOKEN_FILE" //nolint:gosec // A variable name.
)

const imdsAPIVersion = "2018-02-01"

// AzureOptions describe the Entra token of an Azure identity.
type AzureOptions struct {
	// Setting is the configuration block the fields below come from, for
	// errors.
	Setting string
	// Source is config.AzureWorkloadIdentity or config.AzureManagedIdentity.
	Source string
	// TenantID, ClientID and TokenFile are the settings of those names. For
	// a workload identity an empty one is read from the environment; a
	// managed identity uses only ClientID, and only when it is set.
	TenantID, ClientID, TokenFile string
	// MetadataEndpoint is the instance metadata service of a managed
	// identity; empty means the usual address.
	MetadataEndpoint string
	// Authority is the base URL of the Entra endpoint of the cloud, without
	// a trailing slash.
	Authority string
	// Resource is what the token is for, such as https://storage.azure.com.
	Resource string
	Getenv   func(string) string
	// Client sends the requests to Authority. It must follow no redirect.
	Client *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Azure is the Source of an Azure identity's Entra tokens.
type Azure struct {
	o AzureOptions
	// managed is set for a managed identity.
	managed *metadata
}

// NewAzure checks o and returns its Source. It sends no request. Errors
// start with the source's name and name settings and variables.
func NewAzure(o AzureOptions) (*Azure, error) {
	o.Now = clockOr(o.Now)
	a := &Azure{o: o}
	switch o.Source {
	case config.AzureManagedIdentity:
		m := newMetadata(o.MetadataEndpoint)
		a.managed, a.o.TenantID, a.o.TokenFile = &m, "", ""
	case config.AzureWorkloadIdentity:
		for _, f := range []struct {
			val          *string
			setting, env string
			valid        func(string) bool
			want         string
		}{
			{&a.o.TenantID, "tenant_id", envAzureTenantID, config.IsUUID, "a UUID"},
			{&a.o.ClientID, "client_id", envAzureClientID, config.IsUUID, "a UUID"},
			{&a.o.TokenFile, "token_file", envAzureTokenFile, filepath.IsAbs, "an absolute path"},
		} {
			if *f.val = cmp.Or(*f.val, o.Getenv(f.env)); *f.val == "" {
				return nil, fmt.Errorf("%s: %s.%s is not set and environment variable %s is unset or empty", o.Source, o.Setting, f.setting, f.env)
			}
			if !f.valid(*f.val) {
				return nil, fmt.Errorf("%s: %s is not %s", o.Source, f.setting, f.want)
			}
		}
	default:
		return nil, fmt.Errorf("unknown source %q", o.Source)
	}
	return a, nil
}

// TenantID is the tenant of a workload identity, or "" for a managed one.
func (a *Azure) TenantID() string { return a.o.TenantID }

// CloseIdle releases idle connections to the metadata service.
func (a *Azure) CloseIdle() {
	if a.managed != nil {
		a.managed.client.CloseIdleConnections()
	}
}

// Fetch implements Source.
func (a *Azure) Fetch(ctx context.Context) (string, time.Time, error) {
	if a.managed != nil {
		return a.managedToken(ctx)
	}
	return a.workloadToken(ctx)
}

// workloadToken exchanges the projected service account token for an
// access token at the tenant's token endpoint.
func (a *Azure) workloadToken(ctx context.Context) (string, time.Time, error) {
	const what = "Microsoft Entra workload identity token"
	assertion, err := credcache.ReadTokenFile(a.o.TokenFile)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {a.o.ClientID},
		"scope":                 {a.o.Resource + "/.default"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}
	status, body, err := Post(ctx, a.o.Client, a.o.Authority+"/"+a.o.TenantID+"/oauth2/v2.0/token", "application/x-www-form-urlencoded", form.Encode(), nil)
	return a.parse(what, status, body, err)
}

// managedToken asks the instance metadata service for an access token of
// the managed identity.
func (a *Azure) managedToken(ctx context.Context) (string, time.Time, error) {
	q := url.Values{"api-version": {imdsAPIVersion}, "resource": {a.o.Resource}}
	if a.o.ClientID != "" {
		q.Set("client_id", a.o.ClientID)
	}
	status, body, err := a.managed.get(ctx, "/metadata/identity/oauth2/token?"+q.Encode(), "Metadata", "true")
	return a.parse("instance metadata managed identity token", status, body, err)
}

func (a *Azure) parse(what string, status int, body []byte, err error) (string, time.Time, error) {
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	if status != http.StatusOK {
		var e struct {
			Code   string `json:"error"`
			Number []int  `json:"error_codes"`
		}
		_ = json.Unmarshal(body, &e)
		err := StatusError(what, status, e.Code)
		if len(e.Number) > 0 {
			err = fmt.Errorf("%w (AADSTS%d)", err, e.Number[0])
		}
		return "", time.Time{}, err
	}
	tok, expires, err := parseAccessToken(body, a.o.Now())
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	return tok, expires, nil
}
