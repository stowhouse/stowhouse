package cloudauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudtoken"
	"github.com/stowhouse/stowhouse/internal/config"
)

const (
	// acrAudience is the resource of the Entra tokens every cloud's
	// registries exchange.
	acrAudience = "https://containerregistry.azure.net"
	// acrUser is the username that goes with a refresh token as the
	// password.
	acrUser = "00000000-0000-0000-0000-000000000000"
)

// acrSource gets an Entra access token for the block's identity and
// exchanges it at the registry for a refresh token of the registry, which
// serves as a password there.
type acrSource struct {
	client *http.Client
	host   string
	entra  *cloudtoken.Azure
}

func newACR(o Options, c *config.AzureACRCredentials) (*acrSource, error) {
	reg, err := config.ParseACRURL(o.URL)
	if err != nil {
		return nil, err
	}
	entra, err := cloudtoken.NewAzure(cloudtoken.AzureOptions{
		Setting: "upstream.credentials.azure_acr", Source: c.Source,
		TenantID: c.TenantID, ClientID: c.ClientID, TokenFile: c.TokenFile, MetadataEndpoint: c.MetadataEndpoint,
		Authority: reg.Authority, Resource: acrAudience,
		Getenv: o.Getenv, Client: o.Client, Now: o.Now,
	})
	if err != nil {
		return nil, fmt.Errorf("azure_acr: %w", err)
	}
	return &acrSource{client: o.Client, host: reg.Host, entra: entra}, nil
}

func (s *acrSource) registry() string { return "acr" }

func (s *acrSource) fetch(ctx context.Context) (Credential, time.Time, error) {
	tok, _, err := s.entra.Fetch(ctx)
	if err != nil {
		return Credential{}, time.Time{}, err
	}
	form := url.Values{"grant_type": {"access_token"}, "service": {s.host}, "access_token": {tok}}
	if tenant := s.entra.TenantID(); tenant != "" {
		form.Set("tenant", tenant)
	}
	status, body, err := cloudtoken.Post(ctx, s.client, "https://"+s.host+"/oauth2/exchange", "application/x-www-form-urlencoded", form.Encode(), nil)
	switch {
	case err != nil:
		return Credential{}, time.Time{}, fmt.Errorf("registry token exchange: %w", err)
	case status != http.StatusOK:
		return Credential{}, time.Time{}, cloudtoken.StatusError("registry token exchange", status, "")
	}
	var out struct {
		RefreshToken string `json:"refresh_token"`
	}
	if json.Unmarshal(body, &out) != nil || !cloudtoken.Valid(out.RefreshToken) {
		return Credential{}, time.Time{}, errors.New("registry token exchange: the response holds no refresh token")
	}
	return Credential{Username: acrUser, Password: out.RefreshToken}, jwtExpiry(out.RefreshToken), nil
}

// jwtExpiry returns the exp claim of tok, or zero, meaning not known, when
// it has none. The token is the registry's own, so its signature is not
// checked: nothing is decided on it but when to ask for the next one.
func jwtExpiry(tok string) time.Time {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err != nil || json.Unmarshal(b, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}
