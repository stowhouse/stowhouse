package cloudauth

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudtoken"
	"github.com/stowhouse/stowhouse/internal/config"
)

// googleSource asks the metadata server for an access token of the
// attached service account, which is the password.
type googleSource struct{ token *cloudtoken.GoogleMetadata }

func newGoogle(o Options, c *config.GoogleArtifactRegistryCredentials) (*googleSource, error) {
	if _, err := config.ParseGoogleRegistryURL(o.URL); err != nil {
		return nil, err
	}
	return &googleSource{cloudtoken.NewGoogleMetadata(c.MetadataEndpoint, o.Now)}, nil
}

func (s *googleSource) registry() string { return "google" }

func (s *googleSource) fetch(ctx context.Context) (Credential, time.Time, error) {
	tok, expires, err := s.token.Fetch(ctx)
	if err != nil {
		return Credential{}, time.Time{}, err
	}
	// The username Google documents for an access token as a password.
	return Credential{Username: "oauth2accesstoken", Password: tok}, expires, nil
}
