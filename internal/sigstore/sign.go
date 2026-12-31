package sigstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/sigstore/sigstore-go/pkg/sign"
	"google.golang.org/protobuf/encoding/protojson"
)

// Public-good instances of the services keyless signing talks to.
const (
	DefaultFulcioURL = "https://fulcio.sigstore.dev"
	DefaultRekorURL  = "https://rekor.sigstore.dev"
)

// SignOptions configure SignBlob.
type SignOptions struct {
	// IDToken is the OIDC identity token Fulcio certifies the signer's
	// identity from. It is sent to Fulcio and never logged or returned in
	// an error.
	IDToken string
	// FulcioURL and RekorURL default to the public-good instances.
	FulcioURL, RekorURL string
	// Timeout bounds each request to Fulcio and Rekor; zero is 30s.
	Timeout time.Duration
	// Transport replaces the default HTTP transport, in tests.
	Transport http.RoundTripper
}

// SignBlob signs data keylessly: it generates a key pair that lives for
// this call, has Fulcio certify it for the identity in opts.IDToken, signs
// the SHA-256 of data, has Rekor log the signature, and returns the
// sigstore bundle (version 0.3, JSON) holding the certificate, the message
// signature and the log entry with its inclusion proof. Verify checks it
// offline against a trusted root.
func SignBlob(ctx context.Context, data []byte, o SignOptions) ([]byte, error) {
	if o.IDToken == "" {
		return nil, errors.New("sigstore: keyless signing needs an OIDC identity token")
	}
	if o.FulcioURL == "" {
		o.FulcioURL = DefaultFulcioURL
	}
	if o.RekorURL == "" {
		o.RekorURL = DefaultRekorURL
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	kp, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		return nil, fmt.Errorf("sigstore: signing key: %w", err)
	}
	const retries = 2
	b, err := sign.Bundle(&sign.PlainData{DataReader: bytes.NewReader(data)}, kp, sign.BundleOptions{
		Context:                    ctx,
		CertificateProvider:        sign.NewFulcio(&sign.FulcioOptions{BaseURL: o.FulcioURL, Timeout: o.Timeout, Retries: retries, Transport: o.Transport}),
		CertificateProviderOptions: &sign.CertificateProviderOptions{IDToken: o.IDToken},
		TransparencyLogs:           []sign.Transparency{sign.NewRekor(&sign.RekorOptions{BaseURL: o.RekorURL, Timeout: o.Timeout, Retries: retries, Transport: o.Transport})},
	})
	if err != nil {
		return nil, fmt.Errorf("sigstore: keyless signing: %w", err)
	}
	out, err := protojson.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("sigstore: encode bundle: %w", err)
	}
	return out, nil
}
