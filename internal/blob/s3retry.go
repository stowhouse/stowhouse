package blob

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultS3MaxRetries is how many times a failed S3 request is sent
	// again when S3Options.MaxRetries is zero.
	DefaultS3MaxRetries = 3
	// DefaultS3ResponseHeaderTimeout bounds the wait for a response's
	// headers once a request is sent, when S3Options.ResponseHeaderTimeout
	// is zero. A request body is not counted: the wait starts after the
	// last byte of an upload.
	DefaultS3ResponseHeaderTimeout = time.Minute
)

// retryableS3Codes are the S3 error codes worth retrying whatever their
// HTTP status: throttling and S3's own transient failures.
var retryableS3Codes = map[string]bool{
	"SlowDown":            true,
	"Throttling":          true,
	"ThrottlingException": true,
	"RequestTimeout":      true,
	"InternalError":       true,
	"ServiceUnavailable":  true,
}

// retryableS3 reports whether err, from a request sent on ctx, is worth
// sending again: a transport failure, a 5xx, a 429, or a throttling or
// transient error code. A canceled or expired ctx never is.
func retryableS3(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	// The credential provider paces its own attempts; sending the S3
	// request again would only ask it again.
	var ce *CredentialsError
	if errors.As(err, &ce) || errors.Is(err, ErrDeleteDeadline) {
		return false
	}
	if _, ok := errors.AsType[*transportError](err); ok {
		return true
	}
	var se *S3Error
	if !errors.As(err, &se) {
		return false
	}
	// S3 passes an error of KMS on with KMS's own code, as it is or after
	// "KMS.": throttling is a 400 there.
	return se.StatusCode >= 500 || se.StatusCode == http.StatusTooManyRequests ||
		retryableS3Codes[strings.TrimPrefix(se.Code, "KMS.")]
}

// withRetries runs attempt until it succeeds, fails with an error
// retryableS3 rejects, or has been retried s.maxRetries times, waiting
// between attempts (ADR 0028). It returns the last attempt's error.
func (s *S3) withRetries(ctx context.Context, attempt func() error) error {
	return s.withRetriesGuarded(ctx, nil, attempt)
}

// withRetriesGuarded is withRetries with a guard (see retrier.run).
func (s *S3) withRetriesGuarded(ctx context.Context, guard func() error, attempt func() error) error {
	return s.run(ctx, guard, attempt, func(err error) (bool, time.Duration) {
		// Evaluated before the budget: a request that cannot be retried
		// still drops credentials S3 refused, for the next request.
		expired := s.credentialsExpired(ctx, err)
		var after time.Duration
		if se, ok := errors.AsType[*S3Error](err); ok {
			after = se.retryAfter
		}
		return expired || retryableS3(ctx, err), after
	})
}

// credentialsExpired reports whether err is S3 refusing temporary
// credentials as expired (ExpiredToken) while the provider can fetch new
// ones, and the request is worth sending again. Whether or not it is, the
// credentials the request was signed with are dropped if they are still
// the ones held, so the next attempt or request signs with fresh ones.
// This covers a clock that runs behind and credentials revoked before
// their stated expiry.
func (s *S3) credentialsExpired(ctx context.Context, err error) bool {
	var se *S3Error
	if !errors.As(err, &se) || se.Code != "ExpiredToken" {
		return false
	}
	c, ok := s.creds.(*credentialCache)
	if !ok {
		return false
	}
	c.invalidate(se.accessKeyID)
	return ctx.Err() == nil
}

// signedAccessKeyID returns the access key ID req was signed with, from
// its Authorization header, or "".
func signedAccessKeyID(req *http.Request) string {
	if req == nil {
		return ""
	}
	_, rest, ok := strings.Cut(req.Header.Get("Authorization"), "Credential=")
	if !ok {
		return ""
	}
	id, _, _ := strings.Cut(rest, "/")
	return id
}
