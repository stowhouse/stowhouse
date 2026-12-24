// Package blob is the content-addressed store for artifact bytes.
//
// Every artifact stowhouse caches (an npm tarball, a PyPI wheel) is stored
// once, under the SHA-256 digest of its content, no matter how many
// repositories or package versions refer to it. Keying by content is what
// makes nodes stateless (ADR 0004): any node can serve any blob from a shared
// store, a write can never corrupt an existing blob, and a duplicate write is
// harmless because it produces the same bytes under the same key.
//
// The digest is computed by the store while the bytes stream in, so callers
// never need to buffer an artifact in memory and can never store bytes under
// a key that does not match them. Mapping package coordinates to digests is
// the metadata store's job; this package only knows digests.
//
// Four backends exist: the local filesystem (FS), any S3-compatible object
// store (S3), Azure Blob Storage (Azure) and Google Cloud Storage (GCS). New
// builds the one a config.Blob selects.
package blob

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudtoken"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/credcache"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

// Algorithm is the only digest algorithm stores accept, as it appears in the
// textual form of a Digest.
const Algorithm = "sha256"

// Digest is the SHA-256 of a blob's content. The zero value means "no
// digest"; it is never a valid key (the chance of real content hashing to
// all zeros is negligible), and Put treats it as "no expected digest".
type Digest [sha256.Size]byte

var (
	// ErrNotFound is wrapped by errors for a digest the store does not hold.
	ErrNotFound = errors.New("blob not found")
	// ErrDigestMismatch is wrapped by errors for content whose SHA-256 is not
	// the expected digest: on Put when the caller named an expected digest,
	// and at the end of a Get stream when stored bytes have been corrupted.
	ErrDigestMismatch = errors.New("blob digest mismatch")
	// ErrInvalidDigest is wrapped by errors from ParseDigest, ParseHex and
	// every store method given the zero Digest.
	ErrInvalidDigest = errors.New("invalid blob digest")
	// ErrInvalidLimit is wrapped by errors from List given a limit outside
	// 1 to MaxListLimit.
	ErrInvalidLimit = errors.New("invalid blob list limit")
	// ErrDeleteDeadline is wrapped by errors from Delete when it refused to
	// send an attempt because the context's deadline leaves less time than
	// one attempt may take (ADR 0038, P-1). Nothing was sent by the refused
	// attempt, though an earlier attempt of the same call may have been.
	ErrDeleteDeadline = errors.New("blob delete refused: deadline too close")
)

const (
	// MaxListLimit is the largest page List accepts.
	MaxListLimit = 1000
	// MaxMarkerSize is the largest marker WriteMarker stores and ReadMarker
	// accepts, in bytes.
	MaxMarkerSize = 64 << 10
)

// ParseDigest parses the canonical textual form "sha256:<64 lowercase hex
// digits>" produced by Digest.String. Uppercase hex and other algorithms are
// rejected, so an accepted string always round-trips exactly.
func ParseDigest(s string) (Digest, error) {
	alg, h, ok := strings.Cut(s, ":")
	if !ok || alg != Algorithm {
		return Digest{}, fmt.Errorf("%w: %q does not start with %q", ErrInvalidDigest, s, Algorithm+":")
	}
	return ParseHex(h)
}

// ParseHex parses a bare digest of 64 lowercase hex digits, the form PyPI
// uses in "#sha256=" URL fragments.
func ParseHex(h string) (Digest, error) {
	var d Digest
	if len(h) != hex.EncodedLen(len(d)) {
		return Digest{}, fmt.Errorf("%w: %q is not %d hex digits", ErrInvalidDigest, h, hex.EncodedLen(len(d)))
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return Digest{}, fmt.Errorf("%w: %q is not lowercase hex", ErrInvalidDigest, h)
		}
	}
	if _, err := hex.Decode(d[:], []byte(h)); err != nil {
		return Digest{}, fmt.Errorf("%w: %w", ErrInvalidDigest, err)
	}
	if d.IsZero() {
		return Digest{}, fmt.Errorf("%w: the all-zero digest is reserved", ErrInvalidDigest)
	}
	return d, nil
}

// Sum returns the Digest of b.
func Sum(b []byte) Digest { return sha256.Sum256(b) }

// IsZero reports whether d is the zero value.
func (d Digest) IsZero() bool { return d == Digest{} }

// Compare orders digests as List does.
func (d Digest) Compare(o Digest) int { return bytes.Compare(d[:], o[:]) }

// Hex returns the 64 lowercase hex digits of d.
func (d Digest) Hex() string { return hex.EncodeToString(d[:]) }

// String returns the canonical form "sha256:<hex>" accepted by ParseDigest.
func (d Digest) String() string { return Algorithm + ":" + d.Hex() }

// MarshalText implements encoding.TextMarshaler with the String form.
func (d Digest) MarshalText() ([]byte, error) {
	if d.IsZero() {
		return nil, fmt.Errorf("%w: cannot marshal the zero digest", ErrInvalidDigest)
	}
	return []byte(d.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler with ParseDigest.
func (d *Digest) UnmarshalText(b []byte) error {
	v, err := ParseDigest(string(b))
	if err != nil {
		return err
	}
	*d = v
	return nil
}

// Info describes a stored blob.
type Info struct {
	// Digest is the SHA-256 of the content and the blob's key.
	Digest Digest
	// Size is the content length in bytes.
	Size int64
	// ModTime is the store's modification time of the blob: the file's
	// mtime on FS, the object's on the others. Stat and List set it; Put may leave
	// it zero.
	ModTime time.Time
	// Pin is the pin Put took through the store's Pinner before the blob
	// became visible, or zero when no Pinner is configured.
	Pin PinID
}

// PinID identifies a pin the metadata store holds on a digest, which keeps
// garbage collection from deleting it (ADR 0038). Zero means no pin.
type PinID int64

// Pinner is the metadata store's pin transaction (ADR 0038, "TP"). A store
// with a Pinner calls PinBlob in every Put, once the content is hashed and
// checked and before the blob becomes visible or its existence is checked.
//
// force reports that the store must not trust an existence check for d (the
// digest may have been deleted, or be about to be) and must store the
// content regardless. An error means the Put must store nothing.
type Pinner interface {
	PinBlob(ctx context.Context, d Digest) (pin PinID, force bool, err error)
}

// PinnerFunc adapts a function to Pinner.
type PinnerFunc func(ctx context.Context, d Digest) (PinID, bool, error)

// PinBlob implements Pinner by calling f.
func (f PinnerFunc) PinBlob(ctx context.Context, d Digest) (PinID, bool, error) {
	return f(ctx, d)
}

// PinnerSetter is implemented by stores that accept a Pinner (all of them).
// SetPinner must be called once, before the store is used; it is not safe
// concurrently with Put.
type PinnerSetter interface {
	SetPinner(p Pinner)
}

// RetryObserver is implemented by stores that send a failed request again
// (S3, Azure and GCS): SetRetryHook sets a function called once per retry
// (stowhouse_blob_store_retries_total). Call it once, before the store is used.
type RetryObserver interface {
	SetRetryHook(f func())
}

// Lister is implemented by stores that can enumerate their blobs (all of
// them), for garbage collection.
type Lister interface {
	// List returns stored blobs in ascending digest order, strictly after
	// after (the zero Digest means from the start), at most limit of them.
	// limit must be 1 to MaxListLimit, or the error wraps ErrInvalidLimit.
	// An empty result means there are no more blobs. Each Info has Digest,
	// Size and ModTime set.
	List(ctx context.Context, after Digest, limit int) ([]Info, error)
}

// MarkerStore is implemented by stores that hold one small object outside
// the blob layout (all of them): garbage collection's ownership marker (ADR
// 0038). List never returns it.
type MarkerStore interface {
	// ReadMarker returns the marker. A missing marker is an error wrapping
	// ErrNotFound; a marker larger than MaxMarkerSize is an error.
	ReadMarker(ctx context.Context) ([]byte, error)
	// WriteMarker replaces the marker with b, atomically: a reader sees the
	// old marker or the new one. b must be at most MaxMarkerSize bytes.
	WriteMarker(ctx context.Context, b []byte) error
}

// Store is a content-addressed blob store. Implementations are safe for
// concurrent use. A store may also implement RangeGetter, Lister,
// MarkerStore and PinnerSetter, as the four stores here do.
//
// Invariants every implementation keeps:
//   - A blob is visible under a digest only once all of its bytes are stored,
//     and only if they hash to that digest. A failed or cancelled Put leaves
//     nothing behind under the digest.
//   - Concurrent Puts of the same content are safe; the result is one blob.
//   - Methods given the zero Digest fail with ErrInvalidDigest.
type Store interface {
	// Put streams r into the store, computing its SHA-256 as it is read,
	// and returns the resulting Info. If expect is non-zero and the content
	// does not hash to it, Put stores nothing and returns an error wrapping
	// ErrDigestMismatch. Storing content that is already present succeeds
	// and returns the existing blob's Info; with WithRewrite the content is
	// written over it, as it is over a stored blob of another size than
	// the content (a damaged one).
	Put(ctx context.Context, r io.Reader, expect Digest) (Info, error)
	// Get opens the blob for reading. The returned reader verifies the
	// content against d as it streams: a read that reaches the end of
	// corrupted content returns an error wrapping ErrDigestMismatch instead
	// of io.EOF. The caller must close it. A missing blob is ErrNotFound.
	Get(ctx context.Context, d Digest) (io.ReadCloser, Info, error)
	// Stat returns the blob's Info, or an error wrapping ErrNotFound.
	Stat(ctx context.Context, d Digest) (Info, error)
	// Exists reports whether the blob is stored. Unlike Stat, a missing blob
	// is (false, nil); errors mean the store could not answer.
	Exists(ctx context.Context, d Digest) (bool, error)
	// Delete removes the blob. Deleting a missing blob succeeds. Callers
	// (garbage collection) must ensure no metadata still refers to d.
	Delete(ctx context.Context, d Digest) error
	// Close releases resources held by the store.
	Close() error
}

// New builds the Store selected by cfg, which must have passed
// config.Validate. S3 credentials come from the source cfg.S3.Credentials
// names: the environment variables cfg.S3 names, or a role (s3creds.go).
// Those of Azure and GCS come from a cloud identity (internal/cloudtoken), an
// account key in the environment or a key file.
func New(ctx context.Context, cfg config.Blob) (Store, error) {
	return newStore(ctx, cfg, os.Getenv)
}

func newStore(ctx context.Context, cfg config.Blob, getenv func(string) string) (Store, error) {
	signed := signedURLsFromConfig(cfg.SignedURLs)
	switch cfg.Type {
	case config.BlobFS:
		if signed != nil {
			return nil, errors.New("blob: an fs store cannot sign URLs")
		}
		if cfg.FS == nil {
			return nil, errors.New("blob: fs store selected without an fs block")
		}
		return NewFS(ctx, cfg.FS.Path)
	case config.BlobS3:
		if cfg.S3 == nil {
			return nil, errors.New("blob: s3 store selected without an s3 block")
		}
		opts, err := s3OptionsFromConfig(cfg.S3, getenv)
		if err != nil {
			return nil, err
		}
		opts.SignedURLs = signed
		return NewS3(opts)
	case config.BlobAzure:
		if cfg.Azure == nil {
			return nil, errors.New("blob: azure store selected without an azure block")
		}
		return azureFromConfig(cfg.Azure, signed, getenv)
	case config.BlobGCS:
		if cfg.GCS == nil {
			return nil, errors.New("blob: gcs store selected without a gcs block")
		}
		return gcsFromConfig(cfg.GCS, signed, getenv)
	default:
		return nil, fmt.Errorf("blob: unknown store type %q", cfg.Type)
	}
}

// azureResource is what the Entra tokens of the blob store are for, in every
// cloud.
const azureResource = "https://storage.azure.com"

func signedURLsFromConfig(c *config.BlobSignedURLs) *SignedURLOptions {
	if c == nil {
		return nil
	}
	return &SignedURLOptions{Endpoint: c.Endpoint, Lifetime: c.Lifetime.Std(), MinSize: c.MinSize}
}

func azureFromConfig(c *config.AzureBlob, signed *SignedURLOptions, getenv func(string) string) (*Azure, error) {
	o := AzureOptions{
		CloudOptions: CloudOptions{Prefix: c.Prefix, TempDir: c.TempDir, SignedURLs: signed},
		Endpoint:     c.EndpointURL(), Account: c.Account, Container: c.Container, PathStyle: c.PathStyle, TokenName: c.Credentials,
	}
	if c.Credentials == config.AzureSharedKey {
		if o.AccountKey = getenv(c.AccountKeyEnv); o.AccountKey == "" {
			return nil, fmt.Errorf("blob: azure account key: environment variable %s is unset or empty", c.AccountKeyEnv)
		}
		return NewAzure(o)
	}
	src, err := cloudtoken.NewAzure(cloudtoken.AzureOptions{
		Setting: "storage.blob.azure", Source: c.Credentials,
		TenantID: c.TenantID, ClientID: c.ClientID, TokenFile: c.TokenFile, MetadataEndpoint: c.MetadataEndpoint,
		Authority: c.Authority(), Resource: azureResource, Getenv: getenv, Client: cloudtoken.PublicClient(),
	})
	if err != nil {
		return nil, fmt.Errorf("blob: azure credentials %w", err)
	}
	o.Tokens = src
	return NewAzure(o)
}

// envGoogleCredentials is the default of storage.blob.gcs.key_file.
const envGoogleCredentials = "GOOGLE_APPLICATION_CREDENTIALS" //nolint:gosec // An environment variable name, not a credential.

func gcsFromConfig(c *config.GCSBlob, signed *SignedURLOptions, getenv func(string) string) (*GCS, error) {
	o := GCSOptions{
		CloudOptions: CloudOptions{Prefix: c.Prefix, TempDir: c.TempDir, SignedURLs: signed},
		Endpoint:     cmp.Or(c.Endpoint, config.DefaultGCSEndpoint), Bucket: c.Bucket, TokenName: c.Credentials,
	}
	switch c.Credentials {
	case config.GCSMetadataServer:
		o.Tokens = cloudtoken.NewGoogleMetadata(c.MetadataEndpoint, nil)
	case config.GCSServiceAccountKey:
		path := cmp.Or(c.KeyFile, getenv(envGoogleCredentials))
		if path == "" {
			return nil, fmt.Errorf("blob: gcs credentials %s: storage.blob.gcs.key_file is not set and environment variable %s is unset or empty", c.Credentials, envGoogleCredentials)
		}
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("blob: gcs credentials %s: key file %q must be an absolute path", c.Credentials, path)
		}
		src, err := cloudtoken.NewGoogleKey(path, GCSScope, cloudtoken.PublicClient(), nil)
		if err != nil {
			return nil, fmt.Errorf("blob: gcs credentials %s: %w", c.Credentials, err)
		}
		o.Tokens, o.URLSigner = src, src
	default:
		return nil, fmt.Errorf("blob: gcs credentials: unknown source %q", c.Credentials)
	}
	return NewGCS(o)
}

func s3OptionsFromConfig(c *config.S3Blob, getenv func(string) string) (S3Options, error) {
	opts := S3Options{
		Endpoint:  c.Endpoint,
		Region:    c.Region,
		Bucket:    c.Bucket,
		Prefix:    c.Prefix,
		PathStyle: c.PathStyle,
		TempDir:   c.TempDir,
		SSE:       c.SSE,
	}
	if c.Credentials != "" && c.Credentials != config.S3CredentialsEnv {
		src, err := credentialSourceFromConfig(c, getenv)
		if err != nil {
			return S3Options{}, err
		}
		// A refresh that fails while the current credentials are still
		// valid is survived, so it is logged here or nobody would know
		// until they expire. The error never holds a credential.
		opts.CredentialsProvider = newCredentialCache(src, nil, func(err error) {
			slog.Warn("s3 credentials refresh failed; the current credentials stay in use until they expire",
				"source", src.name(), "error", err.Error())
		})
		return opts, nil
	}
	opts.Credentials = Credentials{
		AccessKeyID:     getenv(c.AccessKeyIDEnv),
		SecretAccessKey: getenv(c.SecretAccessKeyEnv),
		SessionToken:    getenv(c.SessionTokenEnv),
	}
	// Name the variable, never its value, in errors.
	if opts.Credentials.AccessKeyID == "" {
		return S3Options{}, fmt.Errorf("blob: s3 access key ID: environment variable %s is unset or empty", c.AccessKeyIDEnv)
	}
	if opts.Credentials.SecretAccessKey == "" {
		return S3Options{}, fmt.Errorf("blob: s3 secret access key: environment variable %s is unset or empty", c.SecretAccessKeyEnv)
	}
	return opts, nil
}

// Environment variables EKS injects into a pod that has a role: the pod
// identity webhook for IRSA, the Pod Identity agent's admission for Pod
// Identity. They are the defaults of the matching settings.
const (
	envRoleARN              = "AWS_ROLE_ARN"
	envWebIdentityTokenFile = "AWS_WEB_IDENTITY_TOKEN_FILE" //nolint:gosec // A variable name.
	envRoleSessionName      = "AWS_ROLE_SESSION_NAME"
	envContainerFullURI     = "AWS_CONTAINER_CREDENTIALS_FULL_URI"
	envContainerTokenFile   = "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE" //nolint:gosec // A variable name.
)

// credentialSourceFromConfig builds the source c.Credentials names.
func credentialSourceFromConfig(c *config.S3Blob, getenv func(string) string) (credentialSource, error) {
	src, err := AWSCredentials{
		Setting: "storage.blob.s3", Region: c.Region, Source: c.Credentials,
		WebIdentity: c.WebIdentity, PodIdentity: c.PodIdentity, InstanceMetadata: c.InstanceMetadata,
	}.source(getenv)
	if err != nil {
		return nil, fmt.Errorf("blob: s3 credentials %w", err)
	}
	return src, nil
}

// AWSCredentials names where a workload's AWS credentials come from, for a
// service other than the blob store that calls AWS (internal/cloudauth).
type AWSCredentials struct {
	// Service names what the credentials are for in errors ("ecr"), and
	// Setting the configuration block the fields below come from.
	Service, Setting string
	// Region selects the STS endpoint of web-identity.
	Region string
	// Source is one of the config.S3Credentials constants; the fields of
	// config.S3Blob with these names have the same meaning.
	Source                                              string
	WebIdentity                                         config.S3WebIdentity
	PodIdentity                                         config.S3PodIdentity
	InstanceMetadata                                    config.S3InstanceMetadata
	AccessKeyIDEnv, SecretAccessKeyEnv, SessionTokenEnv string
	// STSClient sends the requests to STS; it must follow no redirect. Nil
	// means a client with the proxy settings of the environment.
	STSClient *http.Client
	// OnError, when set, is told of a failed refresh that was survived on
	// the current credentials.
	OnError func(error)
}

// Provider returns the provider for a. It sends no request. Errors name
// settings and variables, never their values.
func (a AWSCredentials) Provider(getenv func(string) string) (CredentialsProvider, error) {
	if a.Source != config.S3CredentialsEnv {
		src, err := a.source(getenv)
		if err != nil {
			return nil, err
		}
		return newCredentialCacheFor(a.Service, src, nil, a.OnError), nil
	}
	c := Credentials{AccessKeyID: getenv(a.AccessKeyIDEnv), SecretAccessKey: getenv(a.SecretAccessKeyEnv), SessionToken: getenv(a.SessionTokenEnv)}
	if c.AccessKeyID == "" {
		return nil, fmt.Errorf("access key ID: environment variable %s is unset or empty", a.AccessKeyIDEnv)
	}
	if c.SecretAccessKey == "" {
		return nil, fmt.Errorf("secret access key: environment variable %s is unset or empty", a.SecretAccessKeyEnv)
	}
	return staticCredentials(c), nil
}

// source builds the source a.Source names. It sends no request. A setting
// left empty is read from the environment variable EKS injects; a value
// from the environment gets the checks config.Validate gives one from the
// file. Errors start with the source's name.
func (a AWSCredentials) source(getenv func(string) string) (credentialSource, error) {
	// pick returns the setting, or the variable's value, or an error
	// naming both.
	pick := func(setting, val, env string) (string, error) {
		if val != "" {
			return val, nil
		}
		if v := getenv(env); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s: %s.%s is not set and environment variable %s is unset or empty",
			a.Source, a.Setting, setting, env)
	}
	tokenFile := func(setting, val, env string) (string, error) {
		path, err := pick(setting, val, env)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(path) {
			return "", fmt.Errorf("%s: token file %q must be an absolute path", a.Source, path)
		}
		return path, nil
	}
	switch a.Source {
	case config.S3CredentialsWebIdentity:
		w := a.WebIdentity
		role, err := pick("web_identity.role_arn", w.RoleARN, envRoleARN)
		if err != nil {
			return nil, err
		}
		file, err := tokenFile("web_identity.token_file", w.TokenFile, envWebIdentityTokenFile)
		if err != nil {
			return nil, err
		}
		session := w.SessionName
		if session == "" {
			session = getenv(envRoleSessionName)
		}
		if session == "" {
			session = "stowhouse"
		}
		if !config.IsRoleSessionName(session) {
			return nil, fmt.Errorf("web-identity: role session name %q must be 2 to 64 letters, digits and any of +=,.@-_", session)
		}
		endpoint := w.STSEndpoint
		if endpoint == "" {
			endpoint = defaultSTSEndpoint(a.Region)
		}
		return newWebIdentitySource(a.STSClient, endpoint, role, session, file)
	case config.S3CredentialsPodIdentity:
		raw, err := pick("pod_identity.credentials_url", a.PodIdentity.CredentialsURL, envContainerFullURI)
		if err != nil {
			return nil, err
		}
		u, err := metadataURL(raw, true)
		if err != nil {
			return nil, fmt.Errorf("pod-identity: credentials URL: %w", err)
		}
		file, err := tokenFile("pod_identity.token_file", a.PodIdentity.TokenFile, envContainerTokenFile)
		if err != nil {
			return nil, err
		}
		return &podIdentitySource{client: credcache.HTTPClient(netguard.MetadataTransport()), url: u.String(), tokenFile: file}, nil
	case config.S3CredentialsInstanceMetadata:
		raw := a.InstanceMetadata.Endpoint
		if raw == "" {
			raw = DefaultIMDSEndpoint
		}
		u, err := metadataURL(raw, false)
		if err != nil {
			return nil, fmt.Errorf("instance-metadata: endpoint: %w", err)
		}
		return &imdsSource{client: credcache.HTTPClient(netguard.MetadataTransport()), endpoint: u.Scheme + "://" + u.Host}, nil
	default:
		return nil, fmt.Errorf("unknown source %q", a.Source)
	}
}

// checkLimit returns an ErrInvalidLimit error if limit is outside 1 to
// MaxListLimit.
func checkLimit(limit int) error {
	if limit < 1 || limit > MaxListLimit {
		return fmt.Errorf("blob: list: %w: %d is not between 1 and %d", ErrInvalidLimit, limit, MaxListLimit)
	}
	return nil
}

// checkMarkerSize returns an error if a marker of n bytes is too large.
func checkMarkerSize(op string, n int) error {
	if n > MaxMarkerSize {
		return fmt.Errorf("blob: %s: marker is larger than %d bytes", op, MaxMarkerSize)
	}
	return nil
}

// checkDeleteDeadline returns an ErrDeleteDeadline error, before a Delete
// attempt is sent, if ctx has a deadline that leaves less than bound, the
// longest one attempt may take, or that has already passed.
func checkDeleteDeadline(ctx context.Context, d Digest, bound time.Duration) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil
	}
	if left := time.Until(deadline); left <= 0 || left < bound {
		return fmt.Errorf("blob: delete %s: %w: %v left, an attempt may take %v", d, ErrDeleteDeadline, left, bound)
	}
	return nil
}

func checkDigest(d Digest) error {
	if d.IsZero() {
		return fmt.Errorf("%w: zero digest", ErrInvalidDigest)
	}
	return nil
}

// ctxReader fails reads once ctx is done, so a long copy from a slow or
// stalled reader stops promptly when the caller gives up.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// copyHashed copies r to w through ctx and returns the content's Info.
func copyHashed(ctx context.Context, w io.Writer, r io.Reader) (Info, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), ctxReader{ctx: ctx, r: r})
	if err != nil {
		return Info{}, err
	}
	var info Info
	h.Sum(info.Digest[:0])
	info.Size = n
	return info, nil
}

// rewriteKey is the context key of WithRewrite.
type rewriteKey struct{}

// WithRewrite returns a context that makes a Put write its content even
// when a blob is already stored under the content's digest. A caller that
// read a blob and got ErrDigestMismatch uses it to store the content
// again: a Put is otherwise free to leave an existing blob as it is (S3
// does), which would leave the corrupted bytes in place. The content
// written is hashed and checked as in any Put.
func WithRewrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, rewriteKey{}, true)
}

// Rewrite reports whether ctx asks a Put to write content that is already
// stored (see WithRewrite).
func Rewrite(ctx context.Context) bool {
	v, _ := ctx.Value(rewriteKey{}).(bool)
	return v
}

// checkExpect returns an ErrDigestMismatch error if expect is set and differs
// from got.
func checkExpect(expect, got Digest) error {
	if !expect.IsZero() && subtle.ConstantTimeCompare(expect[:], got[:]) != 1 {
		return fmt.Errorf("%w: content is %s, expected %s", ErrDigestMismatch, got, expect)
	}
	return nil
}

// verifyingReader hashes what it passes through and, at EOF, replaces io.EOF
// with an ErrDigestMismatch error if the content does not match want. size,
// when non-negative, is also checked.
type verifyingReader struct {
	rc   io.ReadCloser
	h    hash.Hash
	want Digest
	size int64
	n    int64
	err  error
}

func newVerifyingReader(rc io.ReadCloser, want Digest, size int64) *verifyingReader {
	return &verifyingReader{rc: rc, h: sha256.New(), want: want, size: size}
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	if v.err != nil {
		return 0, v.err
	}
	n, err := v.rc.Read(p)
	v.h.Write(p[:n])
	v.n += int64(n)
	if errors.Is(err, io.EOF) {
		var got Digest
		v.h.Sum(got[:0])
		switch {
		case v.size >= 0 && v.n != v.size:
			err = fmt.Errorf("%w: %s: read %d bytes, expected %d", ErrDigestMismatch, v.want, v.n, v.size)
		case got != v.want:
			err = fmt.Errorf("%w: stored content for %s hashes to %s", ErrDigestMismatch, v.want, got)
		}
	}
	if err != nil {
		v.err = err
	}
	return n, err
}

func (v *verifyingReader) Close() error { return v.rc.Close() }
