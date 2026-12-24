package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestParseDigest(t *testing.T) {
	hello := Sum([]byte("hello"))
	tests := []struct {
		in      string
		want    Digest
		wantErr bool
	}{
		{in: "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", want: hello},
		{in: "SHA256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", wantErr: true},
		{in: "sha256:2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824", wantErr: true},
		{in: "sha512:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", wantErr: true},
		{in: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", wantErr: true},
		{in: "sha256:2cf24dba", wantErr: true},
		{in: "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b982g", wantErr: true},
		{in: "sha256:" + strings.Repeat("0", 64), wantErr: true},
		{in: "sha256:", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseDigest(tt.in)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidDigest) {
					t.Fatalf("ParseDigest error = %v, want ErrInvalidDigest", err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("ParseDigest = %v, %v; want %v", got, err, tt.want)
			}
			if got.String() != tt.in {
				t.Errorf("String = %q, want %q", got.String(), tt.in)
			}
		})
	}
}

func TestDigestText(t *testing.T) {
	d := Sum([]byte("x"))
	b, err := json.Marshal(struct{ D Digest }{d})
	if err != nil {
		t.Fatal(err)
	}
	var back struct{ D Digest }
	if err := json.Unmarshal(b, &back); err != nil || back.D != d {
		t.Fatalf("round trip = %v, %v (json %s)", back.D, err, b)
	}
	if err := json.Unmarshal([]byte(`{"D":"sha256:zz"}`), &back); !errors.Is(err, ErrInvalidDigest) {
		t.Errorf("bad digest error = %v", err)
	}
	if _, err := (Digest{}).MarshalText(); !errors.Is(err, ErrInvalidDigest) {
		t.Errorf("zero MarshalText error = %v", err)
	}
}

func TestVerifyingReader(t *testing.T) {
	content := []byte("artifact bytes")
	d := Sum(content)
	tests := []struct {
		name    string
		data    []byte
		size    int64
		wantErr error
	}{
		{"intact", content, int64(len(content)), nil},
		{"intact unknown size", content, -1, nil},
		{"corrupted", []byte("artifact bytez"), int64(len(content)), ErrDigestMismatch},
		{"truncated", content[:5], int64(len(content)), ErrDigestMismatch},
		{"truncated unknown size", content[:5], -1, ErrDigestMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := newVerifyingReader(io.NopCloser(bytes.NewReader(tt.data)), d, tt.size)
			got, err := io.ReadAll(iotest.OneByteReader(v))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ReadAll error = %v, want %v", err, tt.wantErr)
			}
			if !bytes.Equal(got, tt.data) {
				t.Errorf("data = %q", got)
			}
			if tt.wantErr != nil {
				if _, err2 := v.Read(make([]byte, 1)); !errors.Is(err2, tt.wantErr) {
					t.Errorf("error is not sticky: %v", err2)
				}
			}
		})
	}
}

func TestS3OptionsFromConfigTempDir(t *testing.T) {
	getenv := func(k string) string { return map[string]string{"AK": "a", "SK": "s"}[k] }
	c := &config.S3Blob{Region: "r", Bucket: "bkt", AccessKeyIDEnv: "AK", SecretAccessKeyEnv: "SK", TempDir: "/var/tmp/stow"}
	opts, err := s3OptionsFromConfig(c, getenv)
	if err != nil {
		t.Fatal(err)
	}
	if opts.TempDir != "/var/tmp/stow" {
		t.Errorf("TempDir = %q, want the configured temp_dir", opts.TempDir)
	}
}

func TestNewFromConfig(t *testing.T) {
	ctx := context.Background()
	env := map[string]string{"AK": "ID-VALUE", "SK": "SECRET-VALUE", "KEY": "a2V5"}
	getenv := func(k string) string { return env[k] }
	s3cfg := func() *config.S3Blob {
		return &config.S3Blob{Region: "r", Bucket: "bkt", AccessKeyIDEnv: "AK", SecretAccessKeyEnv: "SK", SessionTokenEnv: "ST"}
	}
	azureCfg := func(credentials string) *config.AzureBlob {
		return &config.AzureBlob{Account: "acct", Container: "ctr", Credentials: credentials, AccountKeyEnv: "KEY"}
	}
	signed := &config.BlobSignedURLs{Endpoint: "https://store.example.net", Lifetime: config.Duration(time.Hour)}
	tests := []struct {
		name    string
		cfg     config.Blob
		wantErr string
	}{
		{"fs", config.Blob{Type: config.BlobFS, FS: &config.FSBlob{Path: t.TempDir()}}, ""},
		{"s3", config.Blob{Type: config.BlobS3, S3: s3cfg()}, ""},
		{"s3 missing key", config.Blob{Type: config.BlobS3, S3: func() *config.S3Blob { c := s3cfg(); c.AccessKeyIDEnv = "NOPE"; return c }()}, "NOPE is unset"},
		{"s3 missing secret", config.Blob{Type: config.BlobS3, S3: func() *config.S3Blob { c := s3cfg(); c.SecretAccessKeyEnv = "NOPE2"; return c }()}, "NOPE2 is unset"},
		{"fs without block", config.Blob{Type: config.BlobFS}, "without an fs block"},
		{"s3 without block", config.Blob{Type: config.BlobS3}, "without an s3 block"},
		{"azure", config.Blob{Type: config.BlobAzure, Azure: azureCfg(config.AzureManagedIdentity)}, ""},
		{"azure key", config.Blob{Type: config.BlobAzure, Azure: azureCfg(config.AzureSharedKey)}, ""},
		{"azure missing key", config.Blob{Type: config.BlobAzure, Azure: func() *config.AzureBlob {
			c := azureCfg(config.AzureSharedKey)
			c.AccountKeyEnv = "NOPE"
			return c
		}()}, "NOPE is unset"},
		{"azure bad key", config.Blob{Type: config.BlobAzure, Azure: func() *config.AzureBlob {
			c := azureCfg(config.AzureSharedKey)
			c.AccountKeyEnv = "SK"
			return c
		}()}, "not base64"},
		{"azure workload identity without its variables", config.Blob{Type: config.BlobAzure, Azure: azureCfg(config.AzureWorkloadIdentity)}, "storage.blob.azure.tenant_id is not set and environment variable AZURE_TENANT_ID"},
		{"azure unknown credentials", config.Blob{Type: config.BlobAzure, Azure: azureCfg("chain")}, "unknown source"},
		{"azure without block", config.Blob{Type: config.BlobAzure}, "without an azure block"},
		{"gcs", config.Blob{Type: config.BlobGCS, GCS: &config.GCSBlob{Bucket: "bkt", Credentials: config.GCSMetadataServer}}, ""},
		{"gcs no key file", config.Blob{Type: config.BlobGCS, GCS: &config.GCSBlob{Bucket: "bkt", Credentials: config.GCSServiceAccountKey}}, "GOOGLE_APPLICATION_CREDENTIALS is unset"},
		{"gcs missing key file", config.Blob{Type: config.BlobGCS, GCS: &config.GCSBlob{Bucket: "bkt", Credentials: config.GCSServiceAccountKey, KeyFile: "/does/not/exist"}}, "/does/not/exist"},
		{"gcs unknown credentials", config.Blob{Type: config.BlobGCS, GCS: &config.GCSBlob{Bucket: "bkt", Credentials: "adc"}}, "unknown source"},
		{"gcs without block", config.Blob{Type: config.BlobGCS}, "without a gcs block"},
		{"fs with signed URLs", config.Blob{Type: config.BlobFS, FS: &config.FSBlob{Path: t.TempDir()}, SignedURLs: signed}, "cannot sign URLs"},
		{"s3 with signed URLs", config.Blob{Type: config.BlobS3, S3: s3cfg(), SignedURLs: signed}, ""},
		{"azure with signed URLs", config.Blob{Type: config.BlobAzure, Azure: azureCfg(config.AzureManagedIdentity), SignedURLs: signed}, ""},
		{"gcs with signed URLs and no key", config.Blob{Type: config.BlobGCS, GCS: &config.GCSBlob{Bucket: "bkt", Credentials: config.GCSMetadataServer}, SignedURLs: signed}, "service account key"},
		{"unknown", config.Blob{Type: "swift"}, "unknown store type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := newStore(ctx, tt.cfg, getenv)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "ID-VALUE") || strings.Contains(err.Error(), "SECRET-VALUE") {
					t.Errorf("error leaks a credential: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
}

// storeFactory returns a fresh, empty store for one subtest.
type storeFactory func(t *testing.T) Store

// testStore is the behaviour every Store implementation must share.
func testStore(t *testing.T, newStore storeFactory) {
	ctx := context.Background()
	big := make([]byte, 3<<20+17)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}

	t.Run("round trip", func(t *testing.T) {
		for _, content := range [][]byte{nil, []byte("hello"), big} {
			s := newStore(t)
			info, err := s.Put(ctx, iotest.HalfReader(bytes.NewReader(content)), Digest{})
			if err != nil {
				t.Fatalf("Put: %v", err)
			}
			if want := (Info{Digest: Sum(content), Size: int64(len(content))}); info != want {
				t.Fatalf("Put info = %+v, want %+v", info, want)
			}
			st, err := s.Stat(ctx, info.Digest)
			if err != nil || st.ModTime.IsZero() {
				t.Fatalf("Stat = %+v, %v", st, err)
			}
			// Put may leave ModTime zero; Stat sets it.
			if st.ModTime = (time.Time{}); st != info {
				t.Fatalf("Stat = %+v, want %+v", st, info)
			}
			ok, err := s.Exists(ctx, info.Digest)
			if err != nil || !ok {
				t.Fatalf("Exists = %v, %v", ok, err)
			}
			rc, gi, err := s.Get(ctx, info.Digest)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || !bytes.Equal(got, content) || gi != info {
				t.Fatalf("Get = %d bytes, %+v, %v", len(got), gi, err)
			}
		}
	})

	t.Run("expected digest", func(t *testing.T) {
		s := newStore(t)
		content := []byte("expected")
		if _, err := s.Put(ctx, bytes.NewReader(content), Sum(content)); err != nil {
			t.Fatalf("Put with matching digest: %v", err)
		}
		other := []byte("tampered")
		_, err := s.Put(ctx, bytes.NewReader(other), Sum(content))
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("Put mismatch error = %v", err)
		}
		if ok, _ := s.Exists(ctx, Sum(other)); ok {
			t.Error("mismatched content was stored")
		}
	})

	t.Run("duplicate put", func(t *testing.T) {
		s := newStore(t)
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Go(func() {
				_, err := s.Put(ctx, strings.NewReader("same"), Digest{})
				errs <- err
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent Put: %v", err)
			}
		}
		if st, err := s.Stat(ctx, Sum([]byte("same"))); err != nil || st.Size != 4 {
			t.Fatalf("Stat = %+v, %v", st, err)
		}
	})

	t.Run("missing", func(t *testing.T) {
		s := newStore(t)
		d := Sum([]byte("absent"))
		if _, err := s.Stat(ctx, d); !errors.Is(err, ErrNotFound) {
			t.Errorf("Stat error = %v", err)
		}
		if _, _, err := s.Get(ctx, d); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get error = %v", err)
		}
		if ok, err := s.Exists(ctx, d); ok || err != nil {
			t.Errorf("Exists = %v, %v", ok, err)
		}
		if err := s.Delete(ctx, d); err != nil {
			t.Errorf("Delete of missing blob: %v", err)
		}
	})

	t.Run("delete", func(t *testing.T) {
		s := newStore(t)
		info, err := s.Put(ctx, strings.NewReader("gone soon"), Digest{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, info.Digest); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if ok, err := s.Exists(ctx, info.Digest); ok || err != nil {
			t.Fatalf("Exists after Delete = %v, %v", ok, err)
		}
	})

	t.Run("zero digest", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Stat(ctx, Digest{}); !errors.Is(err, ErrInvalidDigest) {
			t.Errorf("Stat error = %v", err)
		}
		if _, _, err := s.Get(ctx, Digest{}); !errors.Is(err, ErrInvalidDigest) {
			t.Errorf("Get error = %v", err)
		}
		if _, err := s.Exists(ctx, Digest{}); !errors.Is(err, ErrInvalidDigest) {
			t.Errorf("Exists error = %v", err)
		}
		if err := s.Delete(ctx, Digest{}); !errors.Is(err, ErrInvalidDigest) {
			t.Errorf("Delete error = %v", err)
		}
	})

	t.Run("reader error", func(t *testing.T) {
		s := newStore(t)
		boom := errors.New("boom")
		r := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(boom))
		if _, err := s.Put(ctx, r, Digest{}); !errors.Is(err, boom) {
			t.Fatalf("Put error = %v, want boom", err)
		}
		if ok, _ := s.Exists(ctx, Sum([]byte("partial"))); ok {
			t.Error("partial content was stored")
		}
	})

	t.Run("range", func(t *testing.T) {
		s := newStore(t)
		rg, ok := s.(RangeGetter)
		if !ok {
			t.Fatalf("%T does not implement RangeGetter", s)
		}
		info, err := s.Put(ctx, bytes.NewReader(big), Digest{})
		if err != nil {
			t.Fatal(err)
		}
		size := int64(len(big))
		for _, r := range [][2]int64{{0, 1}, {0, size}, {5, 11}, {1 << 20, 1<<20 + 3}, {size - 1, 1}, {size - 9, 9}} {
			rc, gi, err := rg.GetRange(ctx, info.Digest, r[0], r[1])
			if err != nil {
				t.Fatalf("GetRange(%d, %d): %v", r[0], r[1], err)
			}
			got, err := io.ReadAll(iotest.HalfReader(rc))
			_ = rc.Close()
			if err != nil || !bytes.Equal(got, big[r[0]:r[0]+r[1]]) || gi != info {
				t.Fatalf("GetRange(%d, %d) = %d bytes, %+v, %v", r[0], r[1], len(got), gi, err)
			}
		}
		for _, r := range [][2]int64{{-1, 1}, {0, 0}, {0, -1}, {size, 1}, {size - 1, 2}, {0, size + 1}, {1, 1<<63 - 1}} {
			if rc, _, err := rg.GetRange(ctx, info.Digest, r[0], r[1]); !errors.Is(err, ErrInvalidRange) {
				if err == nil {
					_ = rc.Close()
				}
				t.Errorf("GetRange(%d, %d) error = %v, want ErrInvalidRange", r[0], r[1], err)
			}
		}
		if _, _, err := rg.GetRange(ctx, Sum([]byte("absent")), 0, 1); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetRange of a missing blob error = %v", err)
		}
		if _, _, err := rg.GetRange(ctx, Digest{}, 0, 1); !errors.Is(err, ErrInvalidDigest) {
			t.Errorf("GetRange of the zero digest error = %v", err)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		s := newStore(t)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := s.Put(cctx, strings.NewReader("x"), Digest{}); !errors.Is(err, context.Canceled) {
			t.Errorf("Put error = %v", err)
		}
		if _, err := s.Stat(cctx, Sum([]byte("x"))); !errors.Is(err, context.Canceled) {
			t.Errorf("Stat error = %v", err)
		}
	})
}
