package fakesigstore

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	sigsig "github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// TUFRepository is an in-memory TUF repository serving one target,
// trusted_root.json, as the sigstore TUF repositories do. Serve it with
// httptest.NewServer; clients start from Root. Publish adds a new version;
// Replay serves an older one again, as a rolled-back mirror would. Safe for
// concurrent use.
type TUFRepository struct {
	// Root is the repository's root.json, the trust anchor a client is
	// given.
	Root []byte

	signer  sigsig.Signer
	expires time.Time

	mu         sync.Mutex
	version    int64
	files      map[string][]byte
	timestamps map[int64][]byte // timestamp.json of each published version
}

// NewTUFRepository builds a repository serving trustedRoot as version 1.
// One Ed25519 key signs every role; metadata expires in a year. Consistent
// snapshots are on, as in the sigstore public-good repository.
func NewTUFRepository(trustedRoot []byte) (*TUFRepository, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := sigsig.LoadSigner(key, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	tufKey, err := metadata.KeyFromPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	r := &TUFRepository{signer: signer, expires: time.Now().AddDate(1, 0, 0).UTC(),
		files: map[string][]byte{}, timestamps: map[int64][]byte{}}
	root := metadata.Root(r.expires)
	for _, role := range []string{metadata.ROOT, metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP} {
		if err := root.Signed.AddKey(tufKey, role); err != nil {
			return nil, err
		}
	}
	if _, err := root.Sign(signer); err != nil {
		return nil, fmt.Errorf("fakesigstore: sign root: %w", err)
	}
	if r.Root, err = root.ToBytes(false); err != nil {
		return nil, err
	}
	r.files["1.root.json"] = r.Root
	return r, r.Publish(trustedRoot)
}

// Publish makes trustedRoot the target of the next version: new targets,
// snapshot and timestamp metadata, each with that version number.
func (r *TUFRepository) Publish(trustedRoot []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.version + 1
	targets := metadata.Targets(r.expires)
	targets.Signed.Version = v
	tf, err := metadata.TargetFile().FromBytes("trusted_root.json", trustedRoot, "sha256")
	if err != nil {
		return err
	}
	targets.Signed.Targets["trusted_root.json"] = tf
	snapshot := metadata.Snapshot(r.expires)
	snapshot.Signed.Version = v
	snapshot.Signed.Meta["targets.json"] = metadata.MetaFile(v)
	timestamp := metadata.Timestamp(r.expires)
	timestamp.Signed.Version = v
	timestamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(v)
	sum := sha256.Sum256(trustedRoot)
	files := map[string][]byte{"targets/" + hex.EncodeToString(sum[:]) + ".trusted_root.json": trustedRoot}
	for _, f := range []struct {
		name  string
		sign  func(sigsig.Signer) (*metadata.Signature, error)
		bytes func(bool) ([]byte, error)
	}{
		{fmt.Sprintf("%d.targets.json", v), targets.Sign, targets.ToBytes},
		{fmt.Sprintf("%d.snapshot.json", v), snapshot.Sign, snapshot.ToBytes},
		{"timestamp.json", timestamp.Sign, timestamp.ToBytes},
	} {
		if _, err := f.sign(r.signer); err != nil {
			return fmt.Errorf("fakesigstore: sign %s: %w", f.name, err)
		}
		if files[f.name], err = f.bytes(false); err != nil {
			return err
		}
	}
	for name, b := range files {
		r.files[name] = b
	}
	r.timestamps[v] = files["timestamp.json"]
	r.version = v
	return nil
}

// Replay serves version v's timestamp again, so clients see that version
// as the newest: validly signed, unexpired, and old.
func (r *TUFRepository) Replay(v int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files["timestamp.json"] = r.timestamps[v]
}

// ServeHTTP serves the repository's files; anything else is 404.
func (r *TUFRepository) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	b, ok := r.files[strings.TrimPrefix(req.URL.Path, "/")]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}
