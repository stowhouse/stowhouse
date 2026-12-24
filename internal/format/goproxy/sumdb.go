package goproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/stowhouse/stowhouse/internal/upstream"
)

var (
	// errNotInSumDB is wrapped by errors for a module version the checksum
	// database has no record of (it answered the lookup 404 or 410).
	// Without a record nothing vouches for the bytes, so they are not
	// served.
	errNotInSumDB = errors.New("goproxy: module version not in the checksum database")
	// errSumDBUnverified is wrapped, together with upstream.ErrIntegrity,
	// by errors for a checksum database answer that failed verification:
	// a bad signature, a record not in the signed tree, or two signed
	// trees that are not consistent with each other (a forked log, which
	// sumdb.Client reports as a security error).
	errSumDBUnverified = errors.New("goproxy: checksum database answer failed verification")
	// errHashMismatch is wrapped, together with upstream.ErrIntegrity, by
	// errors for module bytes whose hash is not the one the checksum
	// database records.
	errHashMismatch = errors.New("goproxy: hash does not match the checksum database")
)

const (
	// maxSumDBBytes bounds one checksum database document: a lookup record
	// is a few hundred bytes and a tile at most 8 KiB (hash tiles of
	// height 8) or a few dozen KiB (data tiles).
	maxSumDBBytes = 1 << 20
	// sumdbLatestTTL is how long the database's /latest tree head is
	// cached for clients reading it through the passthrough.
	sumdbLatestTTL = time.Minute
	// maxClientLookups and maxClientAge bound how long one sumdb.Client
	// is used. A Client caches every record and tile it has read, and
	// every error, in memory for its lifetime, so a long-lived one would
	// grow without bound and could pin a transient failure; a fresh one
	// starts from the latest verified tree head, which survives.
	maxClientLookups = 4096
	maxClientAge     = time.Hour
)

// sumDB verifies module hashes against one checksum database
// (golang.org/x/mod/sumdb), fetching its records and tiles through an
// upstream.Client so they are cached in the shared stores like any other
// upstream document, and serves the same documents to clients
// (passthrough).
//
// Trust: the verifier key comes from the configuration. Every lookup
// record must be included in a tree head signed by that key, and every
// tree head seen must be consistent with the latest one seen before
// (checked through the tiles), so a database that forks its log is
// detected rather than believed. The latest verified tree head is kept in
// memory per process; a restarted replica trusts the first signed head it
// is served and checks every later one against it.
type sumDB struct {
	name string
	vkey string
	up   *upstream.Client
	log  *slog.Logger
	now  func() time.Time
	// timeout bounds one database fetch made by sumdb.Client, whose
	// ClientOps carry no context.
	timeout time.Duration

	mu  sync.Mutex
	gen *sumdbGen

	latestMu sync.Mutex
	latest   []byte
}

// sumdbGen is one sumdb.Client and what its operations observed.
type sumdbGen struct {
	db      *sumDB
	client  *sumdb.Client
	born    time.Time
	lookups int

	mu       sync.Mutex
	errs     map[string]error // ReadRemote failures by path
	security string           // the first SecurityError report
}

func newSumDB(name, vkey string, up *upstream.Client, timeout time.Duration, log *slog.Logger) *sumDB {
	return &sumDB{name: name, vkey: vkey, up: up, log: log, now: time.Now, timeout: timeout}
}

// current returns the generation to use for one lookup, starting a new one
// when the current one is too old, has been used too often or was retired.
func (s *sumDB) current() *sumdbGen {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if g := s.gen; g == nil || g.lookups >= maxClientLookups || now.Sub(g.born) >= maxClientAge {
		g = &sumdbGen{db: s, born: now, errs: map[string]error{}}
		g.client = sumdb.NewClient(g)
		s.gen = g
	}
	s.gen.lookups++
	return s.gen
}

// retire drops g, so the next lookup starts afresh instead of meeting the
// errors g's client cached.
func (s *sumDB) retire(g *sumdbGen) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen == g {
		s.gen = nil
	}
}

// hash returns the "h1:" hash the checksum database records for module
// mod at vers ("v1.2.3" for the zip, "v1.2.3/go.mod" for the go.mod
// file). Errors wrap errNotInSumDB, upstream.ErrUnavailable (the database
// could not be reached; nothing is known about the module), or
// upstream.ErrIntegrity with errSumDBUnverified (the database's answer
// did not verify).
func (s *sumDB) hash(mod, vers string) (string, error) {
	g := s.current()
	lines, err := g.client.Lookup(mod, vers)
	if err != nil {
		s.retire(g)
		return "", g.classify(mod, vers, err)
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == mod && f[1] == vers && strings.HasPrefix(f[2], "h1:") {
			return f[2], nil
		}
	}
	return "", fmt.Errorf("%w: %w: %s %s: the record has no h1 hash for it", upstream.ErrIntegrity, errSumDBUnverified, mod, vers)
}

// classify turns a sumdb.Client.Lookup error, which keeps only the text of
// its cause, into one of hash's error kinds, from what the generation's
// operations observed.
func (g *sumdbGen) classify(mod, vers string, err error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.security != "" {
		return fmt.Errorf("%w: %w: %s %s: %w", upstream.ErrIntegrity, errSumDBUnverified, mod, vers, err)
	}
	if remote, ok := g.errs[lookupPath(mod, vers)]; ok {
		if errors.Is(remote, upstream.ErrNotFound) {
			return fmt.Errorf("%w: %s@%s in %s", errNotInSumDB, mod, strings.TrimSuffix(vers, "/go.mod"), g.db.name)
		}
		return fmt.Errorf("checksum database %s: lookup %s@%s: %w", g.db.name, mod, vers, remote)
	}
	if len(g.errs) > 0 {
		path := slices.Sorted(maps.Keys(g.errs))[0]
		return fmt.Errorf("checksum database %s: read %s: %w", g.db.name, path, g.errs[path])
	}
	return fmt.Errorf("%w: %w: %s %s: %w", upstream.ErrIntegrity, errSumDBUnverified, mod, vers, err)
}

// lookupPath is the database path sumdb.Client reads for mod at vers.
func lookupPath(mod, vers string) string {
	esc, _ := module.EscapePath(mod)
	ev, _ := module.EscapeVersion(strings.TrimSuffix(vers, "/go.mod"))
	return "/lookup/" + esc + "@" + ev
}

// document fetches a database path ("/lookup/...", "/tile/...",
// "/latest") through the upstream client, cached by kind: lookup records
// and full tiles never change, partial tiles may be replaced by the full
// tile, and /latest moves every few seconds.
func (s *sumDB) document(ctx context.Context, path string) (*upstream.Document, error) {
	req := upstream.DocumentRequest{
		Key:      "sumdb/" + s.name + path,
		URL:      path,
		MaxBytes: maxSumDBBytes,
	}
	switch {
	case path == "/latest":
		req.TTL = sumdbLatestTTL
	case immutableSumDBPath(path):
		req.Immutable = true
	}
	return s.up.Document(ctx, req)
}

// immutableSumDBPath reports whether the document at database path path
// never changes: a lookup record or a full tile.
func immutableSumDBPath(path string) bool {
	return strings.HasPrefix(path, "/lookup/") || strings.HasPrefix(path, "/tile/") && !strings.Contains(path, ".p/")
}

// ReadRemote implements sumdb.ClientOps.
func (g *sumdbGen) ReadRemote(path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), g.db.timeout)
	defer cancel()
	b, err := g.read(ctx, path)
	if err != nil {
		g.mu.Lock()
		g.errs[path] = err
		g.mu.Unlock()
	}
	return b, err
}

func (g *sumdbGen) read(ctx context.Context, path string) ([]byte, error) {
	doc, err := g.db.document(ctx, path)
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	b, err := io.ReadAll(io.LimitReader(doc.Body, maxSumDBBytes+1))
	if err != nil {
		return nil, fmt.Errorf("checksum database %s: read cached %s: %w", g.db.name, path, err)
	}
	if len(b) > maxSumDBBytes {
		return nil, fmt.Errorf("%w: checksum database %s: %s", upstream.ErrTooLarge, g.db.name, path)
	}
	return b, nil
}

// ReadConfig implements sumdb.ClientOps: the verifier key, and the latest
// verified tree head shared by every generation.
func (g *sumdbGen) ReadConfig(file string) ([]byte, error) {
	switch file {
	case "key":
		return []byte(g.db.vkey), nil
	case g.db.name + "/latest":
		g.db.latestMu.Lock()
		defer g.db.latestMu.Unlock()
		return bytes.Clone(g.db.latest), nil
	}
	return nil, fmt.Errorf("goproxy: unknown checksum database config file %q", file)
}

// WriteConfig implements sumdb.ClientOps: a compare-and-swap of the latest
// tree head.
func (g *sumdbGen) WriteConfig(file string, old, next []byte) error {
	if file != g.db.name+"/latest" {
		return fmt.Errorf("goproxy: unknown checksum database config file %q", file)
	}
	g.db.latestMu.Lock()
	defer g.db.latestMu.Unlock()
	if !bytes.Equal(old, g.db.latest) {
		return sumdb.ErrWriteConflict
	}
	g.db.latest = bytes.Clone(next)
	return nil
}

// ReadCache implements sumdb.ClientOps. ReadRemote's documents are
// already cached in the shared stores, so the client has no cache of its
// own.
func (*sumdbGen) ReadCache(string) ([]byte, error) { return nil, errors.New("no client cache") }

// WriteCache implements sumdb.ClientOps; see ReadCache.
func (*sumdbGen) WriteCache(string, []byte) {}

// Log implements sumdb.ClientOps.
func (g *sumdbGen) Log(msg string) {
	g.db.log.Debug("goproxy: checksum database client", "sumdb", g.db.name, "msg", msg)
}

// SecurityError implements sumdb.ClientOps. It is reported when the
// database served two signed tree heads that are not consistent: proof
// that it forked its log, which every client should hear about.
func (g *sumdbGen) SecurityError(msg string) {
	g.db.log.Error("goproxy: checksum database misbehaviour detected", "sumdb", g.db.name, "report", msg)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.security == "" {
		g.security = msg
	}
}

// validPassthrough reports whether path (below /sumdb/<name>) is one a
// checksum database client requests: /supported, /latest, a lookup of a
// canonical module version, or a tile.
func validPassthrough(path string) (mod string, ok bool) {
	switch {
	case path == "/supported", path == "/latest":
		return "", true
	case strings.HasPrefix(path, "/lookup/"):
		escMod, escVer, ok := strings.Cut(strings.TrimPrefix(path, "/lookup/"), "@")
		if !ok {
			return "", false
		}
		mod, err := modulePath(escMod)
		if err != nil {
			return "", false
		}
		ver, err := module.UnescapeVersion(escVer)
		if err != nil || !canonicalFor(mod, ver) {
			return "", false
		}
		if e, err := module.EscapeVersion(ver); err != nil || e != escVer {
			return "", false
		}
		return mod, true
	case strings.HasPrefix(path, "/tile/"):
		_, err := tlog.ParseTilePath(strings.TrimPrefix(path, "/"))
		return "", err == nil
	}
	return "", false
}
