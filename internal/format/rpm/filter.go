package rpm

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// filterTTL is how long one evaluation of every version in primary is
// reused: verdicts of time-based rules (min-age) change while the rule
// set does not.
const filterTTL = 10 * time.Minute

// filtered is primary metadata with the versions policy refuses left
// out, as stowhouse serves it: which package elements are dropped, and
// the size and SHA-256 of the gzip-compressed result, which the rewritten
// repomd.xml lists. The result is spooled to a local temporary file; the
// same source and drop set give the same bytes, so an evicted spool is
// regenerated.
type filtered struct {
	source dataRef
	drop   []bool
	kept   int
	// key names the source and drop set (the spool's cache key).
	key        string
	digest     blob.Digest
	size       int64
	openDigest blob.Digest
	openSize   int64
	// would counts the versions a dry-run repository would have refused.
	would int
}

// href is where the filtered primary is served, named by its digest as
// createrepo names metadata files.
func (f *filtered) href() string { return "repodata/" + f.digest.Hex() + "-primary.xml.gz" }

// index returns vm's parsed primary metadata and its repomd.xml entry.
func (h *site) index(ctx context.Context, vm *verifiedRepomd) (*primaryIndex, dataRef, error) {
	ref, err := vm.primaryRef(h.sha1)
	if err != nil {
		return nil, dataRef{}, err
	}
	idx, err := h.indexes.get(ctx, ref.sumID(), func() (*primaryIndex, error) {
		body, closer, err := h.openPrimary(ctx, ref)
		if err != nil {
			return nil, err
		}
		defer closer.Close()
		return parsePrimaryWith(body, h.sha1)
	})
	return idx, ref, err
}

// openPrimary returns the metadata file ref (primary, or prestodelta)
// decompressed, from the cache or upstream, verified against its listed
// checksum (and open-checksum).
func (h *site) openPrimary(ctx context.Context, ref dataRef) (io.Reader, io.Closer, error) {
	if strings.HasSuffix(ref.href, ".xz") {
		err := decompress.CheckXZ(func() (io.ReadCloser, error) {
			art, err := h.fetchData(ctx, ref)
			if err != nil {
				return nil, err
			}
			return art.Body, nil
		})
		if err != nil {
			return nil, nil, decompressErr(ref.href, err)
		}
	}
	art, err := h.fetchData(ctx, ref)
	if err != nil {
		return nil, nil, err
	}
	dr, err := decompressor(ref.href, art.Body)
	if err != nil {
		_ = art.Body.Close()
		return nil, nil, err
	}
	if c, ok := dr.(io.Closer); ok {
		return newCheckedReader(dr, ref), closers{c, art.Body}, nil
	}
	return newCheckedReader(dr, ref), art.Body, nil
}

// closers closes each of its members, in order, and returns the first error.
type closers []io.Closer

func (cs closers) Close() error {
	var first error
	for _, c := range cs {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// filtered returns vm's primary with the refused versions left out,
// evaluating every version at most once per filterTTL, rule set and set
// of live approvals.
// Refusals (and dry-run findings) are audited when evaluated.
func (h *site) filtered(ctx context.Context, r *http.Request, vm *verifiedRepomd) (*filtered, error) {
	idx, ref, err := h.index(ctx, vm)
	if err != nil {
		return nil, err
	}
	bucket := h.now().Unix() / int64(filterTTL/time.Second)
	// The repository's live approvals are part of the key: one added,
	// changed, revoked or expired shows in the next request, as in the
	// decisions under it (ADR 0052 decision 5), not filterTTL later.
	key := ref.sumID() + "\x00" + h.deps.Policy.RuleSetHash() + "\x00" + h.deps.Policy.ApprovalState(ecosystem, "") +
		"\x00" + strconv.FormatInt(bucket, 10)
	return h.filters.get(ctx, key, func() (*filtered, error) {
		return h.evaluate(ctx, r, idx, ref)
	})
}

// evaluate judges every valid entry of idx with one policy.EvaluateMany
// and sums up the filtered result. Entries stowhouse cannot verify or
// judge are dropped too.
func (h *site) evaluate(ctx context.Context, r *http.Request, idx *primaryIndex, ref dataRef) (*filtered, error) {
	var cs []coord.Coordinates
	var ords []int
	byCoords := map[string]entry{}
	// outside marks the entries upstream.include or upstream.exclude keeps
	// out. They are dropped without an audit event: nobody asked for them.
	outside := make([]bool, len(idx.entries))
	for i, e := range idx.entries {
		if !idx.ok[i] {
			continue
		}
		if _, refused := h.patterns.Refusal(e.name); refused {
			outside[i] = true
			continue
		}
		c := e.coords()
		cs = append(cs, c)
		ords = append(ords, i)
		if _, ok := byCoords[c.String()]; !ok {
			byCoords[c.String()] = e
		}
	}
	results, err := h.deps.Policy.EvaluateMany(ctx, cs, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return versionInfo(byCoords[c.String()]), nil
	}))
	if err != nil {
		return nil, err
	}
	f := &filtered{source: ref, drop: make([]bool, len(idx.entries))}
	for i, ok := range idx.ok {
		f.drop[i] = !ok || outside[i]
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	dryRun := h.deps.Policy.DryRun()
	for k, res := range results {
		if (res.Refused() || format.DryRunWouldRefuse(res)) && h.audited.First(res, h.deps.Policy.RuleSetHash(), h.now()) {
			h.auditDecision(ctx, req, res)
		}
		if dryRun && res.WouldRefuse() {
			f.would++
		}
		if res.Refused() {
			f.drop[ords[k]] = true
		}
	}
	bits := make([]byte, len(f.drop))
	for i, d := range f.drop {
		if !d {
			f.kept++
			bits[i] = 1
		}
	}
	sum := sha256.Sum256(bits)
	f.key = ref.sumID() + "\x00" + hex.EncodeToString(sum[:])
	sp, err := h.spool(ctx, f)
	if err != nil {
		return nil, err
	}
	f.digest, f.size, f.openDigest, f.openSize = sp.digest, sp.size, sp.openDigest, sp.openSize
	return f, nil
}

// spooled is a filtered primary written to a local temporary file.
type spooled struct {
	path       string
	digest     blob.Digest
	size       int64
	openDigest blob.Digest
	openSize   int64
}

// maxGenerations bounds how many filtered primaries a handler generates
// at once; each streams the upstream primary through a decompressor, the
// filter and gzip.
const maxGenerations = 2

// spool returns the file holding f's filtered primary, generating it when
// it is not spooled: concurrent requests for one share one generation,
// and at most maxGenerations run at once. When f already has a digest
// (from an evaluation whose spool was evicted since), the regenerated file
// must match it.
func (h *site) spool(ctx context.Context, f *filtered) (*spooled, error) {
	return h.spools.get(ctx, f.key, func() (*spooled, error) {
		select {
		case h.gen <- struct{}{}:
			defer func() { <-h.gen }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		file, err := os.CreateTemp("", "stowhouse-rpm-primary-*.xml.gz")
		if err != nil {
			return nil, err
		}
		sp := &spooled{path: file.Name()}
		hw := &hashWriter{h: sha256.New()}
		g := *f
		err = h.generate(ctx, io.MultiWriter(file, hw), &g)
		if cerr := file.Close(); err == nil {
			err = cerr
		}
		copy(sp.digest[:], hw.h.Sum(nil))
		sp.size, sp.openDigest, sp.openSize = hw.n, g.openDigest, g.openSize
		if err == nil && !f.digest.IsZero() && (sp.digest != f.digest || sp.size != f.size) {
			err = fmt.Errorf("%w: regenerated primary differs from the one repomd.xml lists", errMalformed)
		}
		if err != nil {
			_ = os.Remove(sp.path)
			return nil, err
		}
		return sp, nil
	})
}

// generate writes f's gzip-compressed primary to w, streaming from the
// verified upstream primary, and sets f's open digest and size.
func (h *site) generate(ctx context.Context, w io.Writer, f *filtered) error {
	body, closer, err := h.openPrimary(ctx, f.source)
	if err != nil {
		return err
	}
	defer closer.Close()
	zw := gzip.NewWriter(w)
	open := &hashWriter{h: sha256.New()}
	if _, err := walkPrimary(body, io.MultiWriter(zw, open), func(i int) bool { return i < len(f.drop) && f.drop[i] }, f.kept, nil); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	copy(f.openDigest[:], open.h.Sum(nil))
	f.openSize = open.n
	return nil
}

// versionInfo is what policy judges an entry by.
func versionInfo(e entry) policy.VersionInfo {
	info := policy.VersionInfo{Coordinates: e.coords(), Published: e.published, ArtifactDigest: sumID(e.digest, e.sha1)}
	if e.license != "" {
		info.Licences = []string{e.license}
	}
	return info
}

// hashWriter hashes and counts what is written to it.
type hashWriter struct {
	h hash.Hash
	n int64
}

func (w *hashWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return w.h.Write(p)
}
