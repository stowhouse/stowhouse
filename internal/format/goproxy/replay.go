package goproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/hosted"
)

// Migration (ADR 0074) stores the module zips of another server in a
// hosted repository as an upload of them would have been stored.

// Content types of a stored module zip and go.mod.
const (
	ZipContentType = zipContentType
	ModContentType = modContentType
)

// MaxZipBytes is the largest module zip the go command accepts.
const MaxZipBytes = maxZipBytes

// ErrReplay is wrapped by the errors of ReadReplayedZip that are about the
// module, not about the blob store.
var ErrReplay = errors.New("goproxy: the module version cannot be stored")

// VersionFile is a file of a module version by its path below a GOPROXY
// root.
type VersionFile struct {
	Module, Version string
	// Ext is ".info", ".mod" or ".zip".
	Ext string
}

// ParseVersionFile reads path, "<module>/@v/<version>.<ext>" with the
// module and version case-encoded as a GOPROXY serves them. ok is false for
// anything else, a +incompatible version included: a hosted repository
// takes none.
func ParseVersionFile(path string) (VersionFile, bool) {
	rt, err := parsePath("/" + path)
	if err != nil || !rt.canonical || strings.HasSuffix(rt.version, "+incompatible") {
		return VersionFile{}, false
	}
	ext := map[routeKind]string{routeInfo: ".info", routeMod: ".mod", routeZip: ".zip"}[rt.kind]
	return VersionFile{Module: rt.module, Version: rt.version, Ext: ext}, ext != ""
}

// ReadReplayedZip checks the stored module zip d of mod at ver as an
// upload is checked, and returns its go.mod and the version's stored
// metadata.
func ReadReplayedZip(ctx context.Context, blobs blob.Store, d blob.Digest, mod, ver string) (gomod, metadata []byte, err error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, nil, fmt.Errorf("goproxy: reading %s: %w", d, err)
	}
	f, size, err := spool(rc, maxZipBytes)
	_ = rc.Close()
	switch {
	case errors.Is(err, errSpoolTooLarge):
		return nil, nil, fmt.Errorf("%w: a module zip is at most %d bytes, the go command's limit", ErrReplay, int64(maxZipBytes))
	case err != nil:
		return nil, nil, fmt.Errorf("goproxy: reading %s: %w", d, err)
	}
	defer discard(f)
	if gomod, err = checkModuleZip(f, size, mod, ver); err != nil {
		return nil, nil, replayError(err)
	}
	var md hostedVersion
	if md.H1, err = hashZip(ctx, f, size); err != nil {
		if ctx.Err() != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %w", ErrReplay, err)
	}
	if md.ModH1, err = hashMod(bytes.NewReader(gomod), int64(len(gomod))); err != nil {
		return nil, nil, err
	}
	metadata, err = json.Marshal(md)
	return gomod, metadata, err
}

// replayError is err as ErrReplay when an upload would be answered with it.
func replayError(err error) error {
	if he, ok := errors.AsType[*hosted.Error](err); ok {
		return fmt.Errorf("%w: %s", ErrReplay, he.Msg)
	}
	return err
}
