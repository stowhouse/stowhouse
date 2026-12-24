package apt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// sourcePath is where a source package's file is stored in dist and
// component: next to the packages' pool paths (see HostedHandler.place).
func (h *HostedHandler) sourcePath(dist, component, source, name string) string {
	p := poolDir(component, source) + "/" + name
	if dist == h.dists[0] {
		return p
	}
	return "pool/" + dist + strings.TrimPrefix(p, "pool")
}

// listDir calls fn with every stored file whose path starts with prefix,
// until fn returns false.
func (h *HostedHandler) listDir(ctx context.Context, prefix string, fn func(meta.HostedFile) bool) error {
	after := ""
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Prefix: prefix, After: after, Limit: indexListPage})
		if err != nil {
			return fmt.Errorf("apt: listing %s: %w", prefix, err)
		}
		for _, f := range page {
			if !fn(f) {
				return nil
			}
		}
		if len(page) < indexListPage {
			return nil
		}
		after = page[len(page)-1].Path
	}
}

// readDsc reads and parses the stored .dsc d. A file that is not a usable
// .dsc is an error wrapping errDeb.
func (h *HostedHandler) readDsc(ctx context.Context, d blob.Digest) (dsc, error) {
	rc, _, err := h.deps.Blobs.Get(ctx, d)
	if err != nil {
		return dsc{}, fmt.Errorf("apt: reading %s: %w", d, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxDscBytes+1))
	if err != nil {
		return dsc{}, fmt.Errorf("apt: reading %s: %w", d, err)
	}
	return parseDsc(b)
}

// uploadSource answers a PUT of a file of a source package: the .dsc,
// which names the package and version, or one of the files it lists. The
// .dsc goes first: a file is accepted only when a .dsc of its source
// package already stored in the same distribution and component lists it
// with this size and SHA-256, and it is stored in that .dsc's version
// (ADR 0060). The source package is listed in Sources once the .dsc and
// every file it lists are stored.
func (h *HostedHandler) uploadSource(w http.ResponseWriter, r *http.Request, segs []string, name, src string, isDsc bool) {
	ctx := r.Context()
	c := coords(src, "")
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, src); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	dist, component, err := h.uploadPlace(segs)
	if err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	file := h.sourcePath(dist, component, src, name)
	if isDsc {
		if err := h.hosted.CheckAbsent(ctx, file); err != nil {
			fail(err)
			return
		}
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(ctx, r.ContentLength); err != nil {
			fail(err)
			return
		}
	}
	stored, err := h.hosted.Upload(ctx, r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	var version string
	var publish meta.HostedPublish
	if isDsc {
		d, err := h.readDsc(ctx, stored.Digest)
		if errors.Is(err, errDeb) {
			err = hosted.Invalid("%v", err)
		}
		if err != nil {
			fail(err)
			return
		}
		if d.Source != src || name != dscFileName(d.Source, d.Version) {
			fail(hosted.Invalid("the file name %s does not match the .dsc's Source and Version (%s)", name, dscFileName(d.Source, d.Version)))
			return
		}
		md, _ := json.Marshal(map[string]string{"source": d.text})
		version = d.Version
		publish.Version = &meta.HostedVersion{Version: d.Version, Metadata: md}
	} else {
		d, err := h.owningDsc(ctx, path.Dir(file), name, stored)
		if err != nil {
			fail(err)
			return
		}
		version = d.Version
		publish.Version = &meta.HostedVersion{Version: d.Version}
		prev, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, file)
		switch {
		case err == nil && prev.Digest == stored.Digest:
			// A file shared by two revisions is uploaded for each: the
			// second upload of the same bytes is answered as the first
			// was, whatever the deployment policy.
			h.sourceAnswer(w, http.StatusOK, file, src, version, dist, component, stored, nil)
			return
		case err != nil && !errors.Is(err, meta.ErrNotFound):
			fail(err)
			return
		case err == nil:
			// The path holds other bytes: a conflict unless redeploying.
			if err := h.hosted.CheckAbsent(ctx, file); err != nil {
				fail(err)
				return
			}
		}
	}
	c = coords(src, version)
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: stored.Digest.String(), ArtifactName: name})
	if err != nil {
		fail(err)
		return
	}
	var prevFile meta.HostedFile
	if isDsc && h.hosted.Redeploy() {
		if prevFile, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, file); err != nil && !errors.Is(err, meta.ErrNotFound) {
			fail(err)
			return
		}
	}
	publish.Name = src
	publish.AddToVersion = true
	publish.Files = []meta.HostedFile{stored.File(file, fileContentType(name))}
	publish.Claim = true
	replaced, err := h.hosted.Publish(ctx, r, c, publish, check)
	if err != nil {
		fail(err)
		return
	}
	if replaced && prevFile.Version != "" && prevFile.Version != version {
		h.hosted.DropEmptyVersion(r, coords(src, prevFile.Version))
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+file)
	}
	var missing []string
	if isDsc {
		missing = h.missingFiles(ctx, file)
	}
	h.sourceAnswer(w, status, file, src, version, dist, component, stored, missing)
}

// sourceAnswer writes the JSON a source package upload is answered with.
func (h *HostedHandler) sourceAnswer(w http.ResponseWriter, status int, file, src, version, dist, component string, stored hosted.Stored, missing []string) {
	m := map[string]any{"path": file, "package": src, "version": version, "architecture": "source", "sha256": stored.Digest.Hex(),
		"distribution": dist, "component": component}
	if len(missing) > 0 {
		m["missing"] = missing
	}
	b, _ := json.Marshal(m)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// owningDsc finds the .dsc in dir, the directory of the file to store as
// name with the bytes stored, that lists the file with this size and
// SHA-256, and returns it: the newest one when several revisions list it.
// No .dsc listing it, or the file differing from what it lists, is an
// Invalid error that says what to do.
func (h *HostedHandler) owningDsc(ctx context.Context, dir, name string, stored hosted.Stored) (dsc, error) {
	var best dsc
	var bestFile meta.HostedFile
	var differs string
	err := h.listDir(ctx, dir+"/", func(f meta.HostedFile) bool {
		if !strings.HasSuffix(f.Path, ".dsc") || path.Dir(f.Path) != dir {
			return true
		}
		d, err := h.readDsc(ctx, f.Digest)
		if err != nil {
			h.log.ErrorContext(ctx, "apt: unusable .dsc skipped", "repo", h.repo, "path", f.Path, "err", err)
			return true
		}
		want, ok := d.lists(name)
		switch {
		case !ok:
		case want.sha256 != stored.Digest.Hex() || want.size != stored.Size:
			differs = f.Path
		case bestFile.Path == "" || f.CreatedAt.After(bestFile.CreatedAt):
			best, bestFile = d, f
		}
		return true
	})
	switch {
	case err != nil:
		return dsc{}, err
	case bestFile.Path != "":
		return best, nil
	case differs != "":
		return dsc{}, hosted.Invalid("%s is not the file %s lists under that name (its size or SHA-256 differs)", name, path.Base(differs))
	}
	return dsc{}, hosted.Invalid("no .dsc in this distribution and component lists %s: upload the source package's .dsc first, then the files it lists", name)
}

// missingFiles returns the files the .dsc stored at dscPath lists that
// are not stored next to it with the listed size and SHA-256, so that a
// client uploading a source package sees what is left to upload.
func (h *HostedHandler) missingFiles(ctx context.Context, dscPath string) []string {
	dir := path.Dir(dscPath)
	have := map[string]meta.HostedFile{}
	if err := h.listDir(ctx, dir+"/", func(f meta.HostedFile) bool {
		if path.Dir(f.Path) == dir {
			have[path.Base(f.Path)] = f
		}
		return true
	}); err != nil {
		return nil
	}
	f, ok := have[path.Base(dscPath)]
	if !ok {
		return nil
	}
	d, err := h.readDsc(ctx, f.Digest)
	if err != nil {
		return nil
	}
	var missing []string
	for _, want := range d.files {
		if got, ok := have[want.name]; !ok || got.Size != want.size || got.Digest.Hex() != want.sha256 {
			missing = append(missing, want.name)
		}
	}
	slices.Sort(missing)
	return missing
}
