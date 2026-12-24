package helm

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// pushPath is where ChartMuseum's API takes a chart (`helm cm-push`).
const pushPath = "api/charts"

const (
	// filesPage is how many files one query of an index build lists.
	filesPage = 1000
	// listingTTL is how long an unchanged revision marker alone vouches
	// for the stored files being unchanged. The marker moves with every
	// write, but two writes may leave it equal when a clock steps back.
	listingTTL = 30 * time.Second
	// maxFormParts bounds the parts of a ChartMuseum form.
	maxFormParts = 16
)

// HostedHandler serves one hosted Helm chart repository. It is safe for
// concurrent use. Beside what every helm repository answers:
//
//   - PUT <any path>/<chart>-<version>.tgz stores a chart: 201 (200 when
//     it replaced one under allow_redeploy), with the path it is served
//     at. The Chart.yaml in the archive must name the same chart and
//     version. PUT <...>.tgz.prov stores its provenance file, which must
//     state the archive's SHA-256.
//   - POST api/charts is ChartMuseum's API, for `helm cm-push`: a form
//     with the archive as "chart" and an optional "prov".
//   - DELETE charts/<chart>/<chart>-<version>.tgz removes a version with
//     its provenance file, and DELETE of the .prov only that.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger
	now    func() time.Time
	judge  *judge

	mu   sync.Mutex // serializes index builds and guards snap
	snap *snapshot
}

// snapshot is the repository's index for one set of stored files.
type snapshot struct {
	idx      *index
	revision time.Time
	listed   time.Time
	// charts are the charts the index was built from, with what each was
	// built from: the next build reads only the ones that changed.
	charts map[string]builtChart
}

type builtChart struct {
	key   string
	chart *chart
}

// NewHosted returns the handler for repo, a hosted helm repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatHelm {
		return nil, errors.New("helm: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatHelm)
	}
	hr, err := hosted.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger, now: time.Now}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.judge = &judge{repo: repo.Name, deps: deps, log: h.log, now: time.Now}
	return h, nil
}

// apiWriter marks the response of a ChartMuseum API request, whose errors
// helm cm-push reads as JSON.
type apiWriter struct{ http.ResponseWriter }

// Unwrap lets http.ResponseController reach the underlying writer.
func (w apiWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func writeError(w http.ResponseWriter, status int, msg string) {
	if _, ok := w.(apiWriter); ok {
		format.WriteJSONError(w, status, msg)
		return
	}
	format.WriteTextError(w, status, msg)
}

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	c, isChart := parseChartPath(p)
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case p == pushPath:
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(apiWriter{w}, http.StatusMethodNotAllowed, "method not allowed: POST a chart here, and read "+indexFile+" for the charts")
			return
		}
		h.pushForm(apiWriter{w}, r)
	case r.Method == http.MethodPut:
		if !isChart {
			c, ok = parseUploadName(p[strings.LastIndexByte(p, '/')+1:])
			if !ok {
				format.WriteTextError(w, http.StatusBadRequest, "upload a chart as <chart>-<version>.tgz, with a SemVer 2 version, or its provenance file as <chart>-<version>.tgz.prov")
				return
			}
		}
		if c.prov {
			h.putProv(w, r, c)
			return
		}
		h.putChart(w, r, c)
	case read && p == indexFile:
		h.serveIndex(w, r)
	case read && isChart:
		h.serveChart(w, r, c)
	case r.Method == http.MethodDelete && isChart && c.prov:
		h.hosted.DeleteFile(w, r, c.path(), coords(c.name, c.version))
	case r.Method == http.MethodDelete && isChart:
		h.deleteChart(w, r, c)
	case read || r.Method == http.MethodDelete:
		format.WriteTextError(w, http.StatusNotFound, "not found: this repository serves "+indexFile+" and "+chartsDir+"<chart>/<chart>-<version>.tgz")
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// parseUploadName splits <chart>-<version>.tgz, or its .prov, at the first
// '-' that a version follows. A chart whose own name holds "-1.0.0" is
// split wrongly here and then refused, because its Chart.yaml says
// otherwise; it is uploaded to its charts/ path, which names it. A name
// longer than any chart's is refused first: each '-' costs a pass over it.
func parseUploadName(file string) (chartRef, bool) {
	if len(file) > maxNameLen+len("-")+maxVersionLen+len(".tgz")+len(ProvSuffix) {
		return chartRef{}, false
	}
	for i := 0; i < len(file); i++ {
		if file[i] != '-' {
			continue
		}
		if c, ok := parseChartPath(chartsDir + file[:i] + "/" + file); ok {
			return c, true
		}
	}
	return chartRef{}, false
}

// beginUpload is what every upload checks before its body is read.
func (h *HostedHandler) beginUpload(r *http.Request, c chartRef, size int64) error {
	if err := h.hosted.Authorize(r, auth.ActionWrite, c.name); err != nil {
		return err
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	if h.hosted.Redeploy() {
		return nil
	}
	if err := h.hosted.CheckQuota(r.Context(), size); err != nil {
		return err
	}
	return h.hosted.CheckAbsent(r.Context(), c.path())
}

// putChart answers a PUT of a chart archive.
func (h *HostedHandler) putChart(w http.ResponseWriter, r *http.Request, c chartRef) {
	co := coords(c.name, c.version)
	fail := func(err error) { h.hosted.FailUpload(w, r, co, err) }
	if err := h.beginUpload(r, c, cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(r.Context(), r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(r, c, stored, nil)
	if err != nil {
		fail(err)
		return
	}
	h.uploaded(w, c, stored, replaced)
}

// uploaded answers a successful PUT.
func (h *HostedHandler) uploaded(w http.ResponseWriter, c chartRef, stored hosted.Stored, replaced bool) {
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+c.path())
	}
	b, _ := json.Marshal(map[string]string{"path": c.path(), "name": c.name, "version": c.version, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// publish checks the stored archive and publishes it as c, with its
// provenance file prov when there is one.
func (h *HostedHandler) publish(r *http.Request, c chartRef, stored hosted.Stored, prov []byte) (replaced bool, err error) {
	ctx := r.Context()
	co := coords(c.name, c.version)
	rc, _, err := h.deps.Blobs.Get(ctx, stored.Digest)
	if err != nil {
		return false, fmt.Errorf("helm: reading the uploaded chart: %w", err)
	}
	m, err := readChart(rc)
	_ = rc.Close()
	switch {
	case errors.Is(err, errChart):
		return false, hosted.Invalid("%v", err)
	case err != nil:
		return false, err
	case m.Name != c.name || m.Version != c.version:
		msg := fmt.Sprintf("the archive's Chart.yaml is %s %s, but the request names %s %s", m.Name, m.Version, c.name, c.version)
		if chartFile(m.Name, m.Version) == chartFile(c.name, c.version) {
			msg += "; PUT it to " + chartPath(m.Name, m.Version)
		}
		return false, hosted.Invalid("%s", msg)
	}
	if err := h.checkEqualVersion(ctx, c); err != nil {
		return false, err
	}
	files := []meta.HostedFile{stored.File(c.path(), ContentType)}
	if prov != nil {
		f, err := h.storeProv(ctx, c, stored.Digest.Hex(), prov)
		if err != nil {
			return false, err
		}
		files = append(files, f)
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{
		Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: chartFile(c.name, c.version), Licences: m.licences(),
	})
	if err != nil {
		return false, err
	}
	md, err := json.Marshal(m)
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    c.name,
		Version: &meta.HostedVersion{Version: c.version, Metadata: md},
		Files:   files,
		Claim:   true,
		// A replaced chart's provenance file is not the new one's.
		ExactFiles: true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, format.Description{Name: c.name, Version: c.version, Description: m.Description, Keywords: m.Keywords})
	return replaced, nil
}

// checkEqualVersion refuses a version that Helm takes for one that is
// stored: "v1.0.0" and "1.0.0", or two that differ in build metadata.
// Which of them a client got would be chance.
func (h *HostedHandler) checkEqualVersion(ctx context.Context, c chartRef) error {
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, c.name)
	if err != nil {
		return err
	}
	sem, _ := parseVersion(c.version)
	for _, v := range versions {
		if other, ok := parseVersion(v.Version); ok && v.Version != c.version && precedenceKey(other) == precedenceKey(sem) {
			return &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
				Msg: fmt.Sprintf("chart %s %s exists as %s: Helm takes versions that differ in a leading v or in build metadata for one version", c.name, c.version, v.Version)}
		}
	}
	return nil
}

// storeProv checks and stores a provenance file. It must state the
// SHA-256 of its chart, digest: `helm pull --verify` fails otherwise. The
// signature is the client's to check, with the keys it trusts.
func (h *HostedHandler) storeProv(ctx context.Context, c chartRef, digest string, prov []byte) (meta.HostedFile, error) {
	if !bytes.Contains(prov, []byte("sha256:"+digest)) {
		return meta.HostedFile{}, hosted.Invalid("the provenance file does not state the SHA-256 of %s (sha256:%s)", chartFile(c.name, c.version), digest)
	}
	stored, err := h.hosted.Upload(ctx, bytes.NewReader(prov), hosted.Expect{})
	if err != nil {
		return meta.HostedFile{}, err
	}
	c.prov = true
	return stored.File(c.path(), ProvContentType), nil
}

func readProv(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxProvBytes+1))
	if err != nil {
		return nil, hosted.Invalid("reading the provenance file: %v", err)
	}
	if len(b) > maxProvBytes {
		return nil, &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge,
			Msg: fmt.Sprintf("the provenance file is larger than %d bytes", maxProvBytes)}
	}
	return b, nil
}

// putProv answers a PUT of the provenance file of a stored chart.
func (h *HostedHandler) putProv(w http.ResponseWriter, r *http.Request, c chartRef) {
	ctx := r.Context()
	co := coords(c.name, c.version)
	fail := func(err error) { h.hosted.FailUpload(w, r, co, err) }
	if err := h.beginUpload(r, c, cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
		fail(err)
		return
	}
	prov, err := readProv(r.Body)
	if err != nil {
		fail(err)
		return
	}
	archive, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, chartPath(c.name, c.version))
	switch {
	case errors.Is(err, meta.ErrNotFound):
		fail(&hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
			Msg: "upload " + chartFile(c.name, c.version) + " before its provenance file"})
		return
	case err != nil:
		fail(err)
		return
	}
	f, err := h.storeProv(ctx, c, archive.Digest.Hex(), prov)
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:         c.name,
		Version:      &meta.HostedVersion{Version: c.version},
		AddToVersion: true,
		Files:        []meta.HostedFile{f},
		Claim:        true,
	})
	if err != nil {
		fail(err)
		return
	}
	h.uploaded(w, c, hosted.Stored{Digest: f.Digest}, replaced)
}

// pushForm answers ChartMuseum's POST /api/charts. The part's file name
// says which chart it is, so that the push is authorized before any of the
// archive is read; ChartMuseum's other form, the archive as the whole
// body, names nothing and is refused. "?force", which helm cm-push --force
// sends, changes nothing: hosted.deployment says whether a version may be
// replaced.
func (h *HostedHandler) pushForm(w http.ResponseWriter, r *http.Request) {
	var co coord.Coordinates
	fail := func(err error) { h.hosted.FailUpload(w, r, co, err) }
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "multipart/form-data" {
		fail(hosted.Invalid("send the chart as the multipart/form-data field \"chart\", with its file name, or PUT it to %s<chart>/<chart>-<version>.tgz", chartsDir))
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		fail(hosted.Invalid("not a multipart form: %v", err))
		return
	}
	var (
		c      chartRef
		stored *hosted.Stored
		prov   []byte
	)
	for n := 0; ; n++ {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || n == maxFormParts {
			fail(hosted.Invalid("the form is cut short or has more than %d fields", maxFormParts))
			return
		}
		switch part.FormName() {
		case "chart":
			ref, ok := parseUploadName(part.FileName())
			if stored != nil || !ok || ref.prov {
				fail(hosted.Invalid("the form needs one field \"chart\", with the file name <chart>-<version>.tgz and a SemVer 2 version"))
				return
			}
			c, co = ref, coords(ref.name, ref.version)
			if err := h.beginUpload(r, c, meta.UnknownSize); err != nil {
				fail(err)
				return
			}
			s, err := h.hosted.Upload(r.Context(), part, hosted.Expect{})
			if err != nil {
				fail(err)
				return
			}
			stored = &s
		case "prov":
			if prov, err = readProv(part); err != nil {
				fail(err)
				return
			}
		}
	}
	if stored == nil {
		fail(hosted.Invalid("the form has no field \"chart\""))
		return
	}
	if _, err := h.publish(r, c, *stored, prov); err != nil {
		fail(err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"saved":true}` + "\n"))
}

// deleteChart removes a version with its files.
func (h *HostedHandler) deleteChart(w http.ResponseWriter, r *http.Request, c chartRef) {
	co := coords(c.name, c.version)
	if err := h.hosted.Authorize(r, auth.ActionDelete, c.name); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(r.Context(), h.repo, c.name, c.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+c.path())
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	h.hosted.Deleted(r.Context(), r, co, files)
	w.WriteHeader(http.StatusNoContent)
}

// storedVersionInfo is what policy judges a stored version by when it is
// read.
func storedVersionInfo(c *chart, rel *release) policy.VersionInfo {
	return policy.VersionInfo{
		Coordinates: coords(c.name, rel.version), Published: rel.created, ArtifactDigest: rel.digest.String(),
		ArtifactName: chartFile(c.name, rel.version), Licences: rel.licences,
	}
}

// serveIndex answers the index of the stored charts.
func (h *HostedHandler) serveIndex(w http.ResponseWriter, r *http.Request) {
	fail := func(err error) { h.hosted.Fail(w, r, coord.Coordinates{}, err) }
	if err := h.hosted.Authorize(r, auth.ActionRead, ""); err != nil {
		fail(err)
		return
	}
	idx, err := h.index(r.Context())
	if err != nil {
		fail(err)
		return
	}
	tail := indexTail{Generated: idx.generated, ServerInfo: &serverInfo{ContextPath: contextPath(h.deps.BaseURL, h.repo)}}
	v, err := h.judge.view(r, idx, tail, nil, storedVersionInfo)
	if err != nil {
		fail(err)
		return
	}
	body, extra := v.body, strconv.Itoa(v.would)
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), v.would)
	}
	if format.GroupRead(r, h.repo) {
		// The group lists what its own reader may see.
		format.SetList(w.Header(), format.HeaderRefusedVersions, v.refused)
		extra += "\x00" + strings.Join(v.refused, "\x00")
	} else if body, err = readable(v.lines, tail, v.body, func(name string) bool { return h.hosted.CanRead(r, name) }); err != nil {
		fail(err)
		return
	}
	serveIndex(w, r, body, extra)
}

// index returns the index of the files stored now. Builds are serialized:
// concurrent requests after a publish wait for one, which reads the
// versions of the charts that changed only.
func (h *HostedHandler) index(ctx context.Context) (*index, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), buildTimeout)
	defer cancel()
	// Read before the files: a change after it moves it again.
	revision, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	now := h.now()
	if s := h.snap; s != nil && s.revision.Equal(revision) && now.Sub(s.listed) < listingTTL {
		return s.idx, nil
	}
	archives, err := h.archives(ctx)
	if err != nil {
		return nil, err
	}
	next := &snapshot{revision: revision, listed: now, charts: make(map[string]builtChart, len(archives))}
	id := sha256.New()
	fmt.Fprintf(id, "%d", revision.UnixNano())
	b := newIndexBuilder(nil)
	if !revision.IsZero() {
		b.generated = revision.UTC().Format(time.RFC3339Nano)
	}
	for name, files := range archives {
		var kb strings.Builder
		for _, f := range files {
			fmt.Fprintf(&kb, "%s\x00%s\x00%d\x00", f.Version, f.Digest, f.CreatedAt.UnixNano())
		}
		built := builtChart{key: kb.String()}
		if h.snap != nil && h.snap.charts[name].key == built.key {
			built = h.snap.charts[name]
		} else if built.chart, err = h.buildChart(ctx, name, files); err != nil {
			return nil, err
		}
		next.charts[name] = built
		if built.chart != nil {
			b.charts[name] = built.chart
		}
	}
	next.idx = b.finish("")
	for _, c := range next.idx.charts {
		fmt.Fprintf(id, "\x00%s\x00%s", c.name, next.charts[c.name].key)
	}
	next.idx.id = hex.EncodeToString(id.Sum(nil))
	h.snap = next
	return next.idx, nil
}

// archives returns the stored chart archives by chart.
func (h *HostedHandler) archives(ctx context.Context) (map[string][]meta.HostedFile, error) {
	out := map[string][]meta.HostedFile{}
	after := ""
	for {
		page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Prefix: chartsDir, After: after, Limit: filesPage})
		if err != nil {
			return nil, fmt.Errorf("helm: listing charts: %w", err)
		}
		for _, f := range page {
			if c, ok := parseChartPath(f.Path); ok && !c.prov && c.name == f.Name && c.version == f.Version {
				out[f.Name] = append(out[f.Name], f)
			}
		}
		if len(page) < filesPage {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// buildChart reads the stored Chart.yaml metadata of a chart whose
// archives are files.
func (h *HostedHandler) buildChart(ctx context.Context, name string, files []meta.HostedFile) (*chart, error) {
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, name)
	if err != nil {
		return nil, fmt.Errorf("helm: versions of %s: %w", name, err)
	}
	byVersion := make(map[string]meta.HostedVersion, len(versions))
	for _, v := range versions {
		byVersion[v.Version] = v
	}
	b := newIndexBuilder(nil)
	for _, f := range files {
		v, ok := byVersion[f.Version]
		if !ok {
			continue // deleted since; the next request sees it
		}
		var e indexEntry
		if err := json.Unmarshal(v.Metadata, &e.chartMeta); err != nil || e.Name != name || e.Version != v.Version {
			h.log.ErrorContext(ctx, "helm: stored metadata is not a chart's", "repo", h.repo, "coords", coords(name, v.Version).String())
			continue
		}
		e.Created, e.Digest = v.CreatedAt.UTC().Format(time.RFC3339Nano), f.Digest.Hex()
		b.add(name, &e)
	}
	x := b.finish("")
	if len(x.charts) == 0 {
		return nil, nil
	}
	return &x.charts[0], nil
}

// serveChart answers a stored chart archive or provenance file.
func (h *HostedHandler) serveChart(w http.ResponseWriter, r *http.Request, c chartRef) {
	ctx := r.Context()
	co := coords(c.name, c.version)
	if err := h.hosted.Authorize(r, auth.ActionRead, c.name); err != nil {
		h.hosted.Fail(w, r, co, err)
		return
	}
	v, err := h.deps.Hosted.GetHostedVersion(ctx, h.repo, c.name, c.version)
	var f meta.HostedFile
	if err == nil {
		f, err = h.deps.Hosted.GetHostedFile(ctx, h.repo, c.path())
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+c.path())
		return
	case err != nil:
		h.hosted.Fail(w, r, co, err)
		return
	}
	info := policy.VersionInfo{Coordinates: co, Published: v.CreatedAt, Licences: StoredLicences(v.Metadata), ArtifactName: chartFile(c.name, c.version)}
	if !c.prov {
		info.ArtifactDigest = f.Digest.String()
	}
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(c, res) })
	if !ok {
		return
	}
	format.Sandbox(w.Header())
	h.hosted.ServeJudged(w, r, f, co, res)
}
