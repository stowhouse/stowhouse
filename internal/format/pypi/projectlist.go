package pypi

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// The list of all projects at /simple/ (PEP 503, PEP 691). A hosted
// repository and a group list what they have. A proxy passes on its
// upstream's list when pypi.project_list says so (ADR 0104): PyPI's has
// close to a million names in 48 MB, so it is read, filtered and written as
// a stream that holds one batch of names, whatever its length.

const (
	// projectListKey is the cache key of the upstream's project list. It
	// is not under "simple/", where the keys name projects.
	projectListKey = "projects"
	// maxProjectList bounds the upstream's project list, at some five
	// times the size of PyPI's.
	maxProjectList = 256 << 20
	// projectListBatch is how many names the rules are asked about at once.
	projectListBatch = 1000
	// maxProjectEntry bounds one name written.
	maxProjectEntry = 256
)

// noProjectList is the 404 of a proxy that does not serve the list.
const noProjectList = "this repository does not serve the list of all projects (pypi.project_list is off); request /simple/<project>/"

// setPageType sets the Content-Type of a page in media.
func setPageType(hdr http.Header, media string) {
	if media == mediaHTML {
		media += "; charset=utf-8"
	}
	hdr.Set("Content-Type", media)
}

// listWriter writes one representation of a project list.
type listWriter interface {
	begin() error
	project(name string) error
	finish() error
}

// newListWriter returns the listWriter of media that writes to w, linking
// each project below base, the repository's URL.
func newListWriter(w io.Writer, media, base string) listWriter {
	if media == mediaJSON {
		return &jsonList{enc: jsontext.NewEncoder(w)}
	}
	return &htmlList{h: newHTMLWriter(w), base: base}
}

type jsonList struct{ enc *jsontext.Encoder }

func (l *jsonList) begin() error {
	e := &tokens{enc: l.enc}
	e.write(jsontext.BeginObject, jsontext.String("meta"), jsontext.BeginObject,
		jsontext.String("api-version"), jsontext.String(apiVersion), jsontext.EndObject,
		jsontext.String("projects"), jsontext.BeginArray)
	return e.err
}

func (l *jsonList) project(name string) error {
	e := &tokens{enc: l.enc}
	e.write(jsontext.BeginObject, jsontext.String("name"), jsontext.String(name), jsontext.EndObject)
	return e.err
}

func (l *jsonList) finish() error {
	e := &tokens{enc: l.enc}
	e.write(jsontext.EndArray, jsontext.EndObject)
	return e.err
}

type htmlList struct {
	h    *htmlWriter
	base string
}

func (l *htmlList) begin() error {
	l.h.put("<!DOCTYPE html>\n<html>\n  <head>\n",
		`    <meta name="pypi:repository-version" content="`, apiVersion, "\">\n",
		"    <title>Simple index</title>\n  </head>\n  <body>\n")
	return l.h.err
}

func (l *htmlList) project(name string) error {
	l.h.put(`    <a href="`, html.EscapeString(l.base+projectPath(name)), `">`, html.EscapeString(name), "</a><br />\n")
	return l.h.err
}

func (l *htmlList) finish() error { return l.h.finish() }

// serveProjects answers /simple/ of a proxy: the upstream's list without
// the names it refuses for the name alone: by its upstream patterns and by a
// dependency-confusion rule (policy.Engine.RefusedNames). What other rules
// say of the versions of a project is not known without its page, so a
// project all of whose versions are refused is listed. A group's read is
// answered as if the list were off: the group lists what its hosted members
// have, and merging holds the whole of every member's answer.
func (h *Handler) serveProjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !h.projectList || format.GroupRead(r, h.repo) {
		format.WriteTextError(w, http.StatusNotFound, noProjectList)
		return
	}
	media, ok := negotiated(w, r)
	if !ok {
		return
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:      projectListKey,
		URL:      "/simple/",
		Header:   http.Header{"Accept": {mediaJSON}},
		MaxBytes: maxProjectList,
	})
	if errors.Is(err, upstream.ErrNotFound) {
		format.WriteTextError(w, http.StatusNotFound, "the upstream of this repository has no list of projects; request /simple/<project>/")
		return
	}
	if err != nil {
		h.upstreamFailed(ctx, w, "the project list", err)
		return
	}
	defer doc.Body.Close()

	base := format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo)
	hdr := w.Header()
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
	hdr.Set("Cache-Control", "no-cache")
	setPageType(hdr, media)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	// Until the first 64 KiB are complete nothing is sent, so an upstream
	// that answers something else gets the client an error.
	sent := &sentWriter{w: w}
	out := bufio.NewWriterSize(sent, 64<<10)
	err = h.filterProjects(ctx, doc.Body, newListWriter(out, media, base))
	if err == nil {
		err = out.Flush()
	}
	switch {
	case err == nil:
	case sent.n > 0:
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "pypi: project list failed mid-response", "repo", h.repo, "err", err)
		}
		panic(http.ErrAbortHandler)
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "pypi: malformed upstream project list", "repo", h.repo, "content_type", doc.ContentType, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "the upstream's project list is not a valid PEP 691 JSON document")
	case ctx.Err() == nil:
		h.log.ErrorContext(ctx, "pypi: project list", "repo", h.repo, "err", err)
		format.WriteTextError(w, http.StatusInternalServerError, "internal error")
	}
}

// sentWriter counts what reaches w.
type sentWriter struct {
	w io.Writer
	n int64
}

func (c *sentWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// filterProjects writes the projects of the PEP 691 project list in body
// that the repository serves to out, normalized. Entries that are not a
// project name are passed over.
func (h *Handler) filterProjects(ctx context.Context, body io.Reader, out listWriter) error {
	if err := out.begin(); err != nil {
		return err
	}
	batch := make([]string, 0, projectListBatch)
	flush := func() error {
		refused, err := h.deps.Policy.RefusedNames(ctx, config.FormatPyPI, batch)
		if err != nil {
			return fmt.Errorf("pypi: dependency-confusion rules: %w", err)
		}
		for _, name := range batch {
			if refused[name] {
				continue
			}
			if err := out.project(name); err != nil {
				return err
			}
		}
		batch = batch[:0]
		return ctx.Err()
	}
	dec := newDecoder(body)
	var haveMeta, haveProjects bool
	err := members(dec, func(name string) error {
		switch name {
		case "meta":
			haveMeta = true
			return (&summary{}).scanMeta(dec)
		case "projects":
			haveProjects = true
			return elements(dec, func() error {
				raw, err := dec.ReadValue()
				if err != nil {
					return err
				}
				var p struct {
					Name string `json:"name"`
				}
				if err := json.Unmarshal(raw, &p); err != nil {
					return fmt.Errorf("%w: project: %w", errMalformed, err)
				}
				if len(p.Name) > maxProjectEntry || !validProject(p.Name) {
					return nil
				}
				project := normalize(p.Name)
				if _, refused := h.patterns.Refusal(project); refused {
					return nil
				}
				if batch = append(batch, project); len(batch) == projectListBatch {
					return flush()
				}
				return nil
			})
		}
		return dec.SkipValue()
	})
	if err != nil {
		return err
	}
	if err := end(dec); err != nil {
		return err
	}
	if !haveMeta || !haveProjects {
		return fmt.Errorf("%w: no meta.api-version or no projects", errMalformed)
	}
	if err := flush(); err != nil {
		return err
	}
	return out.finish()
}
