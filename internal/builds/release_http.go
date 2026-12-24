package builds

import (
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/promote"
)

const (
	// ReleasesPath lists releases.
	ReleasesPath = "/api/v1/releases"
	// ReleasePath is one release; a name with a '/' has it as %2F.
	ReleasePath = ReleasesPath + "/{name}/{version}"
)

func (h *Handler) releaseRoutes() map[string]func(http.ResponseWriter, *http.Request, Caller) error {
	return map[string]func(http.ResponseWriter, *http.Request, Caller) error{
		"GET " + ReleasesPath:                 h.releaseList,
		"GET " + ReleasePath:                  h.releaseGet,
		"PUT " + ReleasePath:                  h.releasePut,
		"GET " + ReleasePath + "/manifest":    h.releaseManifest,
		"GET " + ReleasePath + "/signature":   h.releaseSignature,
		"POST " + ReleasePath + "/promotions": h.releasePromote,
	}
}

type releaseJSON struct {
	Name       string                 `json:"name"`
	Version    string                 `json:"version"`
	CreatedAt  time.Time              `json:"created_at"`
	CreatedBy  string                 `json:"created_by,omitempty"`
	Signed     *bool                  `json:"signed,omitempty"`
	Entries    []artifactJSON         `json:"entries"`
	Hidden     int                    `json:"hidden_entries,omitempty"`
	Promotions []releasePromotionJSON `json:"promotions,omitempty"`
}

type releasePromotionJSON struct {
	ID         int64               `json:"id"`
	PromotedAt time.Time           `json:"promoted_at"`
	PromotedBy string              `json:"promoted_by,omitempty"`
	Versions   []releaseTargetJSON `json:"versions"`
	Hidden     int                 `json:"hidden_versions,omitempty"`
}

type releaseTargetJSON struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Package     string `json:"package"`
	Version     string `json:"version,omitempty"`
	PromotionID int64  `json:"promotion_id,omitempty"`
}

func toRelease(v ReleaseView) releaseJSON {
	out := releaseJSON{Name: v.Name, Version: v.Version, CreatedAt: v.CreatedAt, CreatedBy: v.CreatedBy, Entries: toArtifacts(v.Entries), Hidden: v.Hidden}
	if len(v.Manifest) > 0 { // Not in a list, nor for who may not read it.
		signed := len(v.Signatures) > 0
		out.Signed = &signed
	}
	for _, p := range v.Promotions {
		j := releasePromotionJSON{ID: p.ID, PromotedAt: p.Time, PromotedBy: p.Actor, Versions: make([]releaseTargetJSON, len(p.Targets)), Hidden: p.Hidden}
		for i, t := range p.Targets {
			j.Versions[i] = releaseTargetJSON{From: t.Entry.Repo, To: t.To, Package: t.Entry.Name, Version: t.Entry.Version, PromotionID: t.PromotionID}
		}
		out.Promotions = append(out.Promotions, j)
	}
	return out
}

func (h *Handler) releaseGet(w http.ResponseWriter, r *http.Request, c Caller) error {
	v, err := h.o.Releases.Get(r.Context(), c, r.PathValue("name"), r.PathValue("version"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, toRelease(v))
	return nil
}

func (h *Handler) releasePut(w http.ResponseWriter, r *http.Request, c Caller) error {
	var d ReleaseDocument
	if err := readBody(w, r, MaxDocumentBytes, &d); err != nil {
		return err
	}
	v, created, err := h.o.Releases.Create(r.Context(), c, r.PathValue("name"), r.PathValue("version"), d)
	if err != nil {
		return err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, toRelease(v))
	return nil
}

// ParseReleaseList reads the parameters of a list: name, before and limit. An
// unknown one is an error, as for ParseList.
func ParseReleaseList(r *http.Request) (name string, before int64, limit int, err error) {
	f, err := ParseList(r)
	if err == nil && f.Artifact != nil {
		err = fail(ErrInvalid, "the parameters are name, before and limit")
	}
	return f.Name, f.Before, f.Limit, err
}

func (h *Handler) releaseList(w http.ResponseWriter, r *http.Request, c Caller) error {
	name, before, limit, err := ParseReleaseList(r)
	if err != nil {
		return err
	}
	vs, next, err := h.o.Releases.List(r.Context(), c, name, before, limit)
	if err != nil {
		return err
	}
	out := struct {
		Releases   []releaseJSON `json:"releases"`
		NextBefore int64         `json:"next_before,omitempty"`
	}{make([]releaseJSON, len(vs)), next}
	for i, v := range vs {
		out.Releases[i] = toRelease(v)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (h *Handler) releaseManifest(w http.ResponseWriter, r *http.Request, c Caller) error {
	b, _, err := h.o.Releases.Manifest(r.Context(), c, r.PathValue("name"), r.PathValue("version"))
	if err != nil {
		return err
	}
	WriteReleaseFile(w, "release.json", b)
	return nil
}

func (h *Handler) releaseSignature(w http.ResponseWriter, r *http.Request, c Caller) error {
	_, b, err := h.o.Releases.Manifest(r.Context(), c, r.PathValue("name"), r.PathValue("version"))
	switch {
	case err != nil:
		return err
	case len(b) == 0:
		return fail(ErrNotFound, "the release is not signed: the server had no releases.signing_key_envs when it was made")
	}
	WriteReleaseFile(w, "release.sig", b)
	return nil
}

// WriteReleaseFile answers with b, the stored bytes of a manifest or its
// signatures, to be saved as name.
func WriteReleaseFile(w http.ResponseWriter, name string, b []byte) {
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b) //nolint:gosec // JSON of the store, sent as an attachment and never sniffed.
}

func (h *Handler) releasePromote(w http.ResponseWriter, r *http.Request, c Caller) error {
	var p ReleaseRoutes
	if err := readBody(w, r, maxPromotionBytes, &p); err != nil {
		return err
	}
	answer := promote.LongRequest(w)
	ps, id, err := h.o.Releases.Promote(r.Context(), c, r.PathValue("name"), r.PathValue("version"), p)
	answer()
	if ps == nil {
		return err
	}
	vs, _ := h.versions(r, ps)
	out := struct {
		// ID is the release's promotion, 0 when there was nothing to do.
		ID       int64         `json:"id,omitempty"`
		Error    string        `json:"error,omitempty"`
		Code     string        `json:"code,omitempty"`
		Versions []versionJSON `json:"versions"`
	}{ID: id, Versions: vs}
	status := http.StatusOK
	if err != nil {
		status, out.Code = promoteCode(err)
		out.Error = "nothing was promoted: versions says what stands in the way"
		if !anyFailed(ps) {
			_, msg := h.promoteStatus(r, err)
			out.Error = "nothing was promoted: " + msg
		}
	}
	writeJSON(w, status, out)
	return nil
}

func anyFailed(ps []Promoted) bool {
	for _, p := range ps {
		if p.Err != nil {
			return true
		}
	}
	return false
}
