package rpm

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/format"
)

// What a client's mirrorlist= and metalink= point at, below a site.
const (
	mirrorlistFile = "mirrorlist"
	metalinkFile   = "metalink"
)

// baseURL is the absolute URL of the site as clients reach it, without a
// trailing slash: the one mirror stowhouse names.
func (h *site) baseURL(r *http.Request) string {
	return format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo) + strings.TrimSuffix("/"+h.prefix, "/")
}

// serveMirrorlist answers a dnf mirrorlist: one line, this site. It lets
// a .repo file keep mirrorlist= with only its host changed. The site's
// repomd.xml must verify first, so a path upstream does not have is an
// error rather than a mirror that then fails.
func (h *site) serveMirrorlist(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if _, err := h.repomd(ctx); err != nil {
		h.failed(ctx, w, repomdFile, err)
		return
	}
	body := []byte(h.baseURL(r) + "/\n")
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}

// serveMetalink answers a metalink (version 3, as MirrorManager writes
// it and librepo reads it) for repomd.xml: its size and SHA-256 and
// SHA-512 as this site serves it now, and one mirror, this site. dnf
// then checks the repomd.xml it downloads against those hashes.
//
// With filter_metadata the served repomd.xml changes when a verdict does
// (at most once per filterTTL), so a client holding an older metalink
// sees a mismatch and fetches the metalink again, as it does when a
// mirror is out of date.
func (h *site) serveMetalink(w http.ResponseWriter, r *http.Request) {
	body, _, _, ok := h.servedRepomd(w, r)
	if !ok {
		return
	}
	vm, err := h.repomd(r.Context())
	if err != nil {
		h.failed(r.Context(), w, repomdFile, err)
		return
	}
	u := h.baseURL(r) + "/" + repomdFile
	scheme, _, _ := strings.Cut(u, "://")
	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<metalink version="3.0" xmlns="http://www.metalinker.org/" xmlns:mm0="http://fedorahosted.org/mirrormanager" type="dynamic" generator="stowhouse">` + "\n")
	b.WriteString(" <files>\n  <file name=\"repomd.xml\">\n")
	if vm.newest > 0 {
		fmt.Fprintf(&b, "   <mm0:timestamp>%d</mm0:timestamp>\n", vm.newest)
	}
	fmt.Fprintf(&b, "   <size>%d</size>\n   <verification>\n    <hash type=\"sha256\">%x</hash>\n    <hash type=\"sha512\">%x</hash>\n   </verification>\n",
		len(body), sha256.Sum256(body), sha512.Sum512(body))
	b.WriteString("   <resources maxconnections=\"1\">\n    <url protocol=\"" + scheme + "\" type=\"" + scheme + "\" preference=\"100\">")
	if err := xml.EscapeText(&b, []byte(u)); err != nil {
		h.internalError(r.Context(), w, "write metalink", err)
		return
	}
	b.WriteString("</url>\n   </resources>\n  </file>\n </files>\n</metalink>\n")
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", "application/metalink+xml")
	format.Sandbox(hdr)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b.Bytes()))
}
