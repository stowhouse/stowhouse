package format

import "net/http"

// Sandbox sets the headers that keep a browser from running a served file
// or document on this origin, which the UI and the admin API share:
// upstream or an uploader wrote it (or what it was generated from), and it
// may be HTML, SVG or XML, which a browser would otherwise render, scripts
// in XHTML-namespaced elements included. Call it before answering a 304 as
// well: a browser applies a 304's headers to the response it cached.
func Sandbox(hdr http.Header) {
	hdr.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	hdr.Set("X-Content-Type-Options", "nosniff")
}
