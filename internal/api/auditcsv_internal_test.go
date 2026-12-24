package api

import (
	"encoding/csv"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

func TestCSVText(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "left-pad": "left-pad", "1.0.0-rc+1": "1.0.0-rc+1", "=1": "'=1", "+1": "'+1", "-1": "'-1", "@a/b": "'@a/b",
		"\t=1": "'\t=1", "\r=1": "'\r=1", "\n=1": "'\n=1", "＝1": "'＝1", "＠a": "'＠a", "a =1": "a =1", "'=1": "'=1",
	} {
		if got := csvText(in); got != want {
			t.Errorf("csvText(%q) = %q, want %q", in, got, want)
		}
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write([]string{csvText("=HYPERLINK(\"x\";\"y\"),=2")})
	w.Flush()
	if b.String() != "\"'=HYPERLINK(\"\"x\"\";\"\"y\"\"),=2\"\n" {
		t.Errorf("row %q", b.String())
	}
}

// TestAuditExportsAreBounded: with every slot taken an export is refused
// at once, and says when to come back.
func TestAuditExportsAreBounded(t *testing.T) {
	h := &Handler{log: slog.New(slog.DiscardHandler), auditExports: make(chan struct{}, 1)}
	h.auditExports <- struct{}{}
	w := httptest.NewRecorder()
	h.exportAudit(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, Prefix+"audit?format=csv", nil), session.Identity{}, AuditQuery{})
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), `"busy"`) {
		t.Errorf("answer %d %v %s", w.Code, w.Header(), w.Body)
	}
}

// TestReportExportsAreBounded: as for the audit log, whose exports have
// their own slots.
func TestReportExportsAreBounded(t *testing.T) {
	h := &Handler{log: slog.New(slog.DiscardHandler), reportExports: make(chan struct{}, 1)}
	h.reportExports <- struct{}{}
	for path, fn := range map[string]func(http.ResponseWriter, *http.Request, session.Identity){"licences": h.listLicences,
		"licences/components": h.listLicensed, "vulnerabilities": h.listVulnerabilities, "vulnerabilities/proxied": h.listProxiedVulnerabilities} {
		w := httptest.NewRecorder()
		fn(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, Prefix+path+"?format=csv", nil), session.Identity{})
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), `"busy"`) {
			t.Errorf("%s: answer %d %v %s", path, w.Code, w.Header(), w.Body)
		}
	}
}

// TestStoredLicences: every ecosystem the store counts declarations of has
// a reader for them.
func TestStoredLicences(t *testing.T) {
	if len(storedLicences) != len(meta.LicenceEcosystems) {
		t.Errorf("%d readers, %d ecosystems", len(storedLicences), len(meta.LicenceEcosystems))
	}
	for _, e := range meta.LicenceEcosystems {
		if storedLicences[e] == nil {
			t.Errorf("nothing reads what %s declares", e)
		}
	}
}
