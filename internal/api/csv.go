package api

import (
	"encoding/csv"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// maxReportExports is how many CSV exports of licences and findings one
	// replica writes at once, beside those of the audit log.
	maxReportExports = 4
	// reportExportPage is how many rows of one of those are read at once.
	reportExportPage = 1000
	// csvExportWrite is how long a client may take to read one page. It
	// replaces the endpoints' deadline for the whole answer.
	csvExportWrite = time.Minute
)

// csvText makes s safe to open in a spreadsheet, which runs a cell that
// starts like a formula: clients choose names and versions. Such a cell
// gets an apostrophe in front, which spreadsheets take as "this is text".
func csvText(s string) string {
	if s == "" {
		return s
	}
	for _, p := range []string{"=", "+", "-", "@", "\t", "\r", "\n", "＝", "＋", "－", "＠"} {
		if strings.HasPrefix(s, p) {
			return "'" + s
		}
	}
	return s
}

// csvTime is t as an export writes it, "" for the zero time.
func csvTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// csvList is a cell of several values.
func csvList(l []string) string { return csvText(strings.Join(l, ", ")) }

// csvFormat reads the format parameter of a listing that also comes as
// CSV, and reports whether it is asked for as that. An export has no
// pages: it takes none of the paging parameters.
func csvFormat(q url.Values, paging ...string) (bool, error) {
	switch q.Get("format") {
	case "", "json":
		return false, nil
	case "csv":
	default:
		return false, &InvalidError{Field: "format", Msg: "must be json or csv"}
	}
	if slices.ContainsFunc(paging, q.Has) {
		// Ignoring it would answer with more than was asked for.
		return false, &InvalidError{Field: "format", Msg: "csv has no pages: leave out " + strings.Join(paging, " and ")}
	}
	return true, nil
}

// csvExport describes one kind of CSV answer.
type csvExport struct {
	// name is in the file's name and the log, what in the answer to one
	// export too many.
	name, what string
	// header are the columns. Columns may be added at the end.
	header []string
	// slots holds one value for each export that runs.
	slots chan struct{}
}

// reportCSV is an export of licences or findings.
func (h *Handler) reportCSV(name string, header []string) csvExport {
	return csvExport{name: name, what: "licences and findings", header: header, slots: h.reportExports}
}

// exportCSV answers with the rows write passes to its argument, page by
// page, as they come: it holds one page in memory. The rows' texts are
// csvText's. A failure after the first page cuts the connection, so that
// half an export is not taken for all of it.
func (h *Handler) exportCSV(w http.ResponseWriter, r *http.Request, x csvExport, write func(page func(rows [][]string) error) error) {
	select {
	case x.slots <- struct{}{}:
		defer func() { <-x.slots }()
	default:
		w.Header().Set("Retry-After", "30")
		writeError(w, Problem{Status: http.StatusTooManyRequests, Message: "too many exports of " + x.what + " are running; try again later", Code: CodeBusy})
		return
	}
	rc := http.NewResponseController(w)
	cw := csv.NewWriter(w)
	started := false
	err := write(func(rows [][]string) error {
		_ = rc.SetWriteDeadline(time.Now().Add(csvExportWrite))
		if !started {
			started = true
			w.Header().Set("Content-Type", "text/csv; charset=utf-8; header=present")
			w.Header().Set("Content-Disposition", `attachment; filename="stowhouse-`+x.name+`.csv"`)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if err := cw.Write(x.header); err != nil {
				return err
			}
		}
		for _, row := range rows {
			if err := cw.Write(row); err != nil {
				return err
			}
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			return err
		}
		return rc.Flush()
	})
	switch {
	case err == nil:
	case !started:
		h.fail(w, r, err)
	default:
		if r.Context().Err() == nil {
			h.log.LogAttrs(r.Context(), slog.LevelWarn, "api: "+x.name+" export cut off", slog.String("error", err.Error()))
		}
		panic(http.ErrAbortHandler)
	}
}
