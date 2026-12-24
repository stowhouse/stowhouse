package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

const (
	// auditExportPage is how many events an export holds in memory.
	auditExportPage = 1000
	// maxAuditExports is how many exports one replica writes at once: each
	// reads the log for as long as its client takes.
	maxAuditExports = 4
)

// auditCSVHeader are the columns of an export: the fields of the JSON
// events. Columns may be added at the end.
var auditCSVHeader = []string{"id", "time", "repo", "action", "ecosystem", "package", "version", "decision", "rule", "reason",
	"dry_run", "client_ip", "principal", "owner", "agent_run", "agent_name", "run_id"}

func auditCSVRow(e meta.AuditEvent) []string {
	c := e.Coordinates
	owner := ""
	if e.OwnerUserID != 0 {
		owner = strconv.FormatInt(e.OwnerUserID, 10)
	}
	run := ""
	if e.AgentRun != 0 {
		run = strconv.FormatInt(e.AgentRun, 10)
	}
	return []string{strconv.FormatInt(e.ID, 10), e.Time.UTC().Format(time.RFC3339Nano), csvText(e.Repo), csvText(e.Action), csvText(c.Ecosystem),
		csvText(c.Name), csvText(c.Version), csvText(e.Decision), csvText(e.Rule), csvText(e.Reason), strconv.FormatBool(e.DryRun),
		csvText(e.ClientIP), csvText(e.Principal), owner, run, csvText(e.AgentName), csvText(e.RunID)}
}

// ExportAudit passes every event q selects to page, newest first, in slices
// of bounded length: the events the caller may read page by page with Audit,
// as they may see them. q's Before and Limit are not used.
//
// The events are those stored when it starts. It holds no transaction open,
// so ones the retention deletes meanwhile are missing from the rest.
func (s *Service) ExportAudit(ctx context.Context, id session.Identity, q AuditQuery, page func([]meta.AuditEvent) error) error {
	q.Before = 0
	for {
		events, err := s.audit(ctx, id, q, auditExportPage)
		if err != nil {
			return err
		}
		if err := page(visibleEvents(id, events)); err != nil {
			return err
		}
		if len(events) < auditExportPage {
			return nil
		}
		q.Before = events[len(events)-1].ID
	}
}

// exportAudit answers GET /api/v1/audit?format=csv.
func (h *Handler) exportAudit(w http.ResponseWriter, r *http.Request, id session.Identity, q AuditQuery) {
	h.exportCSV(w, r, csvExport{name: "audit", what: "the audit log", header: auditCSVHeader, slots: h.auditExports}, func(page func([][]string) error) error {
		return h.svc.ExportAudit(r.Context(), id, q, func(events []meta.AuditEvent) error {
			rows := make([][]string, len(events))
			for i, e := range events {
				rows[i] = auditCSVRow(e)
			}
			return page(rows)
		})
	})
}

// ParseAgentRun parses the agent_run filter: the ID of an agent run. Empty is
// 0, which does not filter.
func ParseAgentRun(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 {
		return 0, &InvalidError{Field: "agent_run", Msg: "must be the ID of an agent run"}
	}
	return n, nil
}

// ParseAuditTime parses a since or until filter: RFC 3339, or a date, which
// is its start in UTC. Empty is the zero time.
func ParseAuditTime(field, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, &InvalidError{Field: field, Msg: "must be an RFC 3339 time or a date (2026-12-31)"}
}
