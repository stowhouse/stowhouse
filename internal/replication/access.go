package replication

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// maxAccessPagesPerRound bounds the reports one round sends, so a target
// with a long backlog of downloads reports it over several rounds
// rather than holding the repository's lock.
const maxAccessPagesPerRound = 4

// reportAccess sends the downloads this target's clients made since the
// last report to the source (replication.report_access; ADR 0045
// section 5 as amended), so the source's unused_for retention sees them.
// It runs after a round that applied its page, under the repository's
// lock. A failure never fails the round: the content replicates the
// same, and the next round reports again from where this one stopped.
func (p *Puller) reportAccess(ctx context.Context, repo string) {
	if !p.rp.ReportAccess {
		return
	}
	if err := p.sendAccess(ctx, repo); err != nil {
		p.o.Metrics.accessFailed(repo)
		p.o.Logger.WarnContext(ctx, "replication: reporting downloads to the source", "repo", repo, "err", err)
	}
}

func (p *Puller) sendAccess(ctx context.Context, repo string) error {
	from, err := p.o.Store.ReplicationAccessReported(ctx, repo)
	if err != nil {
		return err
	}
	cursor := meta.AccessTouch{At: from}
	for range maxAccessPagesPerRound {
		page, err := p.o.Store.ReplicationAccess(ctx, repo, cursor, meta.MaxAccessReport)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		rep := AccessReport{Accesses: make([]ReportedAccess, len(page))}
		for i, a := range page {
			rep.Accesses[i] = ReportedAccess{Name: a.Name, Version: a.Version, LastAccessed: a.At}
		}
		if err := p.post(ctx, "/api/v1/replication/"+url.PathEscape(p.source)+"/access", rep); err != nil {
			return err
		}
		p.o.Metrics.accessSent(repo, len(page))
		cursor = page[len(page)-1]
		if err := p.o.Store.SetReplicationAccessReported(ctx, repo, cursor.At); err != nil {
			return err
		}
		if len(page) < meta.MaxAccessReport {
			return nil
		}
	}
	return nil
}

// post sends v as JSON to path below the source URL and drains the answer.
func (p *Puller) post(ctx context.Context, path string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tok, err := p.token()
	if err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(ctx, p.o.IdleTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, strings.TrimSuffix(p.rp.SourceURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := p.o.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("replication: POST %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}
