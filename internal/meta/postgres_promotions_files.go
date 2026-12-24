package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// PromoteHostedFile implements Promotions. Its locks follow PromoteHosted's
// order: the blob guard, the target's claim, the two file rows in repository
// name order (the source FOR SHARE, or FOR UPDATE for a move), then usage. A
// PUT or DELETE of either path waits for the promotion or ran before it.
//
// A move cannot lose the file: the source row goes in the transaction that
// writes or finds the target's, and the guard keeps the blob, which one of
// the two references at any time, from garbage collection until the commit.
func (s *Postgres) PromoteHostedFile(ctx context.Context, p FilePromotion) (FilePromoteResult, error) {
	p, err := p.Normalize()
	if err != nil {
		return FilePromoteResult{}, err
	}
	what := fmt.Sprintf("file promotion %s %q to %s %q", p.From, p.Path, p.To, p.ToPath)
	var res FilePromoteResult
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		res = FilePromoteResult{}
		tok, err := s.guard(ctx, tx, existingRefs([]blob.Digest{p.Expect.Digest})...)
		if err != nil {
			return guardRefused(what, err)
		}
		if err := setQuota(ctx, tx, p.To, p.MaxBytes); err != nil {
			return err
		}
		if err := setNamespaceQuotas(ctx, tx, p.To, p.NamespaceMaxBytes); err != nil {
			return err
		}
		if err := claimPromotedName(ctx, tx, p.To, p.ToPath, p.Time, p.Actor); err != nil {
			return fmt.Errorf("meta: %s: claim: %w", what, err)
		}
		src, held, err := lockPromotionFiles(ctx, tx, p)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if !p.Matches(src) {
			return errFileChanged(p)
		}
		if p.Move {
			if err := lockUsage(ctx, tx, p.From, p.To); err != nil {
				return err
			}
		}
		res.File = p.Copy(src)
		replaced := false
		if held != nil && held.Version == "" && held.Digest == src.Digest {
			res.File, res.Unchanged = *held, true
		} else if replaced, err = copyPromotedFile(ctx, tx, tok, p, res.File); err != nil {
			return err
		}
		if res.Unchanged && !p.Move {
			return nil
		}
		if p.Move {
			gone, err := deleteHostedFiles(ctx, tx, p.From, `path = $2 AND version IS NULL`, p.Path)
			if err != nil {
				return fmt.Errorf("meta: %s: move: %w", what, err)
			}
			if len(gone) != 1 {
				return errFileChanged(p)
			}
			if err := deleteAccess(ctx, tx, p.From, p.Path, ""); err != nil {
				return fmt.Errorf("meta: %s: move: %w", what, err)
			}
		}
		if res.Promotion, err = logPromotion(ctx, tx, what, p.Record(src, replaced)); err != nil {
			return err
		}
		return s.emit(ctx, tx, promotedEvent(res.Promotion, nil))
	})
	if err != nil {
		return FilePromoteResult{}, err
	}
	return res, nil
}

// lockPromotionFiles locks and returns the source file of p and, when there
// is one, the file the target holds at the path. A missing source file wraps
// ErrNotFound.
func lockPromotionFiles(ctx context.Context, tx pgx.Tx, p FilePromotion) (src HostedFile, held *HostedFile, err error) {
	srcLock := "FOR SHARE"
	if p.Move {
		srcLock = "FOR UPDATE"
	}
	for _, repo := range slices.Sorted(slices.Values([]string{p.From, p.To})) {
		if repo == p.From {
			src, err = scanHostedFile(repo)(tx.QueryRow(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files
				WHERE repo = $1 AND path = $2 AND version IS NULL `+srcLock, repo, p.Path))
			if err != nil {
				return src, nil, wrapRead(err, "source file")
			}
			continue
		}
		f, err := scanHostedFile(repo)(tx.QueryRow(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files
			WHERE repo = $1 AND path = $2 FOR UPDATE`, repo, p.ToPath))
		switch {
		case err == nil:
			held = &f
		case !errors.Is(err, pgx.ErrNoRows):
			return src, nil, fmt.Errorf("target file: %w", err)
		}
	}
	return src, held, nil
}

// copyPromotedFile writes f, a file of no version, into p.To and reports
// whether it replaced one there.
func copyPromotedFile(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, p FilePromotion, f HostedFile) (replaced bool, err error) {
	tag, err := insertPromotedFile(ctx, tx, tok, f)
	switch {
	case err != nil:
		return false, fmt.Errorf("meta: file promotion to %s %q: %w", p.To, p.ToPath, err)
	case tag.RowsAffected() == 1:
		return false, nil
	case !p.Redeploy:
		return false, fmt.Errorf("meta: %w", &ExistsError{Repo: p.To, Name: p.ToPath, Path: p.ToPath})
	}
	if err := replacePromotedFile(ctx, tx, tok, f); err != nil {
		return false, fmt.Errorf("meta: file promotion to %s %q: %w", p.To, p.ToPath, err)
	}
	return true, nil
}
