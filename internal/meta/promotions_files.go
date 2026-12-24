package meta

import (
	"fmt"
	"time"
)

// FilePromotion is one promotion of a hosted file of no version (a generic
// repository's), for PromoteHostedFile (ADR 0119). Its log row and event
// carry the target path as the name, and no version.
//
// Invariants: From, To, Path, ToPath and Actor are non-empty and storable,
// and From differs from To; Time and Expect's Digest are non-zero.
type FilePromotion struct {
	From, To string
	// Path is the file in From, ToPath where it goes in To.
	Path, ToPath string
	// Expect is the source file the caller judged: its Digest, Size and
	// CreatedAt count. The store compares them with the row it holds,
	// locked, and fails with ErrSourceChanged when they differ.
	Expect HostedFile
	// Move removes the file from From in the same transaction.
	Move bool
	// Redeploy replaces a file with other bytes that To holds at ToPath.
	// Without it such a file is an *ExistsError and nothing is written.
	Redeploy bool
	Actor    string
	Time     time.Time
	// MaxBytes and NamespaceMaxBytes are To's quotas, as for
	// HostedPromotion.
	MaxBytes          int64
	NamespaceMaxBytes map[string]int64
}

// FilePromoteResult is what PromoteHostedFile did.
type FilePromoteResult struct {
	// Promotion is the log row written; zero when nothing was, which is a
	// copy of a file To held already (Unchanged without Move).
	Promotion Promotion
	// File is the file as To now holds it.
	File HostedFile
	// Unchanged is whether To held the same bytes at ToPath already. That
	// row is kept as it is, properties and publish time included.
	Unchanged bool
}

// Normalize checks p's invariants and truncates its times as the stores
// keep them. It returns an error wrapping ErrInvalid. Stores call it;
// callers need not.
func (p FilePromotion) Normalize() (FilePromotion, error) {
	switch {
	case p.From == "" || p.To == "" || p.Path == "" || p.ToPath == "" || p.Actor == "":
		return p, invalid("file promotion: from, to, both paths and actor are required")
	case p.From == p.To:
		return p, invalid("file promotion %s %q: source and target are the same repository", p.From, p.Path)
	case p.Time.IsZero():
		return p, invalid("file promotion %s %q: time is required", p.From, p.Path)
	case p.Expect.Digest.IsZero():
		return p, invalid("file promotion %s %q: the expected digest is required", p.From, p.Path)
	}
	if err := checkStorable("file promotion", "from", p.From, "to", p.To, "path", p.Path, "target path", p.ToPath, "actor", p.Actor); err != nil {
		return p, err
	}
	p.Time, p.Expect.CreatedAt = toDB(p.Time), toDB(p.Expect.CreatedAt)
	return p, nil
}

// Matches reports whether f, the locked source row, is the file p expects.
func (p FilePromotion) Matches(f HostedFile) bool {
	return f.Digest == p.Expect.Digest && f.Size == p.Expect.Size && toDB(f.CreatedAt).Equal(p.Expect.CreatedAt)
}

// Copy is the row p writes into To for its source row f: all of f but where
// it is.
func (p FilePromotion) Copy(f HostedFile) HostedFile {
	f.Repo, f.Path, f.Name = p.To, p.ToPath, p.ToPath
	return f
}

// Record returns the log row of p after it copied f, replacing what To held
// when replaced.
func (p FilePromotion) Record(f HostedFile, replaced bool) Promotion {
	pf := PromotedFile{Path: p.ToPath, Digest: f.Digest, Size: f.Size}
	if p.Path != p.ToPath {
		pf.SourcePath = p.Path
	}
	return Promotion{From: p.From, To: p.To, Name: p.ToPath, Move: p.Move, Replaced: replaced,
		Files: []PromotedFile{pf}, Actor: p.Actor, Time: p.Time}
}

// SourceName is the name the promoted content has in p.From: Name, but for a
// file promoted to another path.
func (p Promotion) SourceName() string {
	if p.Version == "" && len(p.Files) == 1 && p.Files[0].SourcePath != "" {
		return p.Files[0].SourcePath
	}
	return p.Name
}

// errFileChanged returns the ErrSourceChanged error of p.
func errFileChanged(p FilePromotion) error {
	return fmt.Errorf("meta: file promotion %s %q: %w", p.From, p.Path, ErrSourceChanged)
}
