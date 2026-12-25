package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/client"
)

const trashUsage = `usage: stowhouse trash ls      [flags] [-repo REPO] [-package NAME] [-deleted-by WHO] [-cause CAUSE]
                               [-since TIME] [-until TIME] [-limit N]
       stowhouse trash show    [flags] REPO ID
       stowhouse trash restore [flags] REPO ID
       stowhouse trash purge   [flags] REPO ID
       stowhouse trash empty   [flags] -yes REPO

With the trash on for a hosted repository (trash.enabled in the server's configuration, or the
repository's own trash block), a delete there keeps what it removed until its retention has
passed. ls lists what is kept, newest first; show names the files of an entry; restore puts an
entry back as it was published, and replaces nothing; purge deletes one entry for good and empty
every entry of a repository.

The token needs the admin scope. A CAUSE is admin (the admin API or the web UI), client (a
package client's own delete or unpublish) or retention. A TIME is RFC 3339 or a date.

flags of every command:
  -url URL            the server, such as https://stowhouse.example.com (default $STOWHOUSE_URL)
  -token-env NAME     environment variable holding the token (default STOWHOUSE_TOKEN)
  -token-file FILE    file holding the token instead, "-" for stdin
  -allow-plain-http   send the token over plain http to another machine
  -json               print the outcome as one JSON object

Exit status: 0 done; 1 it failed, and nothing was changed; 2 usage.
`

// trashOptions are the flags of the trash commands.
type trashOptions struct {
	query client.TrashQuery
	yes   bool
}

var trashCommands = map[string]artifactCommand{
	"ls": {0, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		q := &o.trash.query
		fs.StringVar(&q.Repo, "repo", "", "")
		fs.StringVar(&q.Package, "package", "", "")
		fs.StringVar(&q.DeletedBy, "deleted-by", "", "")
		fs.StringVar(&q.Cause, "cause", "", "")
		fs.StringVar(&q.Since, "since", "", "")
		fs.StringVar(&q.Until, "until", "", "")
		fs.IntVar(&o.limit, "limit", 100, "")
	}, trashList},
	"show":    {2, 2, func(*flag.FlagSet, *artifactOptions) {}, trashShow},
	"restore": {2, 2, func(*flag.FlagSet, *artifactOptions) {}, trashRestore},
	"purge":   {2, 2, func(*flag.FlagSet, *artifactOptions) {}, trashPurge},
	"empty":   {1, 1, func(fs *flag.FlagSet, o *artifactOptions) { fs.BoolVar(&o.trash.yes, "yes", false, "") }, trashEmpty},
}

// trashCmd implements `stowhouse trash` (ADR 0137), a client of a running
// server as `stowhouse artifact` is.
func trashCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return clientCommands{name: "trash", usage: trashUsage, commands: trashCommands}.main(args, stdin, stdout, stderr)
}

func trashEntryID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 {
		return 0, usageError{fmt.Errorf("%q is not the ID of a trash entry; \"stowhouse trash ls\" prints them", s)}
	}
	return id, nil
}

func trashName(e client.TrashEntry) string {
	if e.Version == "" {
		return e.Repository + "/" + e.Package
	}
	return e.Repository + "/" + e.Package + "@" + e.Version
}

func (r *artifactRun) trashLine(e client.TrashEntry) {
	r.line("%d  %s  %d files, %d bytes, deleted %s by %s (%s), purged %s", e.ID, trashName(e), e.Files, e.Size,
		e.DeletedAt.UTC().Format(time.RFC3339), e.DeletedBy, e.Cause, e.ExpiresAt.UTC().Format(time.RFC3339))
}

func trashList(ctx context.Context, r *artifactRun, args []string) error {
	switch {
	case len(args) > 0:
		return usageError{errors.New("trash ls takes flags only; name a repository with -repo")}
	case r.limit < 1:
		return usageError{errors.New("-limit is at least 1")}
	}
	entries, more, err := r.c.Trash(ctx, r.trash.query, r.limit)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Entries []client.TrashEntry `json:"entries"`
			More    bool                `json:"more"`
		}{append([]client.TrashEntry{}, entries...), more})
		return nil
	}
	for _, e := range entries {
		r.trashLine(e)
	}
	if more {
		fmt.Fprintln(r.stderr, "stowhouse: there are more; raise -limit or narrow the filters")
	}
	return nil
}

func (r *artifactRun) showTrash(e client.TrashEntry) {
	r.trashLine(e)
	if e.Contents == nil {
		return
	}
	for _, f := range e.Contents.Files {
		r.line("  %s  %d bytes  sha256:%s", f.Path, f.Size, f.SHA256)
	}
	for _, t := range e.Contents.DistTags {
		r.line("  dist-tag %s", t)
	}
}

func trashShow(ctx context.Context, r *artifactRun, args []string) error {
	id, err := trashEntryID(args[1])
	if err != nil {
		return err
	}
	e, err := r.c.TrashEntry(ctx, args[0], id)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, e)
		return nil
	}
	r.showTrash(e)
	return nil
}

func trashRestore(ctx context.Context, r *artifactRun, args []string) error {
	id, err := trashEntryID(args[1])
	if err != nil {
		return err
	}
	e, skipped, err := r.c.RestoreTrash(ctx, args[0], id)
	if errors.Is(err, context.Canceled) {
		err = errors.New("interrupted: whether it was restored is not known; \"stowhouse trash ls\" tells")
	}
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Restored        client.TrashEntry `json:"restored"`
			SkippedDistTags []string          `json:"skipped_dist_tags"`
		}{e, append([]string{}, skipped...)})
		return nil
	}
	r.line("restored %s (%d files, %d bytes)", trashName(e), e.Files, e.Size)
	for _, t := range skipped {
		r.line("  dist-tag %s exists again and was left as it is", t)
	}
	return nil
}

func trashPurge(ctx context.Context, r *artifactRun, args []string) error {
	id, err := trashEntryID(args[1])
	if err != nil {
		return err
	}
	e, err := r.c.PurgeTrash(ctx, args[0], id)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Purged client.TrashEntry `json:"purged"`
		}{e})
		return nil
	}
	r.line("purged %s (%d files, %d bytes)", trashName(e), e.Files, e.Size)
	return nil
}

func trashEmpty(ctx context.Context, r *artifactRun, args []string) error {
	if !r.trash.yes {
		return usageError{fmt.Errorf("emptying the trash of %s deletes every entry for good: say -yes", args[0])}
	}
	n, size, err := r.c.EmptyTrash(ctx, args[0])
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Repository string `json:"repository"`
			Purged     int    `json:"purged"`
			Size       int64  `json:"size"`
		}{args[0], n, size})
		return nil
	}
	r.line("purged %d entries of %s (%d bytes)", n, args[0], size)
	return nil
}
