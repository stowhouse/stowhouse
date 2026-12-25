package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/client"
)

const replicationClientUsage = `
  stowhouse replication push   [flags] [-wait DURATION] [REPO ...]
  stowhouse replication status [flags]

push and status ask a running server (ADR 0143). push is "replicate now": the source tells the
installations of its replication.notify where the feed of each REPO is (of every notified
repository when none is named), and prints what each answered: the cursor of its repositories
that replicate it. Nothing but the position is sent; the targets pull. With -wait it waits, for
at most that long, until every target has applied the feed up to that position. status prints,
for an installation that replicates, each repository's cursor, how far it is behind and its lag,
and for a source the installations it notifies. push needs the admin scope, status the read one.

flags of push and status:
  -url URL            the server, such as https://stowhouse.example.com (default $STOWHOUSE_URL)
  -token-env NAME     environment variable holding the token (default STOWHOUSE_TOKEN)
  -token-file FILE    file holding the token instead, "-" for stdin
  -allow-plain-http   send the token over plain http to another machine
  -json               print the outcome as one JSON object

Exit status of push: 0 every target was told (and, with -wait, has caught up); 1 one was not;
2 usage.
`

// replicationPushOptions are the flags of `stowhouse replication push`.
type replicationPushOptions struct {
	wait time.Duration
}

var replicationClientCommands = map[string]artifactCommand{
	"push": {0, 0, func(fs *flag.FlagSet, o *artifactOptions) {
		fs.DurationVar(&o.replication.wait, "wait", 0, "")
	}, replicationPush},
	"status": {0, 0, func(*flag.FlagSet, *artifactOptions) {}, replicationStatus},
}

// replicationClientCmd implements the commands of `stowhouse replication`
// that ask a running server, as `stowhouse artifact` does.
func replicationClientCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return clientCommands{name: "replication", usage: replicationUsage, commands: replicationClientCommands}.main(args, stdin, stdout, stderr)
}

// replicationPush tells the targets and reports them. A wait longer than
// one request may take is made of several: each asks the targets again,
// which costs a target that has caught up one read of its cursor.
func replicationPush(ctx context.Context, r *artifactRun, args []string) error {
	if r.replication.wait < 0 {
		return usageError{errors.New("-wait is not negative")}
	}
	deadline := time.Now().Add(r.replication.wait)
	var results []client.ReplicationPush
	for {
		wait := min(max(time.Until(deadline), 0), client.MaxReplicationWait)
		var err error
		if results, err = r.c.PushReplication(ctx, args, wait.Truncate(time.Millisecond)); err != nil {
			return err
		}
		if r.replication.wait == 0 || pushCaught(results) || !time.Now().Before(deadline) {
			break
		}
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Results []client.ReplicationPush `json:"results"`
		}{append([]client.ReplicationPush{}, results...)})
	}
	failed := false
	for _, p := range results {
		switch {
		case p.Error != "":
			failed = true
			if !r.json {
				r.line("%s  %s  head %d  not told: %s", p.Target, p.Repository, p.Head, p.Error)
			}
			continue
		case r.replication.wait > 0 && !p.Caught:
			failed = true
		}
		if r.json {
			continue
		}
		var repos []string
		for _, t := range p.Repositories {
			repos = append(repos, fmt.Sprintf("%s at %d (%s)", t.Repository, t.Cursor, t.State))
		}
		state := "behind"
		if p.Caught {
			state = "caught up"
		}
		r.line("%s  %s  head %d  %s: %s", p.Target, p.Repository, p.Head, state, strings.Join(repos, ", "))
	}
	if failed {
		if r.replication.wait > 0 {
			fmt.Fprintln(r.stderr, "stowhouse: not every target has caught up")
		} else {
			fmt.Fprintln(r.stderr, "stowhouse: not every target was told")
		}
		return errReported
	}
	return nil
}

// pushCaught reports whether every target answered and has caught up.
func pushCaught(results []client.ReplicationPush) bool {
	for _, p := range results {
		if p.Error != "" || !p.Caught {
			return false
		}
	}
	return true
}

func replicationStatus(ctx context.Context, r *artifactRun, args []string) error {
	if len(args) > 0 {
		return usageError{errors.New("replication status takes flags only")}
	}
	st, err := r.c.ReplicationStatus(ctx)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, st)
		return nil
	}
	for _, t := range st.Targets {
		lag := "never caught up"
		if t.LagSeconds != nil {
			lag = "lag " + (time.Duration(*t.LagSeconds * float64(time.Second))).Round(time.Second).String()
		}
		how := "pulls every " + (time.Duration(t.Interval * float64(time.Second))).String()
		if t.Notified {
			how += " and when notified"
		}
		line := fmt.Sprintf("%s  from %s of %s  cursor %d, %d behind, %s; %s", t.Repository, t.SourceRepo, t.SourceURL, t.Cursor, t.Behind, lag, how)
		if t.Failing {
			line += "; the last round failed"
			if t.LastError != "" {
				line += ": " + t.LastError
			}
		}
		r.line("%s", line)
	}
	for _, n := range st.Notify {
		r.line("notifies %s of %s", n.Name, strings.Join(n.Repositories, ", "))
	}
	return nil
}
