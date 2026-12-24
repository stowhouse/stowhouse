package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// exitPending is `stowhouse migrate status`'s exit status when the database
// has migrations to apply. It is not 3, which every command uses for a lock
// held by another run (exitBusy).
const exitPending = 4

// migrateStatusCmd implements `stowhouse migrate status` (ADR 0009): what
// this build would do to the database's schema if it started now. It opens
// no store, since opening one migrates.
func migrateStatusCmd(args []string, stdout, stderr io.Writer) int {
	var asJSON bool
	cfg, code := loadConfig("migrate status", args, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&asJSON, "json", false, "print the report as JSON")
	})
	if cfg == nil {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := meta.ReadSchemaStatus(ctx, cfg.Storage.Metadata)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	if asJSON {
		writeJSONOut(stdout, st)
	} else {
		printSchemaStatus(stdout, st)
	}
	switch st.State {
	case meta.SchemaUpToDate:
		return 0
	case meta.SchemaPending:
		return exitPending
	default:
		return 1
	}
}

func printSchemaStatus(w io.Writer, st *meta.SchemaStatus) {
	fmt.Fprintf(w, "Schema %s: version %d; this build has version %d.\n", st.Schema, st.DatabaseVersion, st.BuildVersion)
	if len(st.Problems) > 0 {
		fmt.Fprintln(w, "\nPROBLEMS, solve them before starting this build:")
		for _, p := range st.Problems {
			fmt.Fprintf(w, "  %s: %s\n", p.Kind, p.Message)
		}
	}
	fmt.Fprintf(w, "\nApplied: %d\n", len(st.Applied))
	for _, m := range st.Applied {
		fmt.Fprintf(w, "  %s  %s\n", m.AppliedAt.Format("2006-01-02 15:04:05Z"), m.Name)
	}
	fmt.Fprintf(w, "\nPending: %d\n", len(st.Pending))
	verdicts := map[meta.BlocksWrites][]string{}
	for _, m := range st.Pending {
		verdicts[m.BlocksWrites] = append(verdicts[m.BlocksWrites], m.Name)
		fmt.Fprintf(w, "  %s\n    blocks writes: %s\n", m.Name, blocksWritesText[m.BlocksWrites])
		for _, l := range m.Locks {
			held := "briefly"
			if l.Long {
				held = "for a time that grows with the data"
			}
			fmt.Fprintf(w, "    %s (%s): %s lock, %s wait %s\n", l.Table, sizeText(l.TableSize), l.Lock, lockBlocksText[l.Blocks], held)
			for _, f := range l.For {
				fmt.Fprintf(w, "      %s\n", f)
			}
		}
		for _, r := range m.Reads {
			fmt.Fprintf(w, "    %s (%s): is read through, which blocks nothing but takes time\n", r.Table, sizeText(r.TableSize))
		}
		for _, u := range m.Unknown {
			fmt.Fprintf(w, "    unknown, check it: %s\n      %s\n", u.Why, u.Statement)
		}
		if m.LockTimeout != "" && len(m.Locks) > 0 {
			fmt.Fprintf(w, "    waits at most %s for each lock, then the start fails and the next one tries again\n", m.LockTimeout)
		}
	}
	if len(st.Pending) == 0 {
		return
	}
	fmt.Fprintln(w, "\nThe first replica of this build to start applies them in order, each in one\ntransaction that holds its locks to the end. Row counts are estimates.")
	for _, v := range []struct {
		verdict meta.BlocksWrites
		text    string
	}{
		{meta.BlocksWritesYes, "Block writes"},
		{meta.BlocksWritesUnknown, "Unknown, check them"},
	} {
		if names := verdicts[v.verdict]; len(names) > 0 {
			fmt.Fprintf(w, "%s: %s\n", v.text, strings.Join(names, ", "))
		}
	}
}

var blocksWritesText = map[meta.BlocksWrites]string{
	meta.BlocksWritesYes:     "YES, for a time that grows with the data",
	meta.BlocksWritesUnknown: "UNKNOWN, check it",
	meta.BlocksWritesRows:    "only of the keys it inserts",
	meta.BlocksWritesBriefly: "briefly, it changes only the catalog",
	meta.BlocksWritesNo:      "no",
}

var lockBlocksText = map[string]string{
	meta.LockBlocksWrites:       "writes",
	meta.LockBlocksAll:          "reads and writes",
	meta.LockBlocksChangedRows:  "writes of the rows it changes",
	meta.LockBlocksInsertedKeys: "writes of the keys it inserts",
}

func sizeText(s meta.TableSize) string {
	rows := "rows unknown, never analyzed"
	if s.Rows != nil {
		rows = fmt.Sprintf("about %d rows", *s.Rows)
	}
	return rows + ", " + byteText(s.Bytes)
}

// byteText is n in binary units, as pg_size_pretty prints it.
func byteText(n int64) string {
	units := []string{"bytes", "kB", "MB", "GB", "TB"}
	i := 0
	for ; n >= 10*1024 && i < len(units)-1; i++ {
		n /= 1024
	}
	return fmt.Sprintf("%d %s", n, units[i])
}
