package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/stowhouse/stowhouse/internal/client"
)

// queryOptions are the flags of the commands that take a query (ADR 0145).
type queryOptions struct {
	// where is -query of get, rm and props; query takes it as its argument.
	where        string
	find, sort   string
	selectFields string
	// limit is 0 for the command's own default.
	limit int
	// apply makes rm and props change what they would otherwise only name.
	apply bool
}

func queryFlags(fs *flag.FlagSet, o *artifactOptions) {
	fs.StringVar(&o.queried.where, "query", "", "")
	fs.IntVar(&o.queried.limit, "limit", 0, "")
}

func init() {
	artifactCommands["query"] = artifactCommand{0, 1, func(fs *flag.FlagSet, o *artifactOptions) {
		fs.StringVar(&o.queried.find, "find", "", "")
		fs.StringVar(&o.queried.selectFields, "select", "", "")
		fs.StringVar(&o.queried.sort, "sort", "", "")
		fs.IntVar(&o.queried.limit, "limit", 0, "")
	}, artifactQuery}
	artifactCommands["props get"] = artifactCommand{2, 3, func(*flag.FlagSet, *artifactOptions) {}, propsGet}
	change := func(fs *flag.FlagSet, o *artifactOptions) {
		queryFlags(fs, o)
		fs.BoolVar(&o.queried.apply, "apply", false, "")
	}
	artifactCommands["props set"] = artifactCommand{1, 0, change, propsSet}
	artifactCommands["props rm"] = artifactCommand{1, 0, change, propsRemove}
}

// queryColumns is the order fields are shown in; others follow by name.
var queryColumns = []string{"repository", "format", "type", "package", "name", "number", "version", "path", "size", "sha256", "published", "publisher",
	"recorded", "started", "finished", "duration", "revision", "branch", "url", "vcs_url", "agent", "agent_version", "downloads", "last_download",
	"properties", "builds", "artifacts"}

// queryCell is a value of a row as the table shows it.
func queryCell(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "?"
	}
	return string(b)
}

func artifactQuery(ctx context.Context, r *artifactRun, args []string) error {
	q := client.QueryRequest{Find: r.queried.find, Sort: r.queried.sort}
	if len(args) > 0 {
		q.Where = args[0]
	}
	if r.queried.selectFields != "" {
		q.Select = strings.Split(r.queried.selectFields, ",")
	}
	limit := r.queried.limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > client.MaxQueryActLimit {
		return usageError{fmt.Errorf("-limit is 1 to %d", client.MaxQueryActLimit)}
	}
	rows, more, err := r.c.Query(ctx, q, limit)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Rows []client.QueryRow `json:"rows"`
			More bool              `json:"more"`
		}{rows, more})
	} else if len(rows) > 0 {
		cols := q.Select
		if len(cols) == 0 {
			seen := map[string]bool{}
			for _, row := range rows {
				for k := range row {
					seen[k] = true
				}
			}
			for _, c := range queryColumns {
				if seen[c] {
					cols = append(cols, c)
					delete(seen, c)
				}
			}
			rest := make([]string, 0, len(seen))
			for k := range seen {
				rest = append(rest, k)
			}
			slices.Sort(rest)
			cols = append(cols, rest...)
		}
		tw := tabwriter.NewWriter(r.stdout, 0, 8, 2, ' ', 0)
		head := make([]string, len(cols))
		for i, c := range cols {
			head[i] = printable(strings.ToUpper(c))
		}
		fmt.Fprintln(tw, strings.Join(head, "\t"))
		for _, row := range rows {
			cells := make([]string, len(cols))
			for i, c := range cols {
				cells[i] = printable(queryCell(row[c]))
			}
			fmt.Fprintln(tw, strings.Join(cells, "\t"))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if more {
		fmt.Fprintf(r.stderr, "stowhouse: only the first %d are shown: -limit raises that\n", len(rows))
	}
	if len(rows) == 0 {
		return errors.New("the query matches nothing")
	}
	return nil
}

// queried reports whether a command was given -query, and refuses what
// does not go with it or needs it.
func (r *artifactRun) byQuery(args []string) (bool, error) {
	switch {
	case r.queried.where == "" && len(args) == 0:
		return false, usageError{errors.New("name a SPEC, or select with -query")}
	case r.queried.where == "" && (r.queried.apply || r.queried.limit != 0):
		return false, usageError{errors.New("-apply and -limit go with -query")}
	case r.queried.where == "":
		return false, nil
	case len(args) > 0:
		return false, usageError{errors.New("-query and a SPEC exclude each other")}
	case r.queried.limit < 0 || r.queried.limit > client.MaxQueryActLimit:
		return false, usageError{fmt.Errorf("-limit is 1 to %d", client.MaxQueryActLimit)}
	}
	if r.queried.limit == 0 {
		r.queried.limit = client.DefaultQueryActLimit
	}
	return true, nil
}

// queryGet is `artifact get -query`.
func queryGet(ctx context.Context, r *artifactRun) error {
	if r.queried.apply {
		return usageError{errors.New("-apply goes with rm and props")}
	}
	return r.report(r.c.QueryGet(ctx, client.QueryGetOptions{TransferOptions: r.transfer(), Where: r.queried.where, Limit: r.queried.limit, Dir: r.out, Overwrite: r.overwrite}))
}

// queryRemove is `artifact rm -query`: it names what it would delete, and
// deletes only with -apply.
func queryRemove(ctx context.Context, r *artifactRun) error {
	switch {
	case r.recursive:
		return usageError{errors.New("-recursive goes with a SPEC")}
	case r.dryRun && r.queried.apply:
		return usageError{errors.New("-dry-run and -apply exclude each other")}
	}
	r.dryRun = !r.queried.apply
	results, err := r.c.QueryRemove(ctx, client.QueryRemoveOptions{TransferOptions: r.transfer(), Where: r.queried.where, Limit: r.queried.limit})
	err = r.report(results, err)
	if r.json {
		return err
	}
	others := 0
	for _, x := range results {
		if x.Unselected {
			others++
		}
	}
	if others > 0 {
		fmt.Fprintf(r.stderr, "stowhouse: %d of them the query does not select: a version is deleted whole\n", others)
	}
	if r.dryRun && err == nil {
		fmt.Fprintln(r.stderr, "stowhouse: give -apply to delete them")
	}
	return err
}

func propsGet(ctx context.Context, r *artifactRun, args []string) error {
	version := ""
	if len(args) == 3 {
		version = args[2]
	}
	props, err := r.c.Properties(ctx, args[0], args[1], version)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Properties map[string]string `json:"properties"`
		}{props})
		return nil
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		r.line("%s=%s", k, props[k])
	}
	return nil
}

func propsSet(ctx context.Context, r *artifactRun, args []string) error {
	set := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if _, dup := set[k]; !ok || k == "" || dup {
			return usageError{fmt.Errorf("%q is not KEY=VALUE, or names a key twice", a)}
		}
		set[k] = v
	}
	return r.changeProperties(ctx, client.PropertiesChange{Set: set})
}

func propsRemove(ctx context.Context, r *artifactRun, args []string) error {
	return r.changeProperties(ctx, client.PropertiesChange{Remove: args})
}

// changeProperties is props set and props rm: a dry run without -apply.
func (r *artifactRun) changeProperties(ctx context.Context, p client.PropertiesChange) error {
	if r.queried.where == "" {
		return usageError{errors.New("select what to change with -query, such as -query 'repository = libs and package = app and version = 1.0.0'")}
	}
	p.Where, p.DryRun, p.Limit = r.queried.where, !r.queried.apply, r.queried.limit
	res, err := r.c.ChangeProperties(ctx, p)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, res)
	}
	for _, it := range res.Items {
		name := it.Repository + "/" + it.Path
		if it.Path == "" {
			name = it.Repository + " " + it.Package + "@" + it.Version
		}
		switch {
		case it.Status == "failed" || it.Status == "forbidden":
			fmt.Fprintf(r.stderr, "stowhouse: %s: %s\n", printable(name), printable(strings.TrimSpace(it.Status+" "+it.Error)))
		case !r.json:
			r.line("%s %s", it.Status, name)
		}
	}
	if !r.json {
		var parts []string
		for _, s := range []string{"applied", "planned", "forbidden", "failed"} {
			if n := res.Summary[s]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, s))
			}
		}
		if len(parts) == 0 {
			parts = []string{"the query matches nothing that has properties"}
		}
		if res.DryRun {
			parts = append(parts, "nothing was changed: give -apply to change them")
		}
		r.line("%s", strings.Join(parts, ", "))
	}
	if res.Summary["failed"]+res.Summary["forbidden"] > 0 || len(res.Items) == 0 {
		return errReported
	}
	return nil
}
