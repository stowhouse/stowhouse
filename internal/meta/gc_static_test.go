package meta

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The static checks of ADR 0038: they read the embedded migrations and
// this package's Go source, so they run everywhere, without a database.

// schemaColumn is a column some migration creates.
type schemaColumn struct {
	table, column, typ string
}

var (
	createTableRE = regexp.MustCompile(`(?is)CREATE TABLE (\w+) \((.*?)\n\);`)
	columnRE      = regexp.MustCompile(`(?m)^\s+(\w+)\s+([a-z]+(?:\[\])?)`)
	addColumnRE   = regexp.MustCompile(`(?i)ALTER TABLE (\w+) ADD COLUMN (\w+) ([a-z]+(?:\[\])?)`)
)

// schemaColumns parses every column the embedded migrations create.
func schemaColumns(t *testing.T) []schemaColumn {
	t.Helper()
	var out []schemaColumn
	for _, m := range embeddedMigrations(t) {
		for _, ct := range createTableRE.FindAllStringSubmatch(m.sql, -1) {
			for _, col := range columnRE.FindAllStringSubmatch(ct[2], -1) {
				switch strings.ToUpper(col[1]) {
				case "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT":
					continue
				}
				out = append(out, schemaColumn{ct[1], col[1], strings.ToLower(col[2])})
			}
		}
		for _, ac := range addColumnRE.FindAllStringSubmatch(m.sql, -1) {
			out = append(out, schemaColumn{ac[1], ac[2], strings.ToLower(ac[3])})
		}
	}
	return out
}

func embeddedMigrations(t *testing.T) []migration {
	t.Helper()
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func allMigrationSQL(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, m := range embeddedMigrations(t) {
		b.WriteString(m.sql + "\n")
	}
	return b.String()
}

// digestLike reports whether a column may hold a digest: bytea or bytea[],
// or a name that says so.
func digestLike(c schemaColumn) bool {
	if c.typ == "bytea" || c.typ == "bytea[]" {
		return true
	}
	for _, w := range []string{"digest", "sha", "chunk"} {
		if strings.Contains(c.column, w) {
			return true
		}
	}
	return false
}

// TestBlobRefColumnsCoverSchema checks REG-1: every column that may hold a
// digest is registered, as a blob reference or as not one, exactly once;
// and every registered column exists.
func TestBlobRefColumnsCoverSchema(t *testing.T) {
	cols := schemaColumns(t)
	if len(cols) < 50 {
		t.Fatalf("parsed only %d columns: the migration parser is broken", len(cols))
	}
	listed := map[string]int{}
	for _, c := range BlobRefColumns {
		listed[c.Table+"."+c.Column]++
	}
	for _, c := range NotBlobRefColumns {
		listed[c.Table+"."+c.Column]++
		if c.Reason == "" {
			t.Errorf("%s.%s is not a blob reference without a reason", c.Table, c.Column)
		}
	}
	exists := map[string]schemaColumn{}
	for _, c := range cols {
		exists[c.table+"."+c.column] = c
		if !digestLike(c) {
			continue
		}
		switch n := listed[c.table+"."+c.column]; n {
		case 0:
			t.Errorf("%s.%s (%s) may hold a digest but is in neither BlobRefColumns nor NotBlobRefColumns", c.table, c.column, c.typ)
		case 1:
		default:
			t.Errorf("%s.%s is registered %d times", c.table, c.column, n)
		}
	}
	for k := range listed {
		if _, ok := exists[k]; !ok {
			t.Errorf("%s is registered but no migration creates it", k)
		}
	}
	for _, c := range BlobRefColumns {
		want := "bytea"
		if c.Array {
			want = "bytea[]"
		}
		if got := exists[c.Table+"."+c.Column].typ; got != want {
			t.Errorf("%s.%s is %s; registered as %s", c.Table, c.Column, got, want)
		}
	}
}

// TestBlobRefMigrationsStatic checks REG-2 and E-1's setup: each
// registered column has an index leading with it (a GIN index for an
// array) and the gc_guard_check trigger for exactly that column and kind.
func TestBlobRefMigrationsStatic(t *testing.T) {
	sql := allMigrationSQL(t)
	triggers := regexp.MustCompile(`(?is)CREATE TRIGGER \w+ BEFORE INSERT OR UPDATE OF (\w+) ON (\w+)\s+FOR EACH ROW EXECUTE FUNCTION gc_guard_check\('(\w+)', '(\w+)'\)`).
		FindAllStringSubmatch(sql, -1)
	if len(triggers) != len(BlobRefColumns) {
		t.Errorf("%d gc_guard_check triggers for %d registered columns", len(triggers), len(BlobRefColumns))
	}
	for _, c := range BlobRefColumns {
		kind := "scalar"
		using := ``
		if c.Array {
			kind, using = "array", `USING gin `
		}
		idx := regexp.MustCompile(`(?i)CREATE (UNIQUE )?INDEX \w+ ON ` + c.Table + ` ` + using + `\(` + c.Column + `[ ,)]`)
		if !idx.MatchString(sql) {
			t.Errorf("%s.%s has no index leading with it", c.Table, c.Column)
		}
		found := slices.ContainsFunc(triggers, func(m []string) bool {
			return m[1] == c.Column && m[2] == c.Table && m[3] == c.Column && m[4] == kind
		})
		if !found {
			t.Errorf("%s.%s has no gc_guard_check('%s', '%s') trigger", c.Table, c.Column, c.Column, kind)
		}
	}
}

// TestBlobRefSQL checks the generated reference predicates name every
// registered column, arrays by containment.
func TestBlobRefSQL(t *testing.T) {
	ex, list := refExistsSQL("$1"), referencedDigestsSQL()
	for _, c := range BlobRefColumns {
		m := c.Table + "." + c.Column + " = $1"
		u := "SELECT " + c.Column + " AS d FROM " + c.Table
		if c.Array {
			m = c.Table + "." + c.Column + " @> ARRAY[$1]::bytea[]"
			u = "SELECT unnest(" + c.Column + ") AS d FROM " + c.Table
		}
		if !strings.Contains(ex, m) {
			t.Errorf("refExistsSQL lacks %q", m)
		}
		if !strings.Contains(list, u) {
			t.Errorf("referencedDigestsSQL lacks %q", u)
		}
	}
	if strings.Count(ex, "EXISTS") != len(BlobRefColumns) || !strings.HasSuffix(list, "LIMIT $2") {
		t.Errorf("unexpected SQL:\n%s\n%s", ex, list)
	}
}

// gcSources are the files holding the protocol's SQL.
var gcSources = []string{"postgres_gc.go", "blobguard_helpers.go", "blobguard/blobguard.go", "blobrefs.go"}

// TestGCSQLUsesClockTimestamp checks P-2: the protocol's SQL compares only
// with the database's clock_timestamp(), never with now(),
// CURRENT_TIMESTAMP or the transaction-start clocks.
func TestGCSQLUsesClockTimestamp(t *testing.T) {
	bad := regexp.MustCompile(`(?i)\bnow\(\)|current_timestamp|localtimestamp|transaction_timestamp\(|statement_timestamp\(`)
	for _, f := range gcSources {
		for _, lit := range sqlLiterals(t, f) {
			if bad.MatchString(lit.text) {
				t.Errorf("%s:%d: SQL uses a clock other than clock_timestamp(): %q", f, lit.line, lit.text)
			}
		}
	}
	gc := readFile(t, "migrations/postgres/0013_gc.sql")
	var code []string
	for l := range strings.SplitSeq(gc, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "--") {
			code = append(code, l)
		}
	}
	if m := bad.FindString(strings.Join(code, "\n")); m != "" {
		t.Errorf("0013_gc.sql uses %q", m)
	}
	if !strings.Contains(readFile(t, "postgres_gc.go"), "clock_timestamp()") {
		t.Error("postgres_gc.go never calls clock_timestamp(): the check reads the wrong file")
	}
}

// lockFirstExempt are the transactions of postgres_gc.go that take no
// digest lock, with the reason.
var lockFirstExempt = map[string]string{
	// B: both writes are conditional on the run and deadline A recorded
	// (P-3); it reads no state a lock would protect.
	"FinishBlobDelete": "B writes only conditionally on its own run and deadline",
	// Housekeeping of finished history, not protocol state.
	"PurgeGCHistory": "deletes finished history only",
}

// TestGCSQLLockFirst checks TX-1 statically: in every transaction of the
// protocol (a function literal passed to inTx in postgres_gc.go), the
// first statement sent, after an optional SET LOCAL, takes an advisory
// lock; in every writer that runs the guard, nothing reads GC state or
// writes a registered column before the guard (whose own statement
// order TestGuardStatementOrder in blobguard checks). It is an
// approximation over source order: the statements of a transaction are
// sent in the order they appear, which holds for this straight-line code.
func TestGCSQLLockFirst(t *testing.T) {
	fset, file := parseFile(t, "postgres_gc.go")
	checked := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		for _, tx := range inTxBodies(fn.Body) {
			if _, ok := lockFirstExempt[fn.Name.Name]; ok {
				continue
			}
			stmts := txStatements(tx)
			for len(stmts) > 0 && strings.HasPrefix(strings.TrimSpace(stmts[0]), "SET LOCAL") {
				stmts = stmts[1:]
			}
			if len(stmts) == 0 || !strings.Contains(stmts[0], "advisory_xact_lock") {
				t.Errorf("%s (%s): the transaction's first statement is not a lock: %q", fn.Name.Name, fset.Position(tx.Pos()), stmts)
			}
			checked++
		}
	}
	if checked < 3 {
		t.Fatalf("checked %d transactions: the parser misses PinBlob, MarkBlobs and DecideBlobDelete", checked)
	}

	// Writers: the guard comes before any GC-state read and any
	// registered-column helper.
	helpers := []string{"upsertDocument", "upsertArtifact", "insertHostedFile", "replaceHostedFile", "insertOCIManifest",
		"insertOCIBlobLink", "queueOCIBlobLink", "insertOCIUpload", "appendOCIUploadChunk", "upsertAttestation", "insertPromotedFile", "replacePromotedFile", "insertSBOM", "insertBundleImport", "insertTrashEntry"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	guarded := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		_, file := parseFile(t, f)
		ast.Inspect(file, func(n ast.Node) bool {
			body, ok := n.(*ast.BlockStmt)
			if !ok {
				return true
			}
			guardAt := token.NoPos
			ast.Inspect(body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok && guardAt == token.NoPos && callName(c) == "guard" {
					guardAt = c.Pos()
				}
				return true
			})
			if guardAt == token.NoPos {
				return true
			}
			guarded++
			ast.Inspect(body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if slices.Contains(helpers, callName(x)) && x.Pos() < guardAt {
						t.Errorf("%s: %s before the guard", f, callName(x))
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING && x.Pos() < guardAt && strings.Contains(x.Value, "gc_") {
						t.Errorf("%s: GC state read before the guard: %s", f, x.Value)
					}
				}
				return true
			})
			return false
		})
	}
	if guarded < 7 {
		t.Errorf("found %d guarded writers, want at least one per registered table", guarded)
	}

	// TX-1: in every transaction that runs the guard, the guard is the
	// transaction's first statement: no call that uses tx (a statement, a
	// lock, a helper) comes before it.
	guardFirst := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		fset, file := parseFile(t, f)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, body := range inTxBodies(fn.Body) {
				first := firstTxCall(body)
				if first == nil {
					continue
				}
				if !containsCall(body, "guard") {
					continue
				}
				guardFirst++
				if callName(first) != "guard" {
					t.Errorf("%s (%s): the transaction's first statement is %s, not the guard", fn.Name.Name, fset.Position(first.Pos()), callName(first))
				}
			}
		}
	}
	if guardFirst < 10 {
		t.Errorf("checked %d guarded transactions, want every guarded writer", guardFirst)
	}
}

// firstTxCall returns the first call in body, in source order, that uses
// the transaction: a method of tx, or a call given tx as an argument.
func firstTxCall(body *ast.BlockStmt) *ast.CallExpr {
	var first *ast.CallExpr
	isTx := func(e ast.Expr) bool { id, ok := e.(*ast.Ident); return ok && id.Name == "tx" }
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || (first != nil && c.Pos() >= first.Pos()) {
			return true
		}
		uses := false
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok && isTx(sel.X) {
			uses = true
		}
		for _, a := range c.Args {
			if isTx(a) {
				uses = true
			}
		}
		if uses {
			first = c
		}
		return true
	})
	return first
}

func containsCall(body *ast.BlockStmt, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && callName(c) == name {
			found = true
		}
		return !found
	})
	return found
}

// registeredWriteExempt are literals outside blobguard_helpers.go that
// write a registered table without writing its registered column, keyed
// by a fragment of the literal, with the reason.
var registeredWriteExempt = map[string]string{
	"UPDATE oci_blob_links SET size =": "SetBlobLinkSize writes the measured size of a link (ADR 0044); its digest is only in the WHERE",
}

// TestRegisteredWritesUseHelpers checks G-5: no SQL literal outside
// blobguard_helpers.go inserts into a registered table, or updates a
// registered column; such writes must go through a helper that takes a
// blobguard.Token. Deletes, and updates of other columns, need no guard.
func TestRegisteredWritesUseHelpers(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	type columnRE struct{ insert, set, update *regexp.Regexp }
	res := make([]columnRE, len(BlobRefColumns))
	for i, c := range BlobRefColumns {
		res[i] = columnRE{
			insert: regexp.MustCompile(`(?i)\bINSERT INTO ` + c.Table + `\b`),
			set:    regexp.MustCompile(`(?i)\b(UPDATE ` + c.Table + `\b|DO UPDATE)\s+SET\b.*\b` + c.Column + `\s*=`),
			update: regexp.MustCompile(`(?i)\bUPDATE ` + c.Table + `\b`),
		}
	}
	inserts, updates := 0, 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, lit := range sqlLiterals(t, f) {
			sql := strings.Join(strings.Fields(lit.text), " ")
			for i, c := range BlobRefColumns {
				ins := res[i].insert.MatchString(sql)
				upd := res[i].set.MatchString(sql) && (res[i].update.MatchString(sql) || ins)
				if !ins && !upd {
					continue
				}
				if f == "blobguard_helpers.go" {
					if ins {
						inserts++
					}
					if upd {
						updates++
					}
					continue
				}
				exempt := false
				for frag := range registeredWriteExempt {
					if strings.Contains(sql, frag) {
						exempt = true
					}
				}
				if !exempt {
					t.Errorf("%s:%d writes %s.%s outside blobguard_helpers.go: %q", f, lit.line, c.Table, c.Column, sql)
				}
			}
		}
	}
	if inserts < len(BlobRefColumns) || updates < 2 {
		t.Errorf("found %d inserts and %d updates in blobguard_helpers.go: the scanner is broken", inserts, updates)
	}
}

// sqlLit is a string literal (concatenations joined) and its line.
type sqlLit struct {
	text string
	line int
}

// sqlLiterals returns the string literals of a source file, with
// concatenated literals joined (a non-literal operand becomes a space).
func sqlLiterals(t *testing.T, f string) []sqlLit {
	t.Helper()
	fset, file := parseFile(t, f)
	var out []sqlLit
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				if s, ok := concat(x); ok {
					out = append(out, sqlLit{s, fset.Position(x.Pos()).Line})
					return false
				}
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				s, _ := strconv.Unquote(x.Value)
				out = append(out, sqlLit{s, fset.Position(x.Pos()).Line})
			}
		}
		return true
	})
	return out
}

// concat joins a + chain holding at least one string literal.
func concat(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, _ := strconv.Unquote(x.Value)
			return s, true
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			l, lok := concat(x.X)
			r, rok := concat(x.Y)
			return l + r, lok || rok
		}
	case *ast.ParenExpr:
		return concat(x.X)
	}
	return " ", false
}

// inTxBodies returns the bodies of function literals passed to inTx.
func inTxBodies(body *ast.BlockStmt) []*ast.BlockStmt {
	var out []*ast.BlockStmt
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || (callName(c) != "inTx" && callName(c) != "inTxRetry") || len(c.Args) == 0 {
			return true
		}
		if fl, ok := c.Args[len(c.Args)-1].(*ast.FuncLit); ok {
			out = append(out, fl.Body)
		}
		return true
	})
	return out
}

// txStatements returns, in source order, the SQL of tx.Exec, tx.Query and
// tx.QueryRow calls in body, and of the statements it queues in a batch
// (Batch.Queue), which are sent in the order they are queued.
func txStatements(body *ast.BlockStmt) []string {
	var out []string
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok || len(c.Args) < 2 {
			return true
		}
		if sel.Sel.Name == "Queue" {
			s, _ := concat(c.Args[0])
			out = append(out, s)
			return true
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "tx" {
			return true
		}
		switch sel.Sel.Name {
		case "Exec", "Query", "QueryRow":
			s, _ := concat(c.Args[1])
			out = append(out, s)
		}
		return true
	})
	return out
}

func callName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func parseFile(t *testing.T, f string) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return fset, file
}

func readFile(t *testing.T, f string) string {
	t.Helper()
	b, err := os.ReadFile(f) //nolint:gosec // A file of this package.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
