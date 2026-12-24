package meta

import (
	"fmt"
	"slices"
	"strings"
)

// This file reads the SQL of a migration and says which locks it takes on
// tables that exist before it, for SchemaStatus. It knows the statements
// migrations are written with; whatever it does not know it reports as
// unknown, never as harmless. Nothing here lists migrations: a new one is
// classified from its text like the others, and TestClassifierSeesEveryLock
// compares the result with the locks Postgres takes.

// The table locks a migration takes that keep others waiting, by their
// Postgres names.
const (
	lockModeRowExclusive      = "ROW EXCLUSIVE"
	lockModeShare             = "SHARE"
	lockModeShareRowExclusive = "SHARE ROW EXCLUSIVE"
	lockModeAccessExclusive   = "ACCESS EXCLUSIVE"
)

// What waits for a TableLock.
const (
	// LockBlocksWrites: every write to the table; reads go on.
	LockBlocksWrites = "writes"
	// LockBlocksAll: every read and write of the table.
	LockBlocksAll = "reads_and_writes"
	// LockBlocksChangedRows: writes of the rows the migration changes.
	LockBlocksChangedRows = "writes_of_changed_rows"
	// LockBlocksInsertedKeys: writes of the keys the migration inserts.
	LockBlocksInsertedKeys = "writes_of_inserted_keys"
)

// TableLock is one kind of lock a migration takes on a table that exists
// before it.
type TableLock struct {
	Table string `json:"table"`
	// Lock is the Postgres lock mode.
	Lock string `json:"lock"`
	// Blocks is one of the LockBlocks constants.
	Blocks string `json:"blocks"`
	// Long is whether the lock is held for a time that grows with the
	// data: locks last until the migration commits, so this is set when
	// the statement that takes it, or any later one of the migration,
	// scans, rewrites or indexes stored rows.
	Long bool `json:"long"`
	// For says what the lock is for.
	For []string `json:"for"`
	TableSize
}

// UnknownStatement is a statement the classifier cannot judge.
type UnknownStatement struct {
	Statement string `json:"statement"`
	Why       string `json:"why"`
}

// migrationPlan is what classify finds in one migration.
type migrationPlan struct {
	locks []TableLock
	// reads are the existing tables it reads through without blocking
	// anyone, which still takes time.
	reads       []string
	unknown     []UnknownStatement
	lockTimeout string
	// problems are reasons the migration will not do its work on this
	// database; found only when schemaState.relations is set.
	problems []SchemaProblem
}

// schemaRelation is one relation of the database's schema.
type schemaRelation struct {
	// kind is pg_class.relkind.
	kind string
	// rows is the planner's estimate, negative when there is none.
	rows int64
	// For an index: its table, and whether it is complete.
	table string
	valid bool
}

// schemaState follows what a sequence of migrations creates and drops.
type schemaState struct {
	// created holds the relations the migrations seen so far created. The
	// value is whether one was filled from stored data, so that working
	// through it takes time too. No replica that runs beside the migration
	// knows these, so locking them blocks nobody.
	created map[string]bool
	dropped map[string]bool
	// indexes maps the indexes created so far to their tables.
	indexes map[string]string
	// relations is what the database holds, or nil when classifying
	// without one.
	relations map[string]schemaRelation
}

func newSchemaState(relations map[string]schemaRelation) *schemaState {
	return &schemaState{created: map[string]bool{}, dropped: map[string]bool{}, indexes: map[string]string{}, relations: relations}
}

// inDatabase returns the relation name as the database holds it, unless an
// earlier statement dropped it.
func (s *schemaState) inDatabase(name string) (schemaRelation, bool) {
	r, ok := s.relations[name]
	return r, ok && !s.dropped[name]
}

func (s *schemaState) create(name string) {
	s.created[name] = false
}

func (s *schemaState) drop(name string) {
	delete(s.created, name)
	delete(s.indexes, name)
	s.dropped[name] = true
}

// classify reads one migration and moves s past it.
func (s *schemaState) classify(sql string) migrationPlan {
	c := &classifier{schemaState: s, lastWork: -1}
	statements, err := splitSQL(sql)
	for i, st := range statements {
		c.stmt = i
		if why := c.statement(&sqlCursor{t: st.tokens}); why != "" {
			c.plan.unknown = append(c.plan.unknown, UnknownStatement{Statement: st.summary(), Why: why})
		}
	}
	if err != nil {
		c.plan.unknown = append(c.plan.unknown, UnknownStatement{Statement: "the rest of the file", Why: err.Error()})
	}
	for _, l := range c.taken {
		l.Long = l.stmt <= c.lastWork
		i := slices.IndexFunc(c.plan.locks, func(o TableLock) bool {
			return o.Table == l.Table && o.Lock == l.Lock && o.Blocks == l.Blocks
		})
		if i < 0 {
			c.plan.locks = append(c.plan.locks, l.TableLock)
			continue
		}
		o := &c.plan.locks[i]
		o.Long = o.Long || l.Long
		if !slices.Contains(o.For, l.For[0]) {
			o.For = append(o.For, l.For[0])
		}
	}
	return c.plan
}

type classifier struct {
	*schemaState
	plan  migrationPlan
	taken []takenLock
	// stmt is the statement being read, and lastWork the last one that
	// works through stored rows.
	stmt, lastWork int
}

type takenLock struct {
	TableLock
	stmt int
}

// lock records that the statement locks table; work is whether it also
// works through the table's rows.
func (c *classifier) lock(table, mode, blocks string, work bool, why string) {
	filled, created := c.created[table]
	if work && (!created || filled) {
		c.lastWork = c.stmt
	}
	if !created {
		c.taken = append(c.taken, takenLock{TableLock{Table: table, Lock: mode, Blocks: blocks, For: []string{why}}, c.stmt})
	}
}

// read records that the statement reads table and reports whether that
// takes time.
func (c *classifier) read(table string) bool {
	filled, created := c.created[table]
	if !created && !slices.Contains(c.plan.reads, table) {
		c.plan.reads = append(c.plan.reads, table)
	}
	if !created || filled {
		c.lastWork = c.stmt
		return true
	}
	return false
}

func (c *classifier) problem(kind, format string, a ...any) {
	c.plan.problems = append(c.plan.problems, SchemaProblem{Kind: kind, Message: fmt.Sprintf(format, a...)})
}

const (
	whyStatement = "this kind of statement is not one the check knows"
	whyForm      = "this form of the statement is not one the check knows"
)

// statement classifies one statement. It returns why it cannot, or "".
func (c *classifier) statement(p *sqlCursor) string {
	switch {
	case p.accept("create"):
		return c.createStatement(p)
	case p.accept("alter", "table"):
		return c.alterTable(p)
	case p.accept("alter", "function"), p.accept("comment", "on"):
		return "" // Neither locks a table against writes.
	case p.accept("drop"):
		return c.dropStatement(p)
	case p.accept("truncate"):
		p.accept("table")
		p.accept("only")
		return c.names(p, func(table string) string {
			c.lock(table, lockModeAccessExclusive, LockBlocksAll, false, "empties it")
			return ""
		})
	case p.accept("insert", "into"):
		return c.insert(p)
	case p.accept("update"):
		p.accept("only")
		return c.change(p, "updates rows")
	case p.accept("delete", "from"):
		p.accept("only")
		return c.change(p, "deletes rows")
	case p.accept("set", "local", "lock_timeout"):
		if (p.accept("=") || p.accept("to")) && len(p.rest()) == 1 {
			c.plan.lockTimeout = p.next().text
			return ""
		}
		return whyForm
	case p.accept("do"):
		return "a DO block runs code, which the check does not read"
	}
	return whyStatement
}

func (c *classifier) createStatement(p *sqlCursor) string {
	replace := p.accept("or", "replace")
	if p.accept("function") {
		return "" // Its body does not run.
	}
	if p.accept("constraint", "trigger") || p.accept("trigger") {
		for !p.done() && !p.accept("on") {
			p.next()
		}
		table, ok := p.name()
		if !ok || p.peek() == "from" {
			return whyForm
		}
		c.lock(table, lockModeShareRowExclusive, LockBlocksWrites, false, "creates a trigger")
		return ""
	}
	if replace {
		return whyStatement
	}
	if p.accept("unique", "index") || p.accept("index") {
		return c.createIndex(p)
	}
	if p.accept("sequence") {
		ifNotExists := p.accept("if", "not", "exists")
		name, ok := p.name()
		if !ok {
			return whyForm
		}
		c.createRelation(name, ifNotExists)
		return ""
	}
	p.accept("unlogged")
	if p.accept("table") {
		return c.createTable(p)
	}
	return whyStatement
}

// createRelation records that the statement creates name, unless it is
// there already.
func (c *classifier) createRelation(name string, ifNotExists bool) {
	if _, exists := c.inDatabase(name); exists {
		if !ifNotExists {
			c.problem(ProblemWillFail, "the database already has a relation named %s, which this migration creates: it will fail", name)
		}
		return
	}
	c.create(name)
}

func (c *classifier) createTable(p *sqlCursor) string {
	ifNotExists := p.accept("if", "not", "exists")
	name, ok := p.name()
	if !ok || p.peek() != "(" {
		return whyForm // CREATE TABLE ... AS, PARTITION OF, OF.
	}
	columns, ok := p.parens()
	if !ok {
		return whyForm
	}
	c.createRelation(name, ifNotExists)
	if p.accept("with") {
		if _, ok := p.parens(); !ok {
			return whyForm
		}
	}
	if !p.done() {
		return whyForm // INHERITS, PARTITION BY, ...
	}
	for _, column := range splitTokens(columns) {
		q := &sqlCursor{t: column}
		if q.peek() == "like" {
			return whyForm
		}
		for !q.done() {
			if !q.accept("references") {
				q.next()
				continue
			}
			table, ok := q.name()
			if !ok {
				return whyForm
			}
			if table != name {
				c.lock(table, lockModeShareRowExclusive, LockBlocksWrites, false, "adds a foreign key to it from "+name)
			}
		}
	}
	return ""
}

func (c *classifier) createIndex(p *sqlCursor) string {
	ifNotExists := p.accept("if", "not", "exists")
	name, ok := p.name()
	if !ok || !p.accept("on") {
		return whyForm // CONCURRENTLY, or an index without a name.
	}
	p.accept("only")
	table, ok := p.name()
	if !ok {
		return whyForm
	}
	if r, exists := c.inDatabase(name); exists {
		switch {
		case !ifNotExists:
			c.problem(ProblemWillFail, "the database already has a relation named %s, and this migration creates that index without IF NOT EXISTS: it will fail. Drop the index if you built it yourself", name)
		case r.table != table:
			c.problem(ProblemWillFail, "%s, which this migration wants to be an index on %s, is something else in the database: the index will be missing", name, table)
		case !r.valid:
			c.problem(ProblemInvalidIndex, "the index %s is invalid (a concurrent build that failed, or is still running) and this migration would keep it: wait for the build, or drop it", name)
		default:
			c.lock(table, lockModeShare, LockBlocksWrites, false, "finds the index "+name+" built already")
		}
		return ""
	}
	c.indexes[name] = table
	c.lock(table, lockModeShare, LockBlocksWrites, true, "builds the index "+name)
	return ""
}

func (c *classifier) dropStatement(p *sqlCursor) string {
	switch {
	case p.accept("table"):
		p.accept("if", "exists")
		return c.names(p, func(table string) string {
			c.lock(table, lockModeAccessExclusive, LockBlocksAll, false, "drops it (and locks the tables its foreign keys name)")
			c.drop(table)
			return ""
		})
	case p.accept("sequence"):
		p.accept("if", "exists")
		return c.names(p, func(name string) string {
			c.lock(name, lockModeAccessExclusive, LockBlocksAll, false, "drops the sequence")
			c.drop(name)
			return ""
		})
	case p.accept("index"):
		p.accept("if", "exists")
		return c.names(p, func(name string) string {
			table, ok := c.indexes[name]
			if !ok {
				r, exists := c.inDatabase(name)
				if !exists || r.table == "" {
					return "it does not say which table the index " + name + " is on"
				}
				table = r.table
			}
			c.lock(table, lockModeAccessExclusive, LockBlocksAll, false, "drops the index "+name)
			c.drop(name)
			return ""
		})
	case p.accept("trigger"):
		p.accept("if", "exists")
		if _, ok := p.name(); !ok || !p.accept("on") {
			return whyForm
		}
		return c.names(p, func(table string) string {
			c.lock(table, lockModeAccessExclusive, LockBlocksAll, false, "drops a trigger")
			return ""
		})
	case p.accept("function"):
		for !p.done() {
			if p.next().is("cascade") {
				return "CASCADE may drop triggers of tables it does not name"
			}
		}
		return ""
	}
	return whyStatement
}

// names calls f for each name of a comma-separated list that ends the
// statement. CASCADE is unknown: it reaches relations the text does not
// name.
func (c *classifier) names(p *sqlCursor, f func(string) string) string {
	for {
		name, ok := p.name()
		if !ok {
			return whyForm
		}
		if why := f(name); why != "" {
			return why
		}
		if p.accept(",") {
			continue
		}
		p.accept("restrict")
		if p.done() {
			return ""
		}
		return whyForm
	}
}

func (c *classifier) alterTable(p *sqlCursor) string {
	p.accept("if", "exists")
	p.accept("only")
	table, ok := p.name()
	if !ok {
		return whyForm
	}
	why := ""
	for _, action := range splitTokens(p.rest()) {
		if w := c.alterAction(table, &sqlCursor{t: action}); w != "" {
			why = w
		}
	}
	return why
}

// alterAction classifies one action of ALTER TABLE.
func (c *classifier) alterAction(table string, p *sqlCursor) string {
	exclusive := func(work bool, why string) {
		c.lock(table, lockModeAccessExclusive, LockBlocksAll, work, why)
	}
	switch {
	case p.accept("add", "column"):
		return c.addColumn(table, p)
	case p.accept("add"):
		switch p.peek() {
		case "constraint", "check", "foreign", "unique", "primary", "exclude":
			return c.addConstraint(table, p)
		}
		return c.addColumn(table, p)
	case p.accept("drop", "constraint"):
		exclusive(false, "drops a constraint (a foreign key's also locks the table it names)")
		return p.lastName()
	case p.accept("drop", "column"):
		exclusive(false, "drops a column")
		return p.lastName()
	case p.accept("validate", "constraint"):
		c.read(table) // SHARE UPDATE EXCLUSIVE: writes go on.
		return ""
	case p.accept("enable", "trigger"), p.accept("disable", "trigger"):
		c.lock(table, lockModeShareRowExclusive, LockBlocksWrites, false, "switches a trigger")
		return ""
	case p.accept("alter"):
		p.accept("column")
		if _, ok := p.name(); !ok {
			return whyForm
		}
		switch {
		case p.accept("set", "not", "null"):
			exclusive(true, "scans it for NULLs")
		case p.accept("drop", "not", "null"), p.accept("drop", "default"), p.accept("set", "default"):
			exclusive(false, "changes a column's definition")
		case p.accept("type"), p.accept("set", "data", "type"):
			exclusive(true, "changes a column's type, which may rewrite the table and its indexes")
		default:
			return whyForm
		}
		return ""
	}
	return whyForm
}

// addColumn classifies ADD COLUMN. Postgres stores a constant or stable
// default in the catalog; anything else rewrites the table, and a CHECK is
// verified by scanning it.
func (c *classifier) addColumn(table string, p *sqlCursor) string {
	p.accept("if", "not", "exists")
	column, ok := p.name()
	if !ok {
		return whyForm
	}
	exclusive := func(work bool, what string) {
		c.lock(table, lockModeAccessExclusive, LockBlocksAll, work, "adds the column "+column+what)
	}
	switch p.peek() {
	case "serial", "bigserial", "smallserial":
		exclusive(true, ", which rewrites the table")
		return ""
	}
	if !p.dataType() {
		exclusive(false, "")
		return "the column " + column + " has a type the check does not know, which may rewrite the table"
	}
	var references []string
	var checked, indexed, rewritten, hasDefault bool
	why := ""
	for !p.done() && why == "" {
		switch {
		case p.accept("not", "null"), p.accept("null"):
		case p.accept("collate"), p.accept("constraint"):
			if _, ok := p.name(); !ok {
				why = whyForm
			}
		case p.accept("check"):
			checked = true
			if _, ok := p.parens(); !ok {
				why = whyForm
			}
		case p.accept("unique"), p.accept("primary", "key"):
			indexed = true
		case p.accept("references"):
			ref, ok := p.name()
			if !ok || !p.foreignKeyTail() {
				why = whyForm
			}
			if ok {
				references = append(references, ref)
			}
		case p.accept("default"):
			switch expr := p.defaultExpr(); defaultCost(expr) {
			case defaultNull:
			case defaultStored:
				hasDefault = true
			case defaultRewrites:
				rewritten = true
			case defaultUnknown:
				why = "the default of the column " + column + " may rewrite the table"
			}
		case p.accept("generated"):
			rewritten = true
			p.i = len(p.t)
		default:
			why = whyForm
		}
	}
	switch {
	case rewritten:
		exclusive(true, ", which rewrites the table")
	case indexed:
		exclusive(true, " and builds its index")
	case checked:
		exclusive(true, " with a CHECK, which scans the table")
	case hasDefault && len(references) > 0:
		exclusive(true, " with a foreign key, which scans the table")
	default:
		exclusive(false, "")
	}
	for _, ref := range references {
		if ref != table {
			c.lock(ref, lockModeShareRowExclusive, LockBlocksWrites, false, "adds a foreign key to it from "+table)
		}
	}
	return why
}

func (c *classifier) addConstraint(table string, p *sqlCursor) string {
	if p.accept("constraint") {
		if _, ok := p.name(); !ok {
			return whyForm
		}
	}
	// The tail decides whether existing rows are checked, so read it first.
	notValid := false
	if n := len(p.t); n >= 2 && p.t[n-2].is("not") && p.t[n-1].is("valid") {
		notValid = true
		p.t = p.t[:n-2]
	}
	switch {
	case p.accept("check"):
		why := "adds a CHECK, which scans the table"
		if notValid {
			why = "adds a CHECK for new rows"
		}
		c.lock(table, lockModeAccessExclusive, LockBlocksAll, !notValid, why)
		if _, ok := p.parens(); !ok {
			return whyForm
		}
		p.accept("no", "inherit")
		return p.end()
	case p.accept("foreign", "key"):
		_, ok := p.parens()
		if !ok || !p.accept("references") {
			return whyForm
		}
		ref, ok := p.name()
		if !ok {
			return whyForm
		}
		why := "adds a foreign key, which scans the table"
		if notValid {
			why = "adds a foreign key for new rows"
		}
		c.lock(table, lockModeShareRowExclusive, LockBlocksWrites, !notValid, why)
		if ref != table {
			c.lock(ref, lockModeShareRowExclusive, LockBlocksWrites, false, "adds a foreign key to it from "+table)
		}
		if !p.foreignKeyTail() {
			return whyForm
		}
		return p.end()
	case p.accept("unique"), p.accept("primary", "key"):
		c.lock(table, lockModeAccessExclusive, LockBlocksAll, true, "adds a key, which builds its index")
		return ""
	}
	return whyForm // EXCLUDE, or one of a later Postgres.
}

func (c *classifier) insert(p *sqlCursor) string {
	table, ok := p.name()
	if !ok {
		return whyForm
	}
	if p.peek() == "(" {
		if _, ok := p.parens(); !ok {
			return whyForm
		}
	}
	switch p.peek() {
	case "values", "default", "select":
	default:
		return whyForm
	}
	blocks := LockBlocksInsertedKeys
	for i := range p.t[:len(p.t)-1] {
		if p.t[i].is("do") && p.t[i+1].is("update") {
			blocks = LockBlocksChangedRows
		}
	}
	reads, why := queryReads(p.rest())
	work := false
	for _, r := range reads {
		if c.read(r) {
			work = true
		}
	}
	if _, created := c.created[table]; created && work {
		c.created[table] = true
	}
	c.lock(table, lockModeRowExclusive, blocks, false, "inserts rows")
	return why
}

// change classifies UPDATE and DELETE after their first words.
func (c *classifier) change(p *sqlCursor, what string) string {
	table, ok := p.name()
	if !ok {
		return whyForm
	}
	c.lock(table, lockModeRowExclusive, LockBlocksChangedRows, true, what)
	reads, why := queryReads(p.rest())
	for _, r := range reads {
		c.read(r)
	}
	return why
}

// harmlessFunctions are functions that a statement copying data may call
// without the check having to say more: they read and lock nothing.
var harmlessFunctions = wordSet(`abs array_agg bool_and bool_or btrim cardinality ceil char_length coalesce concat count
	date_trunc decode digest encode extract floor format gen_random_uuid greatest jsonb_agg jsonb_array_elements
	jsonb_array_length jsonb_build_object jsonb_typeof least left length lower ltrim max md5 min now nullif octet_length
	position regexp_replace replace right round row row_number rtrim sha256 split_part starts_with string_agg strpos
	substring sum to_char to_timestamp translate trim unnest upper`)

// queryWords are the words that may stand before a parenthesis without
// being a function.
var queryWords = wordSet(`all and any array as between by case conflict distinct else except exists filter from group having
	in intersect is join lateral like limit not offset on or order over partition returning select set some then union using
	values when where`)

// queryReads returns the relations a data-changing statement reads, from
// the part after its target, and why it may do more than that.
func queryReads(t []sqlToken) (reads []string, why string) {
	type level struct {
		// from is whether a comma at this level starts another table.
		from bool
		// noFrom is set in the arguments of extract(x FROM y) and the
		// like, whose FROM names no table.
		noFrom bool
	}
	levels := []level{{}}
	table := false // The next token starts a table expression.
	for i, tok := range t {
		at := &levels[len(levels)-1]
		next := sqlToken{}
		if i+1 < len(t) {
			next = t[i+1]
		}
		switch {
		case tok.is("("):
			levels = append(levels, level{noFrom: i > 0 && t[i-1].isOneOf("extract", "substring", "trim", "overlay")})
			continue // (a JOIN b): still a table.
		case tok.is(")"):
			if len(levels) == 1 {
				return reads, whyForm
			}
			levels, table = levels[:len(levels)-1], false
		case tok.is(","):
			table = at.from
		case tok.isOneOf("from", "join", "using"):
			if at.noFrom || i > 0 && t[i-1].is("distinct") || tok.is("using") && next.is("(") {
				continue
			}
			at.from, table = true, true
		case tok.isOneOf("select", "where", "group", "order", "having", "limit", "offset", "window", "union", "intersect",
			"except", "returning", "set", "values"):
			at.from, table = false, false
		case tok.isOneOf("with", "for", "into", "table"):
			why = "it uses " + strings.ToUpper(tok.text) + ", which the check does not follow"
		case table && tok.isOneOf("only", "lateral"):
		case next.is("("):
			table = false
			if tok.kind == sqlString || tok.kind == sqlNumber || tok.kind == sqlSymbol {
				continue
			}
			if tok.kind == sqlQuoted || !harmlessFunctions[tok.text] && !queryWords[tok.text] && !plainTypes[tok.text] {
				why = "it calls " + tok.text + "(), which the check does not read"
			}
		case table:
			table = false
			if !tok.isName() || next.is(".") {
				why = whyForm
				continue
			}
			if !slices.Contains(reads, tok.text) {
				reads = append(reads, tok.text)
			}
		}
	}
	return reads, why
}

func wordSet(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// plainTypes are the column types without a constraint of their own, which
// a domain could have.
var plainTypes = wordSet(`bigint bool boolean bytea char character cidr date double float4 float8 inet int int2 int4 int8
	integer interval json jsonb macaddr numeric real smallint text time timestamp timestamptz tsvector uuid varchar`)

type defaultKind int

const (
	defaultNull defaultKind = iota
	defaultStored
	defaultRewrites
	defaultUnknown
)

// defaultCost says what adding a column with the default expr does to the
// rows stored already. Only a volatile expression differs from row to row.
func defaultCost(expr []sqlToken) defaultKind {
	if len(expr) == 1 && expr[0].is("null") {
		return defaultNull
	}
	kind := defaultStored
	for i, tok := range expr {
		if tok.kind == sqlQuoted {
			return defaultUnknown
		}
		if tok.kind != sqlWord {
			continue
		}
		switch {
		case tok.isOneOf("gen_random_uuid", "random", "clock_timestamp", "timeofday", "nextval"):
			kind = defaultRewrites
		case tok.isOneOf("null", "true", "false", "now", "current_timestamp", "transaction_timestamp", "statement_timestamp", "current_date"):
		case plainTypes[tok.text] && i+1 < len(expr) && expr[i+1].kind == sqlString, // interval '1 day'
			plainTypes[tok.text] && i > 0 && expr[i-1].is(":"):
		default:
			return defaultUnknown
		}
	}
	return kind
}

type sqlTokenKind int

const (
	sqlWord sqlTokenKind = iota + 1
	sqlQuoted
	sqlString
	sqlNumber
	sqlSymbol
)

// sqlToken is one token: a word in lower case, a quoted identifier or a
// string without its quotes, a number, or one character of anything else.
type sqlToken struct {
	kind sqlTokenKind
	text string
}

// is reports whether t is the keyword or symbol s; a quoted identifier or
// a string never is.
func (t sqlToken) is(s string) bool {
	return (t.kind == sqlWord || t.kind == sqlSymbol) && t.text == s
}

func (t sqlToken) isOneOf(words ...string) bool { return slices.ContainsFunc(words, t.is) }

func (t sqlToken) isName() bool { return t.kind == sqlWord || t.kind == sqlQuoted }

type sqlStatement struct {
	tokens []sqlToken
	text   string
}

// summary is the statement on one line, shortened.
func (s sqlStatement) summary() string {
	const limit = 100
	r := []rune(strings.Join(strings.Fields(s.text), " "))
	if len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return string(r)
}

// splitSQL splits sql into its statements, without comments. On an error
// (a literal or comment that does not end) it returns those before it.
func splitSQL(sql string) ([]sqlStatement, error) {
	var out []sqlStatement
	var cur sqlStatement
	start := -1
	add := func(kind sqlTokenKind, text string, at int) {
		if start < 0 {
			start = at
		}
		cur.tokens = append(cur.tokens, sqlToken{kind, text})
	}
	end := func(at int) {
		if len(cur.tokens) > 0 {
			cur.text = sql[start:at]
			out = append(out, cur)
		}
		cur, start = sqlStatement{}, -1
	}
	for i := 0; i < len(sql); {
		ch := sql[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f':
			i++
		case strings.HasPrefix(sql[i:], "--"):
			n := strings.IndexByte(sql[i:], '\n')
			if n < 0 {
				n = len(sql) - i
			}
			i += n
		case strings.HasPrefix(sql[i:], "/*"):
			depth, j := 1, i+2
			for ; depth > 0 && j < len(sql); j++ {
				switch {
				case strings.HasPrefix(sql[j:], "/*"):
					depth++
					j++
				case strings.HasPrefix(sql[j:], "*/"):
					depth--
					j++
				}
			}
			if depth > 0 {
				return out, fmt.Errorf("a comment does not end")
			}
			i = j
		case ch == ';':
			end(i)
			i++
		case ch == '\'' || ch == '"':
			// Backslash escapes only in E'...'.
			escapes := ch == '\'' && i > 0 && (sql[i-1] == 'e' || sql[i-1] == 'E') &&
				len(cur.tokens) > 0 && cur.tokens[len(cur.tokens)-1] == sqlToken{sqlWord, "e"}
			var b strings.Builder
			j := i + 1
			for ; j < len(sql); j++ {
				if escapes && sql[j] == '\\' {
					j++
				} else if sql[j] == ch {
					if j+1 >= len(sql) || sql[j+1] != ch {
						break
					}
					j++
				}
				if j < len(sql) {
					b.WriteByte(sql[j])
				}
			}
			if j >= len(sql) {
				return out, fmt.Errorf("a quote does not end")
			}
			kind := sqlQuoted
			if ch == '\'' {
				kind = sqlString
				if escapes {
					cur.tokens = cur.tokens[:len(cur.tokens)-1]
				}
			}
			add(kind, b.String(), i)
			i = j + 1
		case ch == '$' && dollarTag.MatchString(sql[i:]):
			tag := dollarTag.FindString(sql[i:])
			n := strings.Index(sql[i+len(tag):], tag)
			if n < 0 {
				return out, fmt.Errorf("a dollar quote does not end")
			}
			add(sqlString, sql[i+len(tag):i+len(tag)+n], i)
			i += n + 2*len(tag)
		case isSQLWordByte(ch):
			j := i
			for j < len(sql) && (isSQLWordByte(sql[j]) || sql[j] == '$') {
				j++
			}
			kind := sqlWord
			if ch >= '0' && ch <= '9' {
				kind = sqlNumber
			}
			add(kind, strings.ToLower(sql[i:j]), i)
			i = j
		default:
			add(sqlSymbol, string(ch), i)
			i++
		}
	}
	end(len(sql))
	return out, nil
}

func isSQLWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}

// splitTokens splits t at its commas outside parentheses.
func splitTokens(t []sqlToken) [][]sqlToken {
	var out [][]sqlToken
	depth, from := 0, 0
	for i, tok := range t {
		switch {
		case tok.isOneOf("(", "["):
			depth++
		case tok.isOneOf(")", "]"):
			depth--
		case depth == 0 && tok.is(","):
			out = append(out, t[from:i])
			from = i + 1
		}
	}
	return append(out, t[from:])
}

// sqlCursor reads the tokens of a statement in order.
type sqlCursor struct {
	t []sqlToken
	i int
}

func (p *sqlCursor) done() bool { return p.i >= len(p.t) }

func (p *sqlCursor) rest() []sqlToken { return p.t[p.i:] }

func (p *sqlCursor) next() sqlToken {
	if p.done() {
		return sqlToken{}
	}
	p.i++
	return p.t[p.i-1]
}

// peek returns the next keyword or symbol, or "" for anything else.
func (p *sqlCursor) peek() string {
	if p.done() || p.t[p.i].kind != sqlWord && p.t[p.i].kind != sqlSymbol {
		return ""
	}
	return p.t[p.i].text
}

// accept moves past words if they come next, all of them.
func (p *sqlCursor) accept(words ...string) bool {
	if len(p.rest()) < len(words) {
		return false
	}
	for k, w := range words {
		if !p.t[p.i+k].is(w) {
			return false
		}
	}
	p.i += len(words)
	return true
}

// name reads an identifier. A qualified one is refused: migrations leave
// names to the search path, so it is not a table of the schema.
func (p *sqlCursor) name() (string, bool) {
	if p.done() || !p.t[p.i].isName() {
		return "", false
	}
	name := p.next().text
	return name, p.peek() != "."
}

// parens reads a parenthesised group and returns what is inside.
func (p *sqlCursor) parens() ([]sqlToken, bool) {
	if p.peek() != "(" {
		return nil, false
	}
	start, depth := p.i+1, 0
	for !p.done() {
		switch t := p.next(); {
		case t.is("("):
			depth++
		case t.is(")"):
			if depth--; depth == 0 {
				return p.t[start : p.i-1], true
			}
		}
	}
	return nil, false
}

// lastName reads the name that ends the statement. CASCADE after it is
// refused, as in classifier.names.
func (p *sqlCursor) lastName() string {
	if _, ok := p.name(); !ok {
		return whyForm
	}
	p.accept("restrict")
	return p.end()
}

// end refuses anything left.
func (p *sqlCursor) end() string {
	if !p.done() {
		return whyForm
	}
	return ""
}

// dataType reads one of plainTypes, with its length and array brackets.
func (p *sqlCursor) dataType() bool {
	if !plainTypes[p.peek()] {
		return false
	}
	t := p.next()
	if t.is("double") && !p.accept("precision") {
		return false
	}
	p.accept("varying")
	if p.peek() == "(" {
		if _, ok := p.parens(); !ok {
			return false
		}
	}
	if !p.accept("with", "time", "zone") {
		p.accept("without", "time", "zone")
	}
	for p.accept("[", "]") {
	}
	return true
}

// defaultExpr reads the expression after DEFAULT, up to the next column
// constraint.
func (p *sqlCursor) defaultExpr() []sqlToken {
	start, depth := p.i, 0
	for !p.done() {
		t := p.t[p.i]
		if p.i > start && depth == 0 && t.isOneOf("not", "null", "check", "references", "unique", "primary", "constraint", "collate", "generated") {
			break
		}
		if t.is("(") {
			depth++
		} else if t.is(")") {
			depth--
		}
		p.i++
	}
	return p.t[start:p.i]
}

// foreignKeyTail reads what may follow REFERENCES table, none of which
// changes the locks.
func (p *sqlCursor) foreignKeyTail() bool {
	if p.peek() == "(" {
		if _, ok := p.parens(); !ok {
			return false
		}
	}
	for {
		switch {
		case p.accept("match", "full"), p.accept("match", "simple"),
			p.accept("deferrable"), p.accept("not", "deferrable"),
			p.accept("initially", "deferred"), p.accept("initially", "immediate"):
		case p.accept("on", "delete"), p.accept("on", "update"):
			if !p.accept("cascade") && !p.accept("restrict") && !p.accept("no", "action") &&
				!p.accept("set", "null") && !p.accept("set", "default") {
				return false
			}
		default:
			return true
		}
	}
}
