package query

import (
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// Format writes e, a condition on the records of entity, as text that Parse
// reads back to the same tree. Times are written in full.
func Format(entity string, e *meta.QueryExpr) string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	write(&b, entity, *e, 0)
	return b.String()
}

// Precedences of the connectives, for where parentheses are needed.
const (
	precOr = iota + 1
	precAnd
	precNot
)

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func write(b *strings.Builder, scope string, e meta.QueryExpr, outer int) {
	join := func(prec int, sep string) {
		if outer > prec {
			b.WriteByte('(')
		}
		for i, a := range e.Args {
			if i > 0 {
				b.WriteString(sep)
			}
			// One more than its own: an operand that is the same connective
			// was written in parentheses, and is a node of its own.
			write(b, scope, a, prec+1)
		}
		if outer > prec {
			b.WriteByte(')')
		}
	}
	switch e.Kind {
	case meta.QueryOr:
		join(precOr, " or ")
	case meta.QueryAnd:
		join(precAnd, " and ")
	case meta.QueryNot:
		b.WriteString("not ")
		if len(e.Args) == 1 {
			write(b, scope, e.Args[0], precNot)
		}
	case meta.QueryScope:
		inner, _ := meta.QueryRelation(scope, e.Scope)
		b.WriteString(e.Scope + "(")
		if len(e.Args) == 1 {
			write(b, inner, e.Args[0], 0)
		}
		b.WriteByte(')')
	case meta.QueryCompare:
		f, _ := meta.QueryFieldOf(scope, e.Field)
		b.WriteString(e.Field)
		if e.Key != "" {
			b.WriteString("." + e.Key)
		}
		value := func(v meta.QueryValue) string {
			switch f.Type {
			case meta.QueryInt:
				return strconv.FormatInt(v.Int, 10)
			case meta.QueryTime:
				return quote(v.Time.UTC().Format(time.RFC3339Nano))
			}
			return quote(v.Text)
		}
		switch e.Op {
		case meta.QueryExists:
			b.WriteString(" exists")
		case meta.QueryIn:
			vs := make([]string, len(e.Values))
			for i, v := range e.Values {
				vs[i] = value(v)
			}
			b.WriteString(" in (" + strings.Join(vs, ", ") + ")")
		default:
			b.WriteString(" " + string(e.Op))
			if len(e.Values) == 1 {
				b.WriteString(" " + value(e.Values[0]))
			}
		}
	}
}
