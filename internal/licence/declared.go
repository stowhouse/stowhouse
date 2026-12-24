package licence

import (
	"slices"
	"strings"
)

// Declared is what a package declares as its licence, read: the one
// reading of it, which the licence rule (ADR 0031) and the licence report
// (ADR 0089) share.
type Declared struct {
	// Exprs are the declarations that are SPDX licence expressions. All
	// of them apply, as if joined by AND.
	Exprs []Expr
	// Invalid are the others.
	Invalid []Invalid
}

// Invalid is a declaration that is not an SPDX licence expression.
type Invalid struct {
	Text string
	Err  error
}

// ReadDeclared reads the licences a package declares.
func ReadDeclared(declared []string) Declared {
	var d Declared
	for _, s := range declared {
		e, err := Parse(s)
		if err != nil {
			d.Invalid = append(d.Invalid, Invalid{Text: s, Err: err})
			continue
		}
		d.Exprs = append(d.Exprs, e)
	}
	return d
}

// Known reports whether the licence is known: there is a declaration, and
// every one is an expression.
func (d Declared) Known() bool { return len(d.Exprs) > 0 && len(d.Invalid) == 0 }

// Expr is what d.Exprs, of which there is at least one, require together.
func (d Declared) Expr() Expr {
	if len(d.Exprs) == 1 {
		return d.Exprs[0]
	}
	e := Expr{Op: OpAnd}
	for _, x := range d.Exprs {
		e.add(x)
	}
	return e
}

// Normalize returns e as every expression of the same licences is written:
// with the identifiers the licence rule matches by (a deprecated one is
// replaced by what it stands for), and the operands of each AND and OR in
// byte order, once each. "MIT OR Apache-2.0" and "(apache-2.0 OR MIT)" are
// the same then. It does not simplify further, so "MIT OR (MIT AND ISC)"
// stays.
func (e Expr) Normalize() Expr {
	if e.Op == OpLicence {
		return Expr{Op: OpLicence, Licence: canonical(e.Licence)}
	}
	out := Expr{Op: e.Op}
	for _, a := range e.Args {
		out.add(a.Normalize())
	}
	slices.SortFunc(out.Args, func(a, b Expr) int { return strings.Compare(a.String(), b.String()) })
	out.Args = slices.CompactFunc(out.Args, func(a, b Expr) bool { return a.String() == b.String() })
	if len(out.Args) == 1 {
		return out.Args[0]
	}
	return out
}
