package licence

import (
	"slices"
	"strings"
)

// Lists are a licence rule's allow and deny lists (ADR 0031).
//
// A licence in an expression is judged against the entries that match it.
// An entry matches a licence with the same identifier, compared
// case-insensitively after deprecated identifiers are normalized
// ("GPL-2.0" is "GPL-2.0-only", "GPL-2.0+" is "GPL-2.0-or-later",
// "GPL-2.0-with-classpath-exception" is "GPL-2.0-only WITH
// Classpath-exception-2.0"). A deny entry for a GNU licence version matches
// both its "-only" and "-or-later" forms; an allow entry matches exactly,
// so allowing "GPL-3.0-only" does not allow "GPL-3.0-or-later". An entry
// without "+" also matches the licence with "+" (whoever may use version N
// may use "N or later" under N), but an entry with "+" matches only a
// licence with "+". An entry without WITH also matches the licence with
// any exception (an exception only adds permissions), but an entry with
// WITH matches only that exception. When both lists have a matching entry
// the more specific one wins (WITH over none, then "+" over none), and deny
// wins a tie.
//
// A licence is then allowed when a deny entry does not win and either an
// allow entry matches or the allow list is empty (a deny-list-only rule
// allows everything it does not deny). A grant, an entry of an exception
// that applies to the package, allows the licences it matches whatever the
// lists say.
type Lists struct {
	Allow []Licence
	Deny  []Licence
}

// Judgement is the outcome of judging an expression.
type Judgement struct {
	Allowed bool
	// Why lists, for an allowed expression, the licences it is allowed
	// under (one branch of each OR), and for a refused one the licences
	// that refused it, each with the reason ("GPL-3.0-only is denied").
	Why []string
}

// Judge decides whether e is allowed: a licence by the lists, an AND when
// every operand is allowed, an OR when any operand is. grants are licences
// allowed for this package whatever the lists say.
func (ls Lists) Judge(e Expr, grants []Licence) Judgement {
	switch e.Op {
	case OpAnd:
		var ok, bad []string
		for _, a := range e.Args {
			j := ls.Judge(a, grants)
			if j.Allowed {
				ok = append(ok, j.Why...)
			} else {
				bad = append(bad, j.Why...)
			}
		}
		if len(bad) > 0 {
			return Judgement{Why: dedupe(bad)}
		}
		return Judgement{Allowed: true, Why: dedupe(ok)}
	case OpOr:
		var bad []string
		for _, a := range e.Args {
			j := ls.Judge(a, grants)
			if j.Allowed {
				return j
			}
			bad = append(bad, j.Why...)
		}
		return Judgement{Why: dedupe(bad)}
	}
	return ls.judgeLicence(e.Licence, grants)
}

func (ls Lists) judgeLicence(l Licence, grants []Licence) Judgement {
	s := l.String()
	if best(grants, l, false) >= 0 {
		return Judgement{Allowed: true, Why: []string{s + " (by exception)"}}
	}
	d, a := best(ls.Deny, l, true), best(ls.Allow, l, false)
	switch {
	case d >= 0 && d >= a:
		return Judgement{Why: []string{s + " is denied"}}
	case a >= 0, len(ls.Allow) == 0:
		return Judgement{Allowed: true, Why: []string{s}}
	}
	return Judgement{Why: []string{s + " is not allowed"}}
}

// best returns the highest score of the entries matching l, or -1 when
// none does. deny selects the deny list's matching (see score).
func best(entries []Licence, l Licence, deny bool) int {
	top := -1
	for _, e := range entries {
		top = max(top, score(e, l, deny))
	}
	return top
}

// score is how specifically entry matches l: -1 for no match, else 2 for a
// WITH plus 1 for a "+". Both are compared in canonical form. A deny entry
// for a GNU licence version matches the whole version, "-only" and
// "-or-later" alike; an allow entry (or grant) matches exactly.
func score(entry, l Licence, deny bool) int {
	e, c := canonical(entry), canonical(l)
	sameID := strings.EqualFold(e.ID, c.ID)
	if fam := gnuFamily(e.ID); deny && fam != "" {
		sameID = fam == gnuFamily(c.ID)
	}
	switch {
	case !sameID, e.Plus && !c.Plus,
		e.Exception != "" && !strings.EqualFold(e.Exception, c.Exception):
		return -1
	}
	s := 0
	if e.Exception != "" {
		s += 2
	}
	if e.Plus {
		s++
	}
	return s
}

// Covers reports whether l names o: the same licence, which may come with
// an exception or a "+" that l leaves out. GPL-2.0 covers GPL-2.0-only
// WITH Classpath-exception-2.0, and not the other way round.
func (l Licence) Covers(o Licence) bool { return score(l, o, false) >= 0 }

// Key identifies what an allow entry (or grant) matches: two entries with
// one key match the same licences. Configuration validation uses it to
// find duplicates in an allow list.
func (l Licence) Key() string {
	c := canonical(l)
	return key(strings.ToLower(c.ID), c.Plus, c.Exception)
}

// DenyKey identifies what a deny entry matches, which for a GNU licence is
// the whole version ("gpl-3.0*" for GPL-3.0, GPL-3.0-only and
// GPL-3.0-or-later). Validation uses it to find duplicates in a deny list
// and an allow entry that a deny entry would always overrule.
func (l Licence) DenyKey() string {
	c := canonical(l)
	id := strings.ToLower(c.ID)
	if fam := gnuFamily(c.ID); fam != "" {
		id = strings.ToLower(fam) + "*"
	}
	return key(id, c.Plus, c.Exception)
}

func key(id string, plus bool, exception string) string {
	if plus {
		id += "+"
	}
	if exception != "" {
		id += " with " + strings.ToLower(exception)
	}
	return id
}

func dedupe(s []string) []string {
	out := s[:0:0]
	for _, x := range s {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}
