package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// This file applies PATCH requests (RFC 7644, section 3.5.2) as the
// identity providers send them. Besides the RFC's forms it takes what
// Okta and Microsoft Entra ID are documented to send:
//
//   - operation names in any case ("Add", "Replace", "Remove");
//   - a replace or add without a path whose value is an object of
//     attributes, whose names may themselves be paths ("name.givenName") or
//     carry the schema URN;
//   - booleans as the strings "True" and "False";
//   - a replace of values that a filter selects when none matches, which
//     adds the value the filter describes ("emails[type eq \"work\"].value");
//   - a remove of members that lists them in its value instead of a filter.
//
// Attributes this server does not keep are ignored, as in a PUT.

// maxPatchOperations bounds the operations of one request.
const maxPatchOperations = 1000

// patchOp is one operation of a PatchOp message.
type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

// patchError is a refused PATCH with the scimType that says why.
type patchError struct{ scimType, msg string }

func (e *patchError) Error() string { return e.msg }

func patchErrorf(scimType, format string, args ...any) error {
	return &patchError{scimType, fmt.Sprintf(format, args...)}
}

// parsePatch reads a PatchOp message.
func parsePatch(doc object, body []byte) ([]patchOp, error) {
	if !hasSchema(doc, messagePatch) {
		return nil, patchErrorf("invalidSyntax", "the body must be a PatchOp message: schemas must contain %q", messagePatch)
	}
	var msg struct {
		Operations []patchOp `json:"Operations"`
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		return nil, patchErrorf("invalidSyntax", "Operations must be a list of operations with an op, an optional path and a value")
	}
	switch {
	case len(msg.Operations) == 0:
		return nil, patchErrorf("invalidSyntax", "Operations is required and must not be empty")
	case len(msg.Operations) > maxPatchOperations:
		return nil, patchErrorf("invalidSyntax", "more than %d operations", maxPatchOperations)
	}
	for i := range msg.Operations {
		op := &msg.Operations[i]
		switch op.Op = strings.ToLower(op.Op); op.Op {
		case "add", "replace", "remove":
		default:
			return nil, patchErrorf("invalidSyntax", "operation %d: op must be add, replace or remove", i)
		}
	}
	return msg.Operations, nil
}

func hasSchema(doc object, urn string) bool {
	_, v, _ := field(doc, "schemas")
	list, _ := v.([]any)
	for _, s := range list {
		if s, ok := s.(string); ok && strings.EqualFold(s, urn) {
			return true
		}
	}
	return false
}

// value decodes an operation's value; ok is false without one.
func (op patchOp) value() (v any, ok bool, err error) {
	if len(op.Value) == 0 {
		return nil, false, nil
	}
	if err := json.Unmarshal(op.Value, &v); err != nil {
		return nil, false, patchErrorf("invalidSyntax", "a value is not JSON")
	}
	return v, v != nil, nil
}

// targets returns the paths and values an operation is about: its path
// and value, or, without a path, one per member of its value. core is the
// URN of the resource's own schema; a target of another schema (an
// extension this server does not keep) is left out.
func (op patchOp) targets(core string) ([]Path, []any, error) {
	v, hasValue, err := op.value()
	if err != nil {
		return nil, nil, err
	}
	var paths []Path
	var values []any
	add := func(raw string, v any) error {
		p, err := ParsePath(raw)
		if err != nil {
			return patchErrorf("invalidPath", "the path %q: %s", shorten(raw), strings.TrimPrefix(err.Error(), errFilter.Error()+": "))
		}
		if p.Attr.URI != "" && !strings.EqualFold(p.Attr.URI, core) {
			return nil
		}
		p.Attr.URI = ""
		paths, values = append(paths, p), append(values, v)
		return nil
	}
	if op.Path != "" {
		if op.Op != "remove" && !hasValue {
			return nil, nil, patchErrorf("invalidValue", "%s of %q needs a value", op.Op, shorten(op.Path))
		}
		if err := add(op.Path, v); err != nil {
			return nil, nil, err
		}
		return paths, values, nil
	}
	obj, isObject := v.(object)
	switch {
	case op.Op == "remove":
		return nil, nil, patchErrorf("noTarget", "remove needs a path")
	case !isObject:
		return nil, nil, patchErrorf("invalidValue", "%s without a path needs an object of attributes as its value", op.Op)
	}
	for k, v := range obj {
		if strings.EqualFold(k, core) {
			// The resource's own schema as a key holds its attributes.
			inner, isObject := v.(object)
			if !isObject {
				return nil, nil, patchErrorf("invalidValue", "%q must be an object of attributes", k)
			}
			for k, v := range inner {
				if err := add(k, v); err != nil {
					return nil, nil, err
				}
			}
			continue
		}
		if strings.HasPrefix(strings.ToLower(k), "urn:") && !strings.HasPrefix(strings.ToLower(k), strings.ToLower(core)+":") {
			continue // An extension's object or attribute.
		}
		if err := add(k, v); err != nil {
			return nil, nil, err
		}
	}
	return paths, values, nil
}

// patchUser applies ops to doc, a User resource as this server writes it,
// in place.
func patchUser(doc object, ops []patchOp) error {
	for i, op := range ops {
		paths, values, err := op.targets(schemaUser)
		if err != nil {
			return err
		}
		for j, p := range paths {
			if err := patchAttribute(doc, op.Op, p, values[j]); err != nil {
				if pe, ok := errors.AsType[*patchError](err); ok {
					return patchErrorf(pe.scimType, "operation %d: %s", i, pe.msg)
				}
				return err
			}
		}
	}
	return nil
}

// patchAttribute applies one operation to one attribute of doc.
func patchAttribute(doc object, op string, p Path, v any) error {
	key, cur, _ := field(doc, p.Attr.Name)
	for _, readOnly := range []string{"id", "meta", "schemas"} {
		if strings.EqualFold(p.Attr.Name, readOnly) {
			return nil // A client that echoes them changes nothing.
		}
	}
	if p.Filter == nil {
		sub := p.Attr.Sub
		switch {
		case op == "remove" && sub == "":
			delete(doc, key)
		case op == "remove":
			if o, isObject := cur.(object); isObject {
				k, _, _ := field(o, sub)
				delete(o, k)
			}
		case sub != "":
			o, isObject := cur.(object)
			if !isObject {
				if cur != nil {
					return patchErrorf("invalidPath", "%s has no sub-attribute %s", p.Attr.Name, sub)
				}
				o = object{}
				doc[key] = o
			}
			k, _, _ := field(o, sub)
			o[k] = v
		default:
			list, isList := cur.([]any)
			more, moreIsList := v.([]any)
			if op == "add" && isList && moreIsList {
				doc[key] = append(list, more...)
				break
			}
			doc[key] = v
		}
		return nil
	}
	// The values of a multi-valued attribute that the filter selects.
	list, isList := cur.([]any)
	if cur != nil && !isList {
		return patchErrorf("invalidPath", "%s has one value; a filter selects among several", p.Attr.Name)
	}
	var kept []any
	matched := false
	for _, e := range list {
		if !matches(p.Filter, e) {
			kept = append(kept, e)
			continue
		}
		matched = true
		switch {
		case op == "remove" && p.Sub == "":
			continue
		case op == "remove":
			if o, isObject := e.(object); isObject {
				k, _, _ := field(o, p.Sub)
				delete(o, k)
			}
		default:
			e = setValue(e, p.Sub, v)
		}
		kept = append(kept, e)
	}
	if !matched && op != "remove" {
		// Nothing to replace: the value the filter describes is added.
		e := object{}
		if eqs, ok := equalities(p.Filter); ok {
			for _, c := range eqs {
				if c.Path.Sub == "" {
					e[c.Path.Name] = c.Value
				}
			}
		}
		kept = append(kept, setValue(e, p.Sub, v))
	}
	if kept == nil {
		delete(doc, key)
		return nil
	}
	doc[key] = kept
	return nil
}

// setValue sets the sub-attribute sub of the value e to v, or, without
// one, makes v the value, keeping what e has that v does not say.
func setValue(e any, sub string, v any) any {
	o, isObject := e.(object)
	if sub != "" {
		if !isObject {
			o = object{}
		}
		k, _, _ := field(o, sub)
		o[k] = v
		return o
	}
	n, isNew := v.(object)
	if !isObject || !isNew {
		return v
	}
	for k, x := range n {
		key, _, _ := field(o, k)
		o[key] = x
	}
	return o
}

// groupPatch is what a PATCH of a Group comes to.
type groupPatch struct {
	// spec is the name and external ID after the operations.
	spec admin.SCIMGroupSpec
	// members is nil when no operation is about them.
	members *admin.SCIMMembers
}

// patchGroup works out what ops change of g. Members are kept as changes,
// not as a list read and written back, so that two requests that each add
// a member both do.
func patchGroup(g meta.UserGroup, ops []patchOp) (groupPatch, error) {
	out := groupPatch{spec: admin.SCIMGroupSpec{DisplayName: g.Name, ExternalID: g.ExternalID}}
	add, remove := map[int64]bool{}, map[int64]bool{}
	replace, touched := false, false
	for i, op := range ops {
		paths, values, err := op.targets(schemaGroup)
		if err != nil {
			return out, err
		}
		fail := func(scimType, format string, args ...any) (groupPatch, error) {
			return out, patchErrorf(scimType, "operation %d: %s", i, fmt.Sprintf(format, args...))
		}
		for j, p := range paths {
			v := values[j]
			switch {
			case p.Attr.Is("displayName", "") && p.Filter == nil:
				s, isString := v.(string)
				if op.Op == "remove" || !isString {
					return fail("invalidValue", "displayName must be a string and cannot be removed")
				}
				out.spec.DisplayName = s
			case p.Attr.Is("externalId", "") && p.Filter == nil:
				s, isString := v.(string)
				if op.Op != "remove" && !isString {
					return fail("invalidValue", "externalId must be a string")
				}
				out.spec.ExternalID = s
			case strings.EqualFold(p.Attr.Name, "members"):
				touched = true
				var ids []int64
				switch {
				case p.Filter != nil || p.Attr.Sub != "":
					// members[value eq "id"], and members.value eq is no path.
					eqs, ok := equalities(p.Filter)
					if op.Op != "remove" || !ok || len(eqs) != 1 || !eqs[0].Path.Is("value", "") || p.Sub != "" {
						return fail("invalidPath", "members are removed with the path members[value eq \"<id>\"], and added or replaced with the path members")
					}
					if ids, err = memberIDs(eqs[0].Value, false); err != nil {
						return fail("invalidFilter", "the value of a member is the id of a user, a string")
					}
				case v == nil && op.Op == "remove":
					replace = true
					clear(add)
					clear(remove)
					continue
				case v == nil:
					return fail("invalidValue", "%s of members needs a value", op.Op)
				default:
					if ids, err = memberIDs(v, op.Op != "remove"); err != nil {
						var iv *invalidValue
						errors.As(err, &iv)
						return fail("invalidValue", "%s", iv.msg)
					}
				}
				switch op.Op {
				case "replace":
					replace = true
					clear(add)
					clear(remove)
					fallthrough
				case "add":
					for _, id := range ids {
						add[id] = true
						delete(remove, id)
					}
				case "remove":
					for _, id := range ids {
						delete(add, id)
						if !replace {
							remove[id] = true
						}
					}
				}
				if len(add) > meta.MaxSCIMMembers || len(remove) > meta.MaxSCIMMembers {
					return fail("invalidValue", "more than %d members; send them in several requests", meta.MaxSCIMMembers)
				}
			}
			// Any other attribute a Group has here is read-only or not
			// kept.
		}
	}
	if touched {
		m := &admin.SCIMMembers{Replace: replace}
		for id := range add {
			m.Add = append(m.Add, id)
		}
		for id := range remove {
			m.Remove = append(m.Remove, id)
		}
		out.members = m
	}
	return out, nil
}
