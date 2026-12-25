package scim

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Schema and message URNs (RFC 7643 and 7644).
const (
	schemaUser       = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup      = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaSPConfig   = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	schemaResType    = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema     = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	messageList      = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	messagePatch     = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	messageError     = "urn:ietf:params:scim:api:messages:2.0:Error"
	contentType      = "application/scim+json"
	resourceUsers    = "Users"
	resourceGroups   = "Groups"
	emailTypeDefault = "work"
)

// object is a JSON object as a client sent it or as it is sent one.
type object = map[string]any

// field returns the member of o named name, whatever the case of its
// letters (RFC 7643, section 2.1), and the key it has.
func field(o object, name string) (key string, v any, ok bool) {
	if v, ok := o[name]; ok {
		return name, v, true
	}
	for k, v := range o {
		if strings.EqualFold(k, name) {
			return k, v, true
		}
	}
	return name, nil, false
}

// invalidValue is the error of an attribute whose value has the wrong
// type or shape.
type invalidValue struct{ attr, msg string }

func (e *invalidValue) Error() string { return e.attr + ": " + e.msg }

// text returns the string attribute name of o: "" when it is absent or
// null.
func text(o object, name, path string) (string, error) {
	_, v, ok := field(o, name)
	if !ok || v == nil {
		return "", nil
	}
	s, isString := v.(string)
	if !isString {
		return "", &invalidValue{path, "must be a string"}
	}
	return s, nil
}

// boolean reads a boolean that some clients write as a string ("True",
// "False": Microsoft Entra ID without its compliance flag).
func boolean(v any, path string) (bool, error) {
	switch b := v.(type) {
	case bool:
		return b, nil
	case string:
		switch strings.ToLower(b) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, &invalidValue{path, "must be true or false"}
}

// userSpec reads a User resource as a client sent it. Attributes this
// server does not keep, a password among them, are ignored and never
// stored. active is true unless it says false. One email is kept: the
// primary one, else the one of type "work", else the first.
func userSpec(doc object) (admin.SCIMUserSpec, error) {
	spec := admin.SCIMUserSpec{Active: true}
	var err error
	if spec.UserName, err = text(doc, "userName", "userName"); err != nil {
		return spec, err
	}
	if spec.ExternalID, err = text(doc, "externalId", "externalId"); err != nil {
		return spec, err
	}
	if spec.DisplayName, err = text(doc, "displayName", "displayName"); err != nil {
		return spec, err
	}
	if _, v, ok := field(doc, "active"); ok && v != nil {
		if spec.Active, err = boolean(v, "active"); err != nil {
			return spec, err
		}
	}
	formatted := ""
	if _, v, ok := field(doc, "name"); ok && v != nil {
		name, isObject := v.(object)
		if !isObject {
			return spec, &invalidValue{"name", "must be an object"}
		}
		if spec.GivenName, err = text(name, "givenName", "name.givenName"); err != nil {
			return spec, err
		}
		if spec.FamilyName, err = text(name, "familyName", "name.familyName"); err != nil {
			return spec, err
		}
		if formatted, err = text(name, "formatted", "name.formatted"); err != nil {
			return spec, err
		}
	}
	if spec.DisplayName == "" {
		if spec.DisplayName = formatted; formatted == "" {
			spec.DisplayName = strings.TrimSpace(spec.GivenName + " " + spec.FamilyName)
		}
	}
	if _, v, ok := field(doc, "emails"); ok && v != nil {
		list, isList := v.([]any)
		if !isList {
			return spec, &invalidValue{"emails", "must be a list"}
		}
		rank := 0 // 3 primary, 2 work, 1 any.
		for _, e := range list {
			var value string
			r := 1
			switch e := e.(type) {
			case string:
				value = e
			case object:
				if value, err = text(e, "value", "emails.value"); err != nil {
					return spec, err
				}
				if _, t, _ := field(e, "type"); t == emailTypeDefault {
					r = 2
				}
				if _, p, ok := field(e, "primary"); ok && p != nil {
					if primary, err := boolean(p, "emails.primary"); err != nil {
						return spec, err
					} else if primary {
						r = 3
					}
				}
			default:
				return spec, &invalidValue{"emails", "must be a list of objects"}
			}
			if value != "" && r > rank {
				spec.Email, rank = value, r
			}
		}
	}
	return spec, nil
}

func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func resourceMeta(kind, base, id string, created, modified time.Time) object {
	if modified.Before(created) {
		modified = created
	}
	return object{"resourceType": kind, "created": timestamp(created), "lastModified": timestamp(modified),
		"location": base + "/" + kind + "s/" + id}
}

// userResource is the User resource of p. It has what a client gave and
// whether the user is active; never a password, a token, a role or
// anything else of the user's row.
func userResource(p meta.ProvisionedUser, base string) object {
	id := strconv.FormatInt(p.User.ID, 10)
	out := object{
		"schemas":  []string{schemaUser},
		"id":       id,
		"userName": p.SCIM.UserName,
		"active":   !p.User.Disabled(),
		"meta":     resourceMeta("User", base, id, p.SCIM.CreatedAt, p.SCIM.UpdatedAt),
	}
	if p.SCIM.ExternalID != "" {
		out["externalId"] = p.SCIM.ExternalID
	}
	if p.User.DisplayName != "" {
		out["displayName"] = p.User.DisplayName
	}
	if p.SCIM.GivenName != "" || p.SCIM.FamilyName != "" {
		name := object{}
		if p.SCIM.GivenName != "" {
			name["givenName"] = p.SCIM.GivenName
		}
		if p.SCIM.FamilyName != "" {
			name["familyName"] = p.SCIM.FamilyName
		}
		out["name"] = name
	}
	if p.User.Email != "" {
		out["emails"] = []any{object{"value": p.User.Email, "type": emailTypeDefault, "primary": true}}
	}
	return out
}

// groupResource is the Group resource of g. members is nil to leave the
// members out.
func groupResource(g meta.UserGroup, members []int64, base string) object {
	id := strconv.FormatInt(g.ID, 10)
	out := object{
		"schemas":     []string{schemaGroup},
		"id":          id,
		"displayName": g.Name,
		"meta":        resourceMeta("Group", base, id, g.CreatedAt, g.UpdatedAt),
	}
	if g.ExternalID != "" {
		out["externalId"] = g.ExternalID
	}
	if members != nil {
		list := make([]any, len(members))
		for i, m := range members {
			mid := strconv.FormatInt(m, 10)
			list[i] = object{"value": mid, "type": "User", "$ref": base + "/Users/" + mid}
		}
		out["members"] = list
	}
	return out
}

// parseID reads a resource ID: a positive decimal number as this server
// writes it, without a sign or leading zeros.
func parseID(s string) (int64, bool) {
	if s == "" || len(s) > 19 || s[0] == '0' || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}

// memberIDs reads the members a client names: a list of objects with a
// value, or of the IDs themselves, or one of either. strict refuses a
// value that is no ID of this server; without it such a value is left
// out, for a removal, where it names nobody who could be a member.
func memberIDs(v any, strict bool) ([]int64, error) {
	list, isList := v.([]any)
	if !isList {
		list = []any{v}
	}
	if len(list) > meta.MaxSCIMMembers {
		return nil, &invalidValue{"members", fmt.Sprintf("has more than %d entries; send them in several requests", meta.MaxSCIMMembers)}
	}
	out := make([]int64, 0, len(list))
	for _, e := range list {
		if o, isObject := e.(object); isObject {
			_, e, _ = field(o, "value")
		}
		s, isString := e.(string)
		if !isString {
			return nil, &invalidValue{"members", "must be a list of objects with the value of a user's id"}
		}
		id, ok := parseID(s)
		switch {
		case ok:
			out = append(out, id)
		case strict:
			return nil, &invalidValue{"members", fmt.Sprintf("%q is no user this client provisioned", shorten(s))}
		}
	}
	return out, nil
}

// groupSpec reads a Group resource as a client sent it: its name and
// external ID, and its members, nil when it names none.
func groupSpec(doc object) (admin.SCIMGroupSpec, []int64, error) {
	var spec admin.SCIMGroupSpec
	var err error
	if spec.DisplayName, err = text(doc, "displayName", "displayName"); err != nil {
		return spec, nil, err
	}
	if spec.ExternalID, err = text(doc, "externalId", "externalId"); err != nil {
		return spec, nil, err
	}
	_, v, ok := field(doc, "members")
	if !ok || v == nil {
		return spec, nil, nil
	}
	if _, isList := v.([]any); !isList {
		return spec, nil, &invalidValue{"members", "must be a list"}
	}
	members, err := memberIDs(v, true)
	return spec, members, err
}

// project applies the attributes and excludedAttributes query parameters
// to a resource: top-level attributes only. schemas, id and meta are
// always returned.
func project(res object, attributes, excluded []string) object {
	has := func(list []string, k string) bool {
		return slices.ContainsFunc(list, func(a string) bool {
			// A sub-attribute or a schema URN before the name still names it.
			a = a[strings.LastIndexByte(a, ':')+1:]
			a, _, _ = strings.Cut(a, ".")
			return strings.EqualFold(a, k)
		})
	}
	always := func(k string) bool { return k == "schemas" || k == "id" || k == "meta" }
	out := object{}
	for k, v := range res {
		if always(k) || (len(attributes) == 0 || has(attributes, k)) && (len(attributes) > 0 || !has(excluded, k)) {
			out[k] = v
		}
	}
	return out
}
