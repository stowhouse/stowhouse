package scim

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func decodePatch(t *testing.T, body string) ([]patchOp, error) {
	t.Helper()
	var doc object
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return parsePatch(doc, []byte(body))
}

const patchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`

// userDoc is a User as this server writes it, decoded as a client's JSON.
func userDoc(t *testing.T) object {
	t.Helper()
	var doc object
	if err := json.Unmarshal([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"7","userName":"pat@example.com",
		"externalId":"00u1","active":true,"displayName":"Pat Lee","name":{"givenName":"Pat","familyName":"Lee"},
		"emails":[{"value":"pat@example.com","type":"work","primary":true}],"meta":{"resourceType":"User"}}`), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestPatchUser applies the PATCH bodies that Okta and Microsoft Entra ID
// are documented to send, and the RFC's forms, to a user.
func TestPatchUser(t *testing.T) {
	base := admin.SCIMUserSpec{UserName: "pat@example.com", ExternalID: "00u1", GivenName: "Pat", FamilyName: "Lee", DisplayName: "Pat Lee",
		Email: "pat@example.com", Active: true}
	with := func(f func(*admin.SCIMUserSpec)) admin.SCIMUserSpec { s := base; f(&s); return s }
	for _, tc := range []struct {
		name, ops string
		want      admin.SCIMUserSpec
	}{
		{"Okta deactivates: replace without a path", `[{"op":"replace","value":{"active":false}}]`,
			with(func(s *admin.SCIMUserSpec) { s.Active = false })},
		{"Entra deactivates: capitalised op, the boolean as a string", `[{"op":"Replace","path":"active","value":"False"}]`,
			with(func(s *admin.SCIMUserSpec) { s.Active = false })},
		{"Entra with the compliance flag: a real boolean", `[{"op":"replace","path":"active","value":false}]`,
			with(func(s *admin.SCIMUserSpec) { s.Active = false })},
		{"Entra adds what is there already", `[{"op":"Add","path":"active","value":"True"}]`, base},
		{"Entra changes several attributes by path", `[{"op":"Replace","path":"name.givenName","value":"Patricia"},
			{"op":"Replace","path":"displayName","value":"Patricia Lee"},{"op":"Add","path":"name.familyName","value":"Lee-Smith"}]`,
			with(func(s *admin.SCIMUserSpec) {
				s.GivenName, s.FamilyName, s.DisplayName = "Patricia", "Lee-Smith", "Patricia Lee"
			})},
		{"Entra replaces the work email by a filter", `[{"op":"Replace","path":"emails[type eq \"work\"].value","value":"p.lee@example.com"}]`,
			with(func(s *admin.SCIMUserSpec) { s.Email = "p.lee@example.com" })},
		{"a path-less value whose keys are paths", `[{"op":"replace","value":{"name.givenName":"Patty","displayName":"Patty Lee","ACTIVE":"false"}}]`,
			with(func(s *admin.SCIMUserSpec) { s.GivenName, s.DisplayName, s.Active = "Patty", "Patty Lee", false })},
		{"a path with the schema URN", `[{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:displayName","value":"P"}]`,
			with(func(s *admin.SCIMUserSpec) { s.DisplayName = "P" })},
		{"the schema URN as a key of the value", `[{"op":"add","value":{"urn:ietf:params:scim:schemas:core:2.0:User":{"displayName":"Q"}}}]`,
			with(func(s *admin.SCIMUserSpec) { s.DisplayName = "Q" })},
		{"an enterprise extension is ignored", `[{"op":"add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"R&D"},
			{"op":"add","value":{"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"manager":{"value":"1"}},
			"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber":"7"}}]`, base},
		{"attributes this server does not keep are ignored", `[{"op":"replace","value":{"title":"Engineer","password":"hunter2hunter2","locale":"en-GB"}},
			{"op":"add","path":"phoneNumbers[type eq \"work\"].value","value":"+1 555"},{"op":"remove","path":"nickName"}]`, base},
		{"a whole name replaced", `[{"op":"replace","path":"name","value":{"givenName":"A","familyName":"B"}}]`,
			with(func(s *admin.SCIMUserSpec) { s.GivenName, s.FamilyName = "A", "B" })},
		{"a sub-attribute removed", `[{"op":"remove","path":"name.familyName"}]`, with(func(s *admin.SCIMUserSpec) { s.FamilyName = "" })},
		{"the emails removed", `[{"op":"remove","path":"emails"}]`, with(func(s *admin.SCIMUserSpec) { s.Email = "" })},
		{"an email removed by a filter", `[{"op":"remove","path":"emails[type eq \"work\"]"}]`, with(func(s *admin.SCIMUserSpec) { s.Email = "" })},
		{"a filter that selects nothing removes nothing", `[{"op":"remove","path":"emails[type eq \"home\"]"}]`, base},
		{"an email added: the primary one wins", `[{"op":"add","path":"emails","value":[{"value":"other@example.com","type":"home"}]}]`, base},
		{"emails replaced", `[{"op":"replace","path":"emails","value":[{"value":"new@example.com","primary":"True"}]}]`,
			with(func(s *admin.SCIMUserSpec) { s.Email = "new@example.com" })},
		{"read-only attributes echoed", `[{"op":"replace","value":{"id":"99","meta":{"resourceType":"Group"},"schemas":["x"]}}]`, base},
		{"userName and externalId", `[{"op":"replace","path":"userName","value":"pat2@example.com"},{"op":"replace","path":"externalId","value":"00u2"}]`,
			with(func(s *admin.SCIMUserSpec) { s.UserName, s.ExternalID = "pat2@example.com", "00u2" })},
		{"displayName removed falls back to the name", `[{"op":"remove","path":"displayName"},{"op":"replace","path":"name.givenName","value":"Patsy"}]`,
			with(func(s *admin.SCIMUserSpec) { s.GivenName, s.DisplayName = "Patsy", "Patsy Lee" })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, err := decodePatch(t, patchHead+tc.ops+"}")
			if err != nil {
				t.Fatal(err)
			}
			doc := userDoc(t)
			if err := patchUser(doc, ops); err != nil {
				t.Fatal(err)
			}
			got, err := userSpec(doc)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
			if b, _ := json.Marshal(got); strings.Contains(string(b), "hunter2") {
				t.Errorf("a password reached the spec: %s", b)
			}
		})
	}
}

func TestPatchRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ body, scimType string }{
		"no PatchOp schema":                   {`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"Operations":[{"op":"replace","value":{"active":false}}]}`, "invalidSyntax"},
		"no operations":                       {patchHead + `[]}`, "invalidSyntax"},
		"operations of no list":               {patchHead + `{"op":"add"}}`, "invalidSyntax"},
		"an unknown op":                       {patchHead + `[{"op":"move","path":"a","value":1}]}`, "invalidSyntax"},
		"no op":                               {patchHead + `[{"path":"a","value":1}]}`, "invalidSyntax"},
		"remove without a path":               {patchHead + `[{"op":"remove"}]}`, "noTarget"},
		"replace without a value":             {patchHead + `[{"op":"replace","path":"displayName"}]}`, "invalidValue"},
		"a path-less value that is no object": {patchHead + `[{"op":"replace","value":"x"}]}`, "invalidValue"},
		"a path that does not parse":          {patchHead + `[{"op":"replace","path":"emails[type eq","value":"x"}]}`, "invalidPath"},
		"a key that is no path":               {patchHead + `[{"op":"replace","value":{"a b":"x"}}]}`, "invalidPath"},
		"a filter on a single value":          {patchHead + `[{"op":"replace","path":"userName[value eq \"x\"]","value":"x"}]}`, "invalidPath"},
		"a sub-attribute of a string":         {patchHead + `[{"op":"replace","path":"userName.first","value":"x"}]}`, "invalidPath"},
		"too many operations":                 {patchHead + "[" + strings.Repeat(`{"op":"remove","path":"title"},`, maxPatchOperations) + `{"op":"remove","path":"title"}]}`, "invalidSyntax"},
	} {
		ops, err := decodePatch(t, tc.body)
		if err == nil {
			err = patchUser(userDoc(t), ops)
		}
		var pe *patchError
		if !errors.As(err, &pe) || pe.scimType != tc.scimType {
			t.Errorf("%s: %v, want scimType %s", name, err, tc.scimType)
		}
	}
	// A value of the wrong type is refused when the result is read.
	for _, ops := range []string{`[{"op":"replace","path":"active","value":"maybe"}]`, `[{"op":"replace","path":"userName","value":7}]`,
		`[{"op":"replace","path":"name","value":"Pat"}]`, `[{"op":"replace","path":"emails","value":"pat@example.com"}]`,
		`[{"op":"replace","path":"emails","value":[7]}]`, `[{"op":"replace","value":{"name.givenName":{"x":1}}}]`} {
		parsed, err := decodePatch(t, patchHead+ops+"}")
		if err != nil {
			t.Fatal(err)
		}
		doc := userDoc(t)
		if err := patchUser(doc, parsed); err != nil {
			t.Errorf("%s: %v", ops, err)
			continue
		}
		var iv *invalidValue
		if _, err := userSpec(doc); !errors.As(err, &iv) {
			t.Errorf("%s: userSpec = %v, want an invalid value", ops, err)
		}
	}
}

// TestPatchGroup works out the member changes of the bodies Okta and
// Entra ID send for a group.
func TestPatchGroup(t *testing.T) {
	g := meta.UserGroup{ID: 3, Name: "payments", ExternalID: "00g1"}
	type want struct {
		name, ext   string
		members     bool
		replace     bool
		add, remove []int64
	}
	for _, tc := range []struct {
		name, ops string
		want      want
	}{
		{"Okta adds members", `[{"op":"add","path":"members","value":[{"value":"7","display":"pat@example.com"},{"value":"8"}]}]`,
			want{"payments", "00g1", true, false, []int64{7, 8}, nil}},
		{"Okta removes a member by a filter", `[{"op":"remove","path":"members[value eq \"7\"]"}]`,
			want{"payments", "00g1", true, false, nil, []int64{7}}},
		{"Okta renames: replace without a path, the id echoed", `[{"op":"replace","value":{"id":"3","displayName":"payments-team"}}]`,
			want{"payments-team", "00g1", false, false, nil, nil}},
		{"Okta replaces the members", `[{"op":"replace","path":"members","value":[{"value":"9"}]}]`,
			want{"payments", "00g1", true, true, []int64{9}, nil}},
		{"Entra adds a member: capitalised op", `[{"op":"Add","path":"members","value":[{"$ref":null,"value":"7"}]}]`,
			want{"payments", "00g1", true, false, []int64{7}, nil}},
		{"Entra removes members by value", `[{"op":"Remove","path":"members","value":[{"$ref":null,"value":"7"},{"value":"8"}]}]`,
			want{"payments", "00g1", true, false, nil, []int64{7, 8}}},
		{"Entra renames by path", `[{"op":"Replace","path":"displayName","value":"pay"}]`, want{"pay", "00g1", false, false, nil, nil}},
		{"every member removed", `[{"op":"remove","path":"members"}]`, want{"payments", "00g1", true, true, nil, nil}},
		{"add then remove the same member", `[{"op":"add","path":"members","value":[{"value":"7"}]},{"op":"remove","path":"members[value eq \"7\"]"}]`,
			want{"payments", "00g1", true, false, nil, []int64{7}}},
		{"remove then add the same member", `[{"op":"remove","path":"members[value eq \"7\"]"},{"op":"add","path":"members","value":[{"value":"7"}]}]`,
			want{"payments", "00g1", true, false, []int64{7}, nil}},
		{"replace then add and remove", `[{"op":"replace","path":"members","value":[{"value":"7"},{"value":"8"}]},
			{"op":"add","path":"members","value":[{"value":"9"}]},{"op":"remove","path":"members[value eq \"8\"]"}]`,
			want{"payments", "00g1", true, true, []int64{7, 9}, nil}},
		{"a path-less add with members", `[{"op":"add","value":{"members":[{"value":"7"}],"externalId":"00g2"}}]`,
			want{"payments", "00g2", true, false, []int64{7}, nil}},
		{"removing somebody this server never had", `[{"op":"remove","path":"members[value eq \"2819c223-7f76-453a-919d-413861904646\"]"}]`,
			want{"payments", "00g1", true, false, nil, nil}},
		{"externalId removed", `[{"op":"remove","path":"externalId"}]`, want{"payments", "", false, false, nil, nil}},
		{"unknown attributes ignored", `[{"op":"replace","value":{"description":"x","urn:example:ext:Group":{"a":1}}}]`,
			want{"payments", "00g1", false, false, nil, nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops, err := decodePatch(t, patchHead+tc.ops+"}")
			if err != nil {
				t.Fatal(err)
			}
			got, err := patchGroup(g, ops)
			if err != nil {
				t.Fatal(err)
			}
			if got.spec.DisplayName != tc.want.name || got.spec.ExternalID != tc.want.ext || (got.members != nil) != tc.want.members {
				t.Fatalf("got %+v members %v", got.spec, got.members)
			}
			if got.members == nil {
				return
			}
			slices.Sort(got.members.Add)
			slices.Sort(got.members.Remove)
			if got.members.Replace != tc.want.replace || !slices.Equal(got.members.Add, tc.want.add) || !slices.Equal(got.members.Remove, tc.want.remove) {
				t.Errorf("members = %+v, want %+v", *got.members, tc.want)
			}
		})
	}
	for name, tc := range map[string]struct{ ops, scimType string }{
		"adding somebody this server never had": {`[{"op":"add","path":"members","value":[{"value":"2819c223"}]}]`, "invalidValue"},
		"a member that is no string":            {`[{"op":"add","path":"members","value":[{"value":7}]}]`, "invalidValue"},
		"add by a filter":                       {`[{"op":"add","path":"members[value eq \"7\"]","value":{"value":"7"}}]`, "invalidPath"},
		"remove by another filter":              {`[{"op":"remove","path":"members[display eq \"pat\"]"}]`, "invalidPath"},
		"remove by an inequality":               {`[{"op":"remove","path":"members[value ne \"7\"]"}]`, "invalidPath"},
		"a sub-attribute of members":            {`[{"op":"replace","path":"members.value","value":"7"}]`, "invalidPath"},
		"displayName removed":                   {`[{"op":"remove","path":"displayName"}]`, "invalidValue"},
		"displayName of no string":              {`[{"op":"replace","path":"displayName","value":7}]`, "invalidValue"},
		"add members without a value":           {`[{"op":"add","path":"members"}]`, "invalidValue"},
	} {
		ops, err := decodePatch(t, patchHead+tc.ops+"}")
		if err == nil {
			_, err = patchGroup(g, ops)
		}
		var pe *patchError
		if !errors.As(err, &pe) || pe.scimType != tc.scimType {
			t.Errorf("%s: %v, want scimType %s", name, err, tc.scimType)
		}
	}
}

func TestProject(t *testing.T) {
	res := object{"schemas": 1, "id": 2, "meta": 3, "displayName": 4, "members": 5, "externalId": 6}
	keys := func(o object) string {
		var ks []string
		for k := range o {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		return strings.Join(ks, ",")
	}
	for _, tc := range []struct {
		attrs, excluded []string
		want            string
	}{
		{nil, nil, "displayName,externalId,id,members,meta,schemas"},
		{nil, []string{"members"}, "displayName,externalId,id,meta,schemas"},
		{nil, []string{"MEMBERS", "id"}, "displayName,externalId,id,meta,schemas"},
		{[]string{"displayName"}, nil, "displayName,id,meta,schemas"},
		{[]string{"members.value", "urn:ietf:params:scim:schemas:core:2.0:Group:externalId"}, []string{"members"}, "externalId,id,members,meta,schemas"},
	} {
		if got := keys(project(res, tc.attrs, tc.excluded)); got != tc.want {
			t.Errorf("project(%v, %v) = %s, want %s", tc.attrs, tc.excluded, got, tc.want)
		}
	}
}

func TestParseID(t *testing.T) {
	for in, want := range map[string]int64{"1": 1, "42": 42, "9223372036854775807": 9223372036854775807, "": 0, "0": 0, "07": 0, "-1": 0, "+1": 0,
		"1.0": 0, "1e3": 0, "1x": 0, "9223372036854775808": 0, "99999999999999999999": 0, "abc": 0, "١": 0} {
		if got, ok := parseID(in); got != want || ok != (want != 0) {
			t.Errorf("parseID(%q) = %d, %v", in, got, ok)
		}
	}
}
