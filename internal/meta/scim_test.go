package meta

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// SCIMConformance exposes the tests of what provisioning clients store
// (ADR 0141) the way AccessConformance does.
var SCIMConformance = map[string]func(t *testing.T, s Store){
	"ProvisionUser":   testSCIMProvision,
	"AdoptUser":       testSCIMAdopt,
	"ListUsers":       testSCIMListUsers,
	"UpdateUser":      testSCIMUpdateUser,
	"DeleteUser":      testSCIMDeleteUser,
	"ManagedGroups":   testSCIMGroups,
	"GroupMembers":    testSCIMGroupMembers,
	"SCIMValidation":  testSCIMValidation,
	"ProvisionedSign": testSCIMSignIn,
}

const (
	scimIssuer = "https://idp.example"
	scimOther  = "saml:corp"
)

func provision(t *testing.T, s Store, issuer, subject, userName string) ProvisionedUser {
	t.Helper()
	p, adopted, err := s.ProvisionSCIMUser(context.Background(), SCIMProvision{Client: "okta", Issuer: issuer, Subject: subject,
		UserName: userName, ExternalID: subject, GivenName: "Ann", FamilyName: "Lee", DisplayName: "Ann Lee", Email: userName, At: t0})
	if err != nil || adopted {
		t.Fatalf("provision %s = adopted %v, %v", userName, adopted, err)
	}
	return p
}

func managedGroup(t *testing.T, s Store, name, client string) UserGroup {
	t.Helper()
	g, err := s.CreateUserGroup(context.Background(), UserGroup{Name: name, ManagedBy: client, CreatedAt: t0, CreatedBy: "scim:" + client})
	if err != nil {
		t.Fatalf("create group %s: %v", name, err)
	}
	return g
}

// testSCIMProvision: a provisioned user is an enabled SSO user with no role
// and no sign-in, whom only the clients of the issuer see.
func testSCIMProvision(t *testing.T, s Store) {
	ctx := context.Background()
	p := provision(t, s, scimIssuer, "00u1", "ann@example.com")
	u := p.User
	if u.Kind != UserSSO || u.Issuer != scimIssuer || u.Subject != "00u1" || u.Role != UserRoleNone || u.Disabled() || !u.LastSignInAt.IsZero() ||
		u.ProvisionedBy != "okta" || u.DisplayName != "Ann Lee" || u.Email != "ann@example.com" || !u.CreatedAt.Equal(us(t0)) {
		t.Errorf("user = %+v", u)
	}
	want := SCIMUser{UserID: u.ID, Issuer: scimIssuer, UserName: "ann@example.com", ExternalID: "00u1", GivenName: "Ann", FamilyName: "Lee",
		CreatedAt: us(t0), UpdatedAt: us(t0)}
	if p.SCIM != want {
		t.Errorf("attributes = %+v, want %+v", p.SCIM, want)
	}
	got, err := s.GetSCIMUser(ctx, scimIssuer, u.ID)
	if err != nil || !sameUser(got.User, u) || got.SCIM != want {
		t.Errorf("get = %+v, %v", got, err)
	}
	if plain, err := s.GetUser(ctx, u.ID); err != nil || !sameUser(plain, u) {
		t.Errorf("the user's own row = %+v, %v", plain, err)
	}
	if sso, err := s.GetSSOUser(ctx, scimIssuer, "00u1"); err != nil || sso.ID != u.ID {
		t.Errorf("by issuer and subject = %+v, %v", sso, err)
	}
	for _, tt := range []struct {
		issuer string
		id     int64
	}{{scimOther, u.ID}, {scimIssuer, u.ID + 1}, {"", u.ID}, {"bad\x00", u.ID}} {
		if _, err := s.GetSCIMUser(ctx, tt.issuer, tt.id); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %q %d: %v, want ErrNotFound", tt.issuer, tt.id, err)
		}
	}
	// The same subject again, a user name in another case, and an external
	// ID twice are conflicts that leave nothing behind.
	for name, again := range map[string]SCIMProvision{
		"subject":     {Subject: "00u1", UserName: "other@example.com", ExternalID: "x1"},
		"user name":   {Subject: "00u2", UserName: "ANN@example.com", ExternalID: "x2"},
		"external ID": {Subject: "00u3", UserName: "third@example.com", ExternalID: "00u1"},
	} {
		again.Client, again.Issuer, again.At = "okta", scimIssuer, t0
		if _, _, err := s.ProvisionSCIMUser(ctx, again); !errors.Is(err, ErrConflict) {
			t.Errorf("provision the same %s: %v, want ErrConflict", name, err)
		}
		if again.Subject != "00u1" {
			if _, err := s.GetSSOUser(ctx, scimIssuer, again.Subject); !errors.Is(err, ErrNotFound) {
				t.Errorf("a refused provision of the same %s left a user: %v", name, err)
			}
		}
	}
	// Another issuer's users are another set.
	o, _, err := s.ProvisionSCIMUser(ctx, SCIMProvision{Client: "entra", Issuer: scimOther, Subject: "00u1", UserName: "ann@example.com", ExternalID: "00u1", At: t0})
	if err != nil || o.User.ID == u.ID || o.User.ProvisionedBy != "entra" {
		t.Errorf("the same names at another issuer = %+v, %v", o, err)
	}
	// Without an external ID there is none, any number of times.
	for _, sub := range []string{"n1", "n2"} {
		if p, _, err := s.ProvisionSCIMUser(ctx, SCIMProvision{Client: "okta", Issuer: scimIssuer, Subject: sub, UserName: sub, At: t0}); err != nil || p.SCIM.ExternalID != "" {
			t.Errorf("provision %s without an external ID = %+v, %v", sub, p, err)
		}
	}
}

// testSCIMAdopt: a user who signed in before keeps what they have.
func testSCIMAdopt(t *testing.T, s Store) {
	ctx := context.Background()
	before, err := s.UpsertSSOUser(ctx, User{Issuer: scimIssuer, Subject: "sub-1", Role: UserRoleViewer, DisplayName: "Old Name"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	p, adopted, err := s.ProvisionSCIMUser(ctx, SCIMProvision{Client: "okta", Issuer: scimIssuer, Subject: "sub-1", UserName: "bob", DisplayName: "Bob", At: t0.Add(time.Hour)})
	if err != nil || !adopted {
		t.Fatalf("adopt = %v, %v", adopted, err)
	}
	if u := p.User; u.ID != before.ID || u.Role != UserRoleViewer || !u.LastSignInAt.Equal(us(t0)) || !u.CreatedAt.Equal(us(t0)) || u.ProvisionedBy != "okta" || u.DisplayName != "Bob" {
		t.Errorf("adopted user = %+v", u)
	}
	if !p.SCIM.CreatedAt.Equal(us(t0.Add(time.Hour))) {
		t.Errorf("provisioned at %v", p.SCIM.CreatedAt)
	}
	// A disabled user is adopted disabled.
	dis, err := s.UpsertSSOUser(ctx, User{Issuer: scimIssuer, Subject: "sub-2", Role: UserRoleViewer}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableUser(ctx, dis.ID, t0); err != nil {
		t.Fatal(err)
	}
	if p, adopted, err := s.ProvisionSCIMUser(ctx, SCIMProvision{Client: "okta", Issuer: scimIssuer, Subject: "sub-2", UserName: "cy", At: t0}); err != nil || !adopted || !p.User.Disabled() {
		t.Errorf("adopt a disabled user = %+v, %v, %v", p.User, adopted, err)
	}
}

func testSCIMListUsers(t *testing.T, s Store) {
	ctx := context.Background()
	var ids []int64
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		ids = append(ids, provision(t, s, scimIssuer, "sub-"+n, n+"@Example.com").User.ID)
	}
	provision(t, s, scimOther, "sub-a", "a@example.com")
	list := func(f SCIMUserFilter) ([]int64, int) {
		t.Helper()
		f.Issuer = scimIssuer
		ps, total, err := s.ListSCIMUsers(ctx, f)
		if err != nil {
			t.Fatalf("list %+v: %v", f, err)
		}
		out := []int64{}
		for _, p := range ps {
			if p.SCIM.UserID != p.User.ID || p.SCIM.Issuer != scimIssuer {
				t.Errorf("listed %+v", p)
			}
			out = append(out, p.User.ID)
		}
		return out, total
	}
	for _, tt := range []struct {
		f     SCIMUserFilter
		want  []int64
		total int
	}{
		{SCIMUserFilter{Limit: 10}, ids, 5},
		{SCIMUserFilter{Limit: 2}, ids[:2], 5},
		{SCIMUserFilter{Offset: 2, Limit: 2}, ids[2:4], 5},
		{SCIMUserFilter{Offset: 4, Limit: 2}, ids[4:], 5},
		{SCIMUserFilter{Offset: 9, Limit: 2}, []int64{}, 5},
		{SCIMUserFilter{}, []int64{}, 5},
		{SCIMUserFilter{UserName: "B@EXAMPLE.COM", Limit: 10}, ids[1:2], 1},
		{SCIMUserFilter{ExternalID: "sub-c", Limit: 10}, ids[2:3], 1},
		{SCIMUserFilter{ExternalID: "SUB-C", Limit: 10}, []int64{}, 0},
		{SCIMUserFilter{UserName: "b@example.com", ExternalID: "sub-c", Limit: 10}, []int64{}, 0},
		{SCIMUserFilter{UserName: "nobody", Limit: 10}, []int64{}, 0},
	} {
		if got, total := list(tt.f); !slices.Equal(got, tt.want) || total != tt.total {
			t.Errorf("list %+v = %v of %d, want %v of %d", tt.f, got, total, tt.want, tt.total)
		}
	}
}

func testSCIMUpdateUser(t *testing.T, s Store) {
	ctx := context.Background()
	ann := provision(t, s, scimIssuer, "sub-a", "ann")
	provision(t, s, scimIssuer, "sub-b", "bob")
	at := t0.Add(time.Hour)
	up := SCIMUserUpdate{UserID: ann.User.ID, Issuer: scimIssuer, UserName: "Ann.Lee", ExternalID: "e-9", GivenName: "A", FamilyName: "L",
		DisplayName: "A L", Email: "al@example.com", At: at}
	got, err := s.UpdateSCIMUser(ctx, up)
	if err != nil {
		t.Fatal(err)
	}
	want := SCIMUser{UserID: ann.User.ID, Issuer: scimIssuer, UserName: "Ann.Lee", ExternalID: "e-9", GivenName: "A", FamilyName: "L", CreatedAt: us(t0), UpdatedAt: us(at)}
	if got.SCIM != want || got.User.DisplayName != "A L" || got.User.Email != "al@example.com" || got.User.Subject != "sub-a" || got.User.Role != UserRoleNone {
		t.Errorf("updated = %+v", got)
	}
	if again, err := s.GetSCIMUser(ctx, scimIssuer, ann.User.ID); err != nil || again.SCIM != want || !sameUser(again.User, got.User) {
		t.Errorf("read back = %+v, %v", again, err)
	}
	// One's own names again are no conflict; another's are.
	if _, err := s.UpdateSCIMUser(ctx, up); err != nil {
		t.Errorf("the same update again: %v", err)
	}
	for _, bad := range []SCIMUserUpdate{{UserName: "BOB", ExternalID: "e-9"}, {UserName: "ann", ExternalID: "sub-b"}} {
		bad.UserID, bad.Issuer, bad.At = ann.User.ID, scimIssuer, at
		if _, err := s.UpdateSCIMUser(ctx, bad); !errors.Is(err, ErrConflict) {
			t.Errorf("update to %+v: %v, want ErrConflict", bad, err)
		}
	}
	if again, _ := s.GetSCIMUser(ctx, scimIssuer, ann.User.ID); again.SCIM != want {
		t.Errorf("a refused update changed %+v", again.SCIM)
	}
	for _, miss := range []SCIMUserUpdate{{UserID: ann.User.ID, Issuer: scimOther}, {UserID: 9999, Issuer: scimIssuer}} {
		miss.UserName, miss.At = "x", at
		if _, err := s.UpdateSCIMUser(ctx, miss); !errors.Is(err, ErrNotFound) {
			t.Errorf("update %+v: %v, want ErrNotFound", miss, err)
		}
	}
	// A user nobody provisioned is not found either.
	plain, err := s.UpsertSSOUser(ctx, User{Issuer: scimIssuer, Subject: "plain", Role: UserRoleViewer}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateSCIMUser(ctx, SCIMUserUpdate{UserID: plain.ID, Issuer: scimIssuer, UserName: "plain", At: at}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update a user nobody provisioned: %v, want ErrNotFound", err)
	}
}

// testSCIMDeleteUser: a deleted user is no client's any more, their names
// are free, and provisioning the subject again adopts the row, disabled.
func testSCIMDeleteUser(t *testing.T, s Store) {
	ctx := context.Background()
	ann := provision(t, s, scimIssuer, "sub-a", "ann")
	g := managedGroup(t, s, "team", "okta")
	if _, _, err := s.ChangeSCIMGroupMembers(ctx, SCIMMemberChange{GroupID: g.ID, ManagedBy: "okta", Issuer: scimIssuer, Add: []int64{ann.User.ID}, At: t0, By: "scim:okta"}); err != nil {
		t.Fatal(err)
	}
	del, _, err := s.DeleteUser(ctx, ann.User.ID, t0, AdminGuard{})
	if err != nil || !del.Deleted() || del.ProvisionedBy != "" {
		t.Fatalf("delete = %+v, %v", del, err)
	}
	if _, err := s.GetSCIMUser(ctx, scimIssuer, ann.User.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("get a deleted user: %v, want ErrNotFound", err)
	}
	if ps, total, err := s.ListSCIMUsers(ctx, SCIMUserFilter{Issuer: scimIssuer, Limit: 10}); err != nil || len(ps) != 0 || total != 0 {
		t.Errorf("list after the delete = %v, %d, %v", ps, total, err)
	}
	if _, err := s.UpdateSCIMUser(ctx, SCIMUserUpdate{UserID: ann.User.ID, Issuer: scimIssuer, UserName: "ann", At: t0}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update a deleted user: %v, want ErrNotFound", err)
	}
	if _, _, err := s.ChangeSCIMGroupMembers(ctx, SCIMMemberChange{GroupID: g.ID, ManagedBy: "okta", Issuer: scimIssuer, Add: []int64{ann.User.ID}, At: t0, By: "scim:okta"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("add a deleted user: %v, want ErrInvalid", err)
	}
	// Somebody else takes the user name.
	provision(t, s, scimIssuer, "sub-new", "ann")
	// The same subject again is the same row, deleted no longer, disabled.
	back, adopted, err := s.ProvisionSCIMUser(ctx, SCIMProvision{Client: "okta", Issuer: scimIssuer, Subject: "sub-a", UserName: "ann2", At: t0.Add(time.Hour)})
	if err != nil || !adopted || back.User.ID != ann.User.ID || back.User.Deleted() || !back.User.Disabled() || back.User.Role != UserRoleNone {
		t.Fatalf("provision a deleted user again = %+v, %v, %v", back.User, adopted, err)
	}
	if got, _ := s.GetUserGroup(ctx, g.ID); got.Members != 0 {
		t.Errorf("the deleted user is in %d groups' members still", got.Members)
	}
	if u, err := s.EnableUser(ctx, ann.User.ID); err != nil || u.Disabled() || u.ProvisionedBy != "okta" {
		t.Errorf("enable = %+v, %v", u, err)
	}
}

func testSCIMGroups(t *testing.T, s Store) {
	ctx := context.Background()
	byHand := mkGroup(t, s, "by-hand")
	a := managedGroup(t, s, "a", "okta")
	b, err := s.CreateUserGroup(ctx, UserGroup{Name: "b", ExternalID: "ext-b", ManagedBy: "okta", CreatedAt: t0, CreatedBy: "scim:okta"})
	if err != nil {
		t.Fatal(err)
	}
	other := managedGroup(t, s, "theirs", "entra")
	if a.ManagedBy != "okta" || byHand.ManagedBy != "" || other.ManagedBy != "entra" {
		t.Errorf("managed by %q, %q, %q", a.ManagedBy, byHand.ManagedBy, other.ManagedBy)
	}
	if got, err := s.GetUserGroup(ctx, b.ID); err != nil || got.ManagedBy != "okta" || got.ExternalID != "ext-b" {
		t.Errorf("get = %+v, %v", got, err)
	}
	if _, err := s.CreateUserGroup(ctx, UserGroup{Name: "m", ManagedBy: "okta", Mappings: []GroupMapping{{Issuer: scimIssuer, ClaimValue: "devs"}}, CreatedAt: t0, CreatedBy: "x"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a managed group with mappings: %v, want ErrInvalid", err)
	}
	// An update keeps who manages the group.
	upd := b
	upd.Name, upd.ManagedBy = "b2", ""
	if got, err := s.UpdateUserGroup(ctx, upd, t0.Add(time.Hour)); err != nil || got.ManagedBy != "okta" || got.Name != "b2" {
		t.Errorf("update = %+v, %v", got, err)
	}
	ann := provision(t, s, scimIssuer, "sub-a", "ann")
	if _, _, err := s.ChangeSCIMGroupMembers(ctx, SCIMMemberChange{GroupID: b.ID, ManagedBy: "okta", Issuer: scimIssuer, Add: []int64{ann.User.ID}, At: t0, By: "scim:okta"}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		f     SCIMGroupFilter
		want  []int64
		total int
	}{
		{SCIMGroupFilter{ManagedBy: "okta", Limit: 10}, []int64{a.ID, b.ID}, 2},
		{SCIMGroupFilter{ManagedBy: "okta", Limit: 1}, []int64{a.ID}, 2},
		{SCIMGroupFilter{ManagedBy: "okta", Offset: 1, Limit: 5}, []int64{b.ID}, 2},
		{SCIMGroupFilter{ManagedBy: "okta"}, []int64{}, 2},
		{SCIMGroupFilter{ManagedBy: "okta", Name: "b2", Limit: 10}, []int64{b.ID}, 1},
		{SCIMGroupFilter{ManagedBy: "okta", Name: "by-hand", Limit: 10}, []int64{}, 0},
		{SCIMGroupFilter{ManagedBy: "okta", ExternalID: "ext-b", Limit: 10}, []int64{b.ID}, 1},
		{SCIMGroupFilter{ManagedBy: "okta", MemberUserID: ann.User.ID, Limit: 10}, []int64{b.ID}, 1},
		{SCIMGroupFilter{ManagedBy: "entra", Limit: 10}, []int64{other.ID}, 1},
		{SCIMGroupFilter{ManagedBy: "nobody", Limit: 10}, []int64{}, 0},
	} {
		gs, total, err := s.ListSCIMGroups(ctx, tt.f)
		got := []int64{}
		for _, g := range gs {
			got = append(got, g.ID)
		}
		if err != nil || !slices.Equal(got, tt.want) || total != tt.total {
			t.Errorf("list %+v = %v of %d, %v; want %v of %d", tt.f, got, total, err, tt.want, tt.total)
		}
	}
}

func testSCIMGroupMembers(t *testing.T, s Store) {
	ctx := context.Background()
	g := managedGroup(t, s, "team", "okta")
	byHand := mkGroup(t, s, "by-hand")
	var ids []int64
	for _, n := range []string{"a", "b", "c", "d"} {
		ids = append(ids, provision(t, s, scimIssuer, "sub-"+n, n).User.ID)
	}
	foreign := provision(t, s, scimOther, "sub-x", "x").User.ID
	local := mustUser(t, s, localUser("root", UserRoleAdmin)).ID
	change := func(c SCIMMemberChange) ([]int64, []int64, error) {
		c.GroupID, c.ManagedBy, c.Issuer, c.At, c.By = g.ID, "okta", scimIssuer, t0, "scim:okta"
		return s.ChangeSCIMGroupMembers(ctx, c)
	}
	members := func() []int64 {
		t.Helper()
		ms, err := s.ListUserGroupMembers(ctx, g.ID, 0, MaxGroupMemberList)
		if err != nil {
			t.Fatal(err)
		}
		out := []int64{}
		for _, m := range ms {
			if m.AddedBy != "scim:okta" || !m.AddedAt.Equal(us(t0)) {
				t.Errorf("member = %+v", m)
			}
			out = append(out, m.UserID)
		}
		return out
	}
	for _, tt := range []struct {
		name                 string
		c                    SCIMMemberChange
		added, removed, want []int64
	}{
		{"add two, one twice", SCIMMemberChange{Add: []int64{ids[1], ids[0], ids[1]}}, ids[:2], nil, ids[:2]},
		{"add one there and one new", SCIMMemberChange{Add: []int64{ids[0], ids[2]}}, ids[2:3], nil, ids[:3]},
		{"remove one, and one who is no member", SCIMMemberChange{Remove: []int64{ids[0], ids[3], 9999}}, nil, ids[:1], ids[1:3]},
		{"add and remove the same stays", SCIMMemberChange{Add: []int64{ids[1]}, Remove: []int64{ids[1]}}, nil, nil, ids[1:3]},
		{"replace", SCIMMemberChange{Replace: true, Add: []int64{ids[2], ids[3]}}, ids[3:], ids[1:2], ids[2:]},
		{"replace by the same", SCIMMemberChange{Replace: true, Add: []int64{ids[3], ids[2]}}, nil, nil, ids[2:]},
		{"replace by nobody", SCIMMemberChange{Replace: true}, nil, ids[2:], nil},
	} {
		added, removed, err := change(tt.c)
		if err != nil || !slices.Equal(added, tt.added) || !slices.Equal(removed, tt.removed) || added == nil || removed == nil {
			t.Errorf("%s = +%v -%v, %v; want +%v -%v", tt.name, added, removed, err, tt.added, tt.removed)
		}
		if got := members(); !slices.Equal(got, tt.want) {
			t.Errorf("%s: members = %v, want %v", tt.name, got, tt.want)
		}
	}
	// A user of another issuer, a local user and nobody are refused, and
	// the whole change with them.
	if _, _, err := change(SCIMMemberChange{Add: []int64{ids[0]}}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int64{foreign, local, 9999} {
		var me *SCIMMemberError
		if _, _, err := change(SCIMMemberChange{Replace: true, Add: []int64{ids[1], bad}}); !errors.As(err, &me) || me.UserID != bad || !errors.Is(err, ErrInvalid) {
			t.Errorf("add user %d: %v, want a SCIMMemberError", bad, err)
		}
	}
	if got := members(); !slices.Equal(got, ids[:1]) {
		t.Errorf("members after refused changes = %v", got)
	}
	// Another client's group, a group made by hand and no group are not
	// found.
	for _, c := range []SCIMMemberChange{
		{GroupID: g.ID, ManagedBy: "entra"}, {GroupID: byHand.ID, ManagedBy: "okta"}, {GroupID: 9999, ManagedBy: "okta"},
	} {
		c.Issuer, c.At, c.By, c.Add = scimIssuer, t0, "scim:okta", ids[:1]
		if _, _, err := s.ChangeSCIMGroupMembers(ctx, c); !errors.Is(err, ErrNotFound) {
			t.Errorf("change %+v: %v, want ErrNotFound", c, err)
		}
	}
	// What a managed group gives, its members have at once.
	bind(t, s, GroupSubject(g.ID), RepositoryInFile, "npm", RepositoryReader)
	if a := accessOf(t, s, ids[0], "npm"); a.Roles["npm"] != RepositoryReader {
		t.Errorf("a member's access = %+v", a)
	}
	if a := accessOf(t, s, ids[1], "npm"); !a.Empty() {
		t.Errorf("access of somebody who is no member = %+v", a)
	}
}

func testSCIMValidation(t *testing.T, s Store) {
	ctx := context.Background()
	long := string(make([]byte, MaxSCIMText+1))
	ok := SCIMProvision{Client: "okta", Issuer: scimIssuer, Subject: "s", UserName: "u", At: t0}
	for name, mut := range map[string]func(*SCIMProvision){
		"no client":      func(p *SCIMProvision) { p.Client = "" },
		"no issuer":      func(p *SCIMProvision) { p.Issuer = "" },
		"no subject":     func(p *SCIMProvision) { p.Subject = "" },
		"no user name":   func(p *SCIMProvision) { p.UserName = "" },
		"no time":        func(p *SCIMProvision) { p.At = time.Time{} },
		"long user name": func(p *SCIMProvision) { p.UserName = long },
		"long subject":   func(p *SCIMProvision) { p.Subject = long },
		"long email":     func(p *SCIMProvision) { p.Email = long },
		"NUL":            func(p *SCIMProvision) { p.GivenName = "a\x00b" },
		"not UTF-8":      func(p *SCIMProvision) { p.ExternalID = "\xff" },
	} {
		p := ok
		mut(&p)
		if _, _, err := s.ProvisionSCIMUser(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("provision with %s: %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.UpdateSCIMUser(ctx, SCIMUserUpdate{UserID: 1, Issuer: scimIssuer, UserName: "", At: t0}); !errors.Is(err, ErrInvalid) {
		t.Errorf("update without a user name: %v", err)
	}
	for _, f := range []SCIMUserFilter{{}, {Issuer: scimIssuer, Offset: -1}, {Issuer: scimIssuer, Limit: MaxSCIMList + 1}, {Issuer: scimIssuer, UserName: "\xff"}} {
		if _, _, err := s.ListSCIMUsers(ctx, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("list users %+v: %v, want ErrInvalid", f, err)
		}
	}
	for _, f := range []SCIMGroupFilter{{}, {ManagedBy: "okta", Offset: -1}, {ManagedBy: "okta", Limit: MaxSCIMList + 1}, {ManagedBy: "okta", MemberUserID: -1}} {
		if _, _, err := s.ListSCIMGroups(ctx, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("list groups %+v: %v, want ErrInvalid", f, err)
		}
	}
	for _, c := range []SCIMMemberChange{{}, {GroupID: 1, ManagedBy: "okta", Issuer: scimIssuer, At: t0}, {GroupID: 1, ManagedBy: "okta", Issuer: scimIssuer, By: "x"},
		{GroupID: 1, ManagedBy: "okta", Issuer: scimIssuer, At: t0, By: "x", Add: make([]int64, MaxSCIMMembers+1)}} {
		if _, _, err := s.ChangeSCIMGroupMembers(ctx, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("change %+v: %v, want ErrInvalid", c.GroupID, err)
		}
	}
}

// testSCIMSignIn: the user a client provisioned is the user who then signs
// in with that issuer and subject: one row, which the sign-in gives a role
// and leaves provisioned, and whose groups count before and after.
func testSCIMSignIn(t *testing.T, s Store) {
	ctx := context.Background()
	p := provision(t, s, scimIssuer, "sub-a", "ann")
	g := managedGroup(t, s, "team", "okta")
	if _, _, err := s.ChangeSCIMGroupMembers(ctx, SCIMMemberChange{GroupID: g.ID, ManagedBy: "okta", Issuer: scimIssuer, Add: []int64{p.User.ID}, At: t0, By: "scim:okta"}); err != nil {
		t.Fatal(err)
	}
	bind(t, s, GroupSubject(g.ID), RepositoryInFile, "npm", RepositoryPublisher)
	// What the sign-in is decided on is there before anybody signed in.
	roles, err := s.SignInRoles(ctx, scimIssuer, "sub-a", nil)
	if err != nil || roles.Bound.Access(fileNames("npm")).Roles["npm"] != RepositoryPublisher {
		t.Fatalf("roles at the first sign-in = %+v, %v", roles, err)
	}
	at := t0.Add(time.Hour)
	u, err := s.UpsertSSOUser(ctx, User{Issuer: scimIssuer, Subject: "sub-a", Role: UserRoleNone, DisplayName: "From IdP", Email: "idp@example.com"}, at)
	if err != nil {
		t.Fatal(err)
	}
	if u.ID != p.User.ID || u.ProvisionedBy != "okta" || !u.LastSignInAt.Equal(us(at)) || !u.CreatedAt.Equal(us(t0)) {
		t.Errorf("the user after signing in = %+v", u)
	}
	if got, err := s.GetSCIMUser(ctx, scimIssuer, u.ID); err != nil || got.SCIM.UserName != "ann" || got.User.DisplayName != "From IdP" {
		t.Errorf("provisioned user after signing in = %+v, %v", got, err)
	}
	if a := accessOf(t, s, u.ID, "npm"); a.Roles["npm"] != RepositoryPublisher {
		t.Errorf("access after signing in = %+v", a)
	}
	// Disabled, the user is still the client's to see, and a sign-in
	// changes nothing of them.
	if _, err := s.DisableUser(ctx, u.ID, at); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSCIMUser(ctx, scimIssuer, u.ID); err != nil || !got.User.Disabled() {
		t.Errorf("a disabled provisioned user = %+v, %v", got.User, err)
	}
	if again, err := s.UpsertSSOUser(ctx, User{Issuer: scimIssuer, Subject: "sub-a", Role: UserRoleAdmin}, at.Add(time.Hour)); err != nil || !again.Disabled() || again.Role != UserRoleNone {
		t.Errorf("a sign-in of a disabled user = %+v, %v", again, err)
	}
}

func TestSCIMPostgres(t *testing.T) {
	testDSN(t)
	for name, fn := range SCIMConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}
