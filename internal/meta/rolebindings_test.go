package meta

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// RoleBindingConformance exposes the role binding tests the way
// UserConformance does.
var RoleBindingConformance = map[string]func(t *testing.T, s Store){
	"RoleBindings":            testRoleBindings,
	"RoleBindingValidation":   testRoleBindingValidation,
	"RoleBindingRepositories": testRoleBindingRepositories,
	"UserRoles":               testUserRoles,
	"SignInRoles":             testSignInRoles,
	"RobotTokenOwnerRoles":    testRobotTokenOwnerRoles,
	"RobotTokenGrants":        testRobotTokenGrants,
	"RobotTokenOwnerLimits":   testRobotTokenOwnerLimits,
	"UserRoleNone":            testUserRoleNone,
}

const testIssuer = "https://idp.example"

func fileNames(names ...string) func(string) bool {
	return func(n string) bool { return slices.Contains(names, n) }
}

func bind(t *testing.T, s Store, sub RoleSubject, source RepositorySource, repo string, role RepositoryRole) RoleBinding {
	t.Helper()
	b, err := s.CreateRoleBinding(context.Background(), RoleBinding{Subject: sub, Source: source, Repository: repo, Role: role,
		CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatalf("bind %+v to %s %s: %v", sub, source, repo, err)
	}
	return b
}

func mkRuntimeRepo(t *testing.T, s Store, name string, restoredFrom int64) RuntimeRepository {
	t.Helper()
	r, err := s.CreateRuntimeRepository(context.Background(), RuntimeRepositoryWrite{Name: name,
		Spec: []byte(`{"name": "` + name + `", "format": "npm", "type": "hosted"}`), Actor: "ada", Time: t0, RestoredFrom: restoredFrom})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func countBindings(t *testing.T, s Store, source RepositorySource, repo string, want int64) {
	t.Helper()
	if n, err := s.CountRoleBindings(context.Background(), source, repo); err != nil || n != want {
		t.Errorf("%s bindings of %s = %d, %v; want %d", source, repo, n, err, want)
	}
}

func testRoleBindings(t *testing.T, s Store) {
	ctx := context.Background()
	ada := mustUser(t, s, localUser("ada", UserRoleViewer))
	mkRuntimeRepo(t, s, "rt", 0)
	value := ClaimSubject(testIssuer, "team-a")
	in := RoleBinding{ID: 77, Subject: value, Source: RepositoryAtRuntime, Repository: "rt", Role: RepositoryPublisher, CreatedAt: t0, CreatedBy: "local:ada"}
	b1, err := s.CreateRoleBinding(ctx, in)
	want := in
	want.ID, want.CreatedAt = b1.ID, us(t0)
	if err != nil || b1.ID < 1 || b1 != want || b1.CreatedAt.Location() != time.UTC {
		t.Fatalf("create = %+v, %v; want %+v", b1, err, want)
	}
	if got, err := s.GetRoleBinding(ctx, b1.ID); err != nil || got != b1 {
		t.Errorf("get = %+v, %v", got, err)
	}
	b2 := bind(t, s, UserSubject(ada.ID), RepositoryAtRuntime, "rt", RepositoryReader)
	b3 := bind(t, s, UserSubject(ada.ID), RepositoryInFile, "npm", RepositoryMaintainer)
	b4 := bind(t, s, ClaimSubject(testIssuer+"/", "team-a"), RepositoryInFile, "npm", RepositoryReader)
	b5 := bind(t, s, value, RepositoryInFile, "npm", RepositoryReader)

	// One per subject and name, whatever the role and the source.
	for _, dup := range []RoleBinding{
		{Subject: value, Source: RepositoryAtRuntime, Repository: "rt", Role: RepositoryReader},
		{Subject: value, Source: RepositoryInFile, Repository: "rt", Role: RepositoryReader},
		{Subject: UserSubject(ada.ID), Source: RepositoryInFile, Repository: "npm", Role: RepositoryMaintainer},
	} {
		dup.CreatedAt, dup.CreatedBy = t0, "x"
		if _, err := s.CreateRoleBinding(ctx, dup); !errors.Is(err, ErrConflict) {
			t.Errorf("second binding %+v: %v, want ErrConflict", dup, err)
		}
	}
	for name, missing := range map[string]RoleBinding{
		"user":               {Subject: UserSubject(ada.ID + 1000), Source: RepositoryInFile, Repository: "npm", Role: RepositoryReader},
		"runtime repository": {Subject: value, Source: RepositoryAtRuntime, Repository: "ghost", Role: RepositoryReader},
	} {
		missing.CreatedAt, missing.CreatedBy = t0, "x"
		if _, err := s.CreateRoleBinding(ctx, missing); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), name[:4]) {
			t.Errorf("missing %s: %v, want ErrNotFound naming it", name, err)
		}
	}

	for name, c := range map[string]struct {
		f    RoleBindingFilter
		want []RoleBinding
	}{
		"all":                   {RoleBindingFilter{}, []RoleBinding{b1, b2, b3, b4, b5}},
		"repository":            {RoleBindingFilter{Repository: "npm"}, []RoleBinding{b3, b4, b5}},
		"source":                {RoleBindingFilter{Source: RepositoryAtRuntime}, []RoleBinding{b1, b2}},
		"user":                  {RoleBindingFilter{Subject: UserSubject(ada.ID)}, []RoleBinding{b2, b3}},
		"claim value":           {RoleBindingFilter{Subject: value}, []RoleBinding{b1, b5}},
		"claim value and name":  {RoleBindingFilter{Subject: value, Repository: "npm"}, []RoleBinding{b5}},
		"value of any issuer":   {RoleBindingFilter{ClaimValue: "team-a"}, []RoleBinding{b1, b4, b5}},
		"value of nobody":       {RoleBindingFilter{Subject: ClaimSubject(testIssuer, "TEAM-A")}, []RoleBinding{}},
		"repository of nothing": {RoleBindingFilter{Repository: "nope"}, []RoleBinding{}},
	} {
		// In pages of one and in one page.
		var paged []RoleBinding
		for f := c.f; ; {
			f.Limit = 1
			page, err := s.ListRoleBindings(ctx, f)
			if err != nil || len(page) > 1 {
				t.Fatalf("%s: page = %+v, %v", name, page, err)
			}
			if len(page) == 0 {
				break
			}
			paged, f.After = append(paged, page...), page[0].ID
		}
		c.f.Limit = MaxRoleBindingList
		got, err := s.ListRoleBindings(ctx, c.f)
		if err != nil || got == nil || !slices.Equal(got, c.want) || !slices.Equal(paged, c.want) {
			t.Errorf("%s = %+v (paged %+v), %v; want %+v", name, got, paged, err, c.want)
		}
	}
	countBindings(t, s, RepositoryAtRuntime, "rt", 2)
	countBindings(t, s, RepositoryInFile, "rt", 0)
	countBindings(t, s, RepositoryInFile, "npm", 3)

	// Another role in one step, nothing else changed; the role it replaced
	// is the caller's to report.
	for _, c := range []struct{ to, was RepositoryRole }{{RepositoryReader, RepositoryMaintainer}, {RepositoryReader, RepositoryReader}, {RepositoryMaintainer, RepositoryReader}} {
		want := b3
		want.Role = c.to
		if got, was, err := s.SetRoleBindingRole(ctx, b3.ID, c.to); err != nil || got != want || was != c.was {
			t.Errorf("set role %s = %+v, was %q, %v; want %+v, %q", c.to, got, was, err, want, c.was)
		}
		if got, err := s.GetRoleBinding(ctx, b3.ID); err != nil || got != want {
			t.Errorf("get after set role %s = %+v, %v", c.to, got, err)
		}
	}
	if _, _, err := s.SetRoleBindingRole(ctx, b5.ID+1000, RepositoryReader); !errors.Is(err, ErrNotFound) {
		t.Errorf("set role of a missing binding: %v, want ErrNotFound", err)
	}
	if _, _, err := s.SetRoleBindingRole(ctx, b3.ID, "admin"); !errors.Is(err, ErrInvalid) {
		t.Errorf("set a role that is none: %v, want ErrInvalid", err)
	}

	if got, err := s.DeleteRoleBinding(ctx, b3.ID); err != nil || got != b3 {
		t.Errorf("delete = %+v, %v; want %+v", got, err, b3)
	}
	_, getErr := s.GetRoleBinding(ctx, b3.ID)
	_, delErr := s.DeleteRoleBinding(ctx, b3.ID)
	if !errors.Is(getErr, ErrNotFound) || !errors.Is(delErr, ErrNotFound) {
		t.Errorf("after the delete: get %v, delete %v; want ErrNotFound", getErr, delErr)
	}
	// The place is free again.
	bind(t, s, UserSubject(ada.ID), RepositoryInFile, "npm", RepositoryReader)
}

func testRoleBindingValidation(t *testing.T, s Store) {
	ctx := context.Background()
	for name, edit := range map[string]func(*RoleBinding){
		"no subject":           func(b *RoleBinding) { b.Subject = RoleSubject{} },
		"two subjects":         func(b *RoleBinding) { b.Subject.UserID = 1 },
		"negative user":        func(b *RoleBinding) { b.Subject = UserSubject(-1) },
		"value without issuer": func(b *RoleBinding) { b.Subject.Issuer = "" },
		"issuer without value": func(b *RoleBinding) { b.Subject.ClaimValue = "" },
		"long value":           func(b *RoleBinding) { b.Subject.ClaimValue = strings.Repeat("v", MaxBindingClaimValue+1) },
		"bad value":            func(b *RoleBinding) { b.Subject.ClaimValue = "a\x00" },
		"no repository":        func(b *RoleBinding) { b.Repository = "" },
		"bad repository":       func(b *RoleBinding) { b.Repository = "\xff" },
		"no source":            func(b *RoleBinding) { b.Source = "" },
		"unknown source":       func(b *RoleBinding) { b.Source = "terraform" },
		"no role":              func(b *RoleBinding) { b.Role = "" },
		"global role":          func(b *RoleBinding) { b.Role = "admin" },
		"no creator":           func(b *RoleBinding) { b.CreatedBy = "" },
		"no time":              func(b *RoleBinding) { b.CreatedAt = time.Time{} },
	} {
		b := RoleBinding{Subject: ClaimSubject(testIssuer, "v"), Source: RepositoryInFile, Repository: "npm", Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"}
		edit(&b)
		if _, err := s.CreateRoleBinding(ctx, b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	// The longest strings fit the unique index, also when they do not
	// compress.
	long := func(n int, seed string) string {
		var b strings.Builder
		for i := 0; b.Len() < n; i++ {
			b.WriteString(hashOf(fmt.Sprint(seed, i)))
		}
		return b.String()[:n]
	}
	bind(t, s, ClaimSubject(long(MaxBindingIssuer, "i"), long(MaxBindingClaimValue, "v")), RepositoryInFile, long(MaxBindingRepository, "r"), RepositoryReader)
	for _, f := range []RoleBindingFilter{{}, {Limit: MaxRoleBindingList + 1}, {Limit: 1, After: -1}, {Limit: 1, Source: "x"},
		{Limit: 1, ClaimValue: "\x00"}, {Limit: 1, ClaimValue: "v", Subject: UserSubject(1)}, {Limit: 1, Repository: "\x00"}, {Limit: 1, Subject: RoleSubject{Issuer: "i"}}} {
		if _, err := s.ListRoleBindings(ctx, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("list %+v: %v, want ErrInvalid", f, err)
		}
	}
	for source, repo := range map[RepositorySource]string{"": "npm", RepositoryInFile: "\x00"} {
		if _, err := s.CountRoleBindings(ctx, source, repo); !errors.Is(err, ErrInvalid) {
			t.Errorf("count %q %q: %v, want ErrInvalid", source, repo, err)
		}
	}
}

// testRoleBindingRepositories: only a delete of the runtime repository ends
// its bindings; an update, a restore of an older version in place and a
// replacing import keep them, and a repository created or restored after a
// delete has none.
func testRoleBindingRepositories(t *testing.T, s Store) {
	ctx := context.Background()
	other := mkRuntimeRepo(t, s, "other", 0)
	r := mkRuntimeRepo(t, s, "rt", 0)
	team := ClaimSubject(testIssuer, "team")
	bind(t, s, team, RepositoryAtRuntime, "rt", RepositoryPublisher)
	bind(t, s, team, RepositoryAtRuntime, "other", RepositoryReader)
	// A file binding left from when the file had the name.
	bind(t, s, ClaimSubject(testIssuer, "old"), RepositoryInFile, "rt", RepositoryMaintainer)

	cs, err := s.ListRuntimeRepositoryChanges(ctx, "rt", 1)
	if err != nil || len(cs) != 1 {
		t.Fatalf("changes = %+v, %v", cs, err)
	}
	for name, restoredFrom := range map[string]int64{"update": 0, "restore in place": cs[0].ID} {
		if r, err = s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "rt", Spec: r.Spec, Version: r.Version, Actor: "ada", Time: t0, RestoredFrom: restoredFrom}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		countBindings(t, s, RepositoryAtRuntime, "rt", 1)
	}
	im := runtimeImport("rt", string(r.Spec))
	im.Replace = true
	if r, err = s.ImportRuntimeRepository(ctx, im); err != nil {
		t.Fatal(err)
	}
	countBindings(t, s, RepositoryAtRuntime, "rt", 1)

	// A delete that is refused deletes no binding.
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "rt", Version: r.Version - 1, Actor: "ada", Time: t0}); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete at an old version: %v", err)
	}
	countBindings(t, s, RepositoryAtRuntime, "rt", 1)
	for _, restoredFrom := range []int64{0, cs[0].ID} {
		if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "rt", Version: r.Version, Actor: "ada", Time: t0}); err != nil {
			t.Fatal(err)
		}
		countBindings(t, s, RepositoryAtRuntime, "rt", 0)
		r = mkRuntimeRepo(t, s, "rt", restoredFrom)
		countBindings(t, s, RepositoryAtRuntime, "rt", 0)
		bind(t, s, team, RepositoryAtRuntime, "rt", RepositoryReader)
	}
	countBindings(t, s, RepositoryAtRuntime, other.Name, 1)
	countBindings(t, s, RepositoryInFile, "rt", 1)
}

func testUserRoles(t *testing.T, s Store) {
	ctx := context.Background()
	for _, n := range []string{"rt", "rt2"} {
		mkRuntimeRepo(t, s, n, 0)
	}
	in := User{Issuer: testIssuer, Subject: "bob", Role: UserRoleNone, ClaimValues: []string{"b", "a", "b"}}
	bob, err := s.UpsertSSOUser(ctx, in, t0)
	if err != nil || !slices.Equal(bob.ClaimValues, []string{"a", "b"}) || !bob.ClaimsAsOf.Equal(us(t0)) || !bob.LastSignInAt.Equal(us(t0)) {
		t.Fatalf("upsert = %+v, %v", bob, err)
	}
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	roles := func(id int64, want map[string]RepositoryRole, files ...string) {
		t.Helper()
		u, b, err := s.GetUserRoles(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if plain, err := s.GetUser(ctx, id); err != nil || !sameUser(u, plain) {
			t.Errorf("user = %+v, GetUser has %+v, %v", u, plain, err)
		}
		// The bindings behind the roles give the same roles.
		if bs, err := s.ListUserRoleBindings(ctx, id); err != nil || !NewBoundRoles(bs).Equal(b) ||
			!slices.IsSortedFunc(bs, func(a, b RoleBinding) int { return int(a.ID - b.ID) }) {
			t.Errorf("bindings of %d = %+v, %v; the roles are %v", id, bs, err, b)
		}
		if got := b.Resolve(fileNames(files...)); !maps.Equal(got, want) || got == nil {
			t.Errorf("roles of %d with file %v = %v, want %v", id, files, got, want)
		}
	}
	roles(bob.ID, map[string]RepositoryRole{})
	bind(t, s, ClaimSubject(testIssuer, "a"), RepositoryAtRuntime, "rt", RepositoryReader)
	bind(t, s, ClaimSubject(testIssuer, "b"), RepositoryAtRuntime, "rt", RepositoryMaintainer)
	bind(t, s, UserSubject(bob.ID), RepositoryAtRuntime, "rt", RepositoryPublisher)
	bind(t, s, UserSubject(bob.ID), RepositoryInFile, "npm", RepositoryPublisher)
	bind(t, s, UserSubject(ann.ID), RepositoryAtRuntime, "rt2", RepositoryReader)
	// None of these is bob's or ann's.
	bind(t, s, ClaimSubject(testIssuer, "c"), RepositoryAtRuntime, "rt2", RepositoryMaintainer)
	bind(t, s, ClaimSubject(testIssuer+"/", "a"), RepositoryAtRuntime, "rt2", RepositoryMaintainer)
	bind(t, s, ClaimSubject(testIssuer, "bob"), RepositoryAtRuntime, "rt2", RepositoryMaintainer)

	all := map[string]RepositoryRole{"rt": RepositoryMaintainer, "npm": RepositoryPublisher}
	roles(bob.ID, all, "npm")
	roles(bob.ID, map[string]RepositoryRole{"rt": RepositoryMaintainer}) // The file dropped npm.
	// The file took rt: a runtime binding is not one on the file's rt.
	roles(bob.ID, map[string]RepositoryRole{"npm": RepositoryPublisher}, "npm", "rt")
	roles(ann.ID, map[string]RepositoryRole{"rt2": RepositoryReader}, "npm")

	// last_sign_in_at moved without claims_as_of, as a previous-release
	// replica moves it: only the user's own bindings count.
	if _, err := s.RecordSignInSuccess(ctx, bob.ID, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	roles(bob.ID, map[string]RepositoryRole{"rt": RepositoryPublisher, "npm": RepositoryPublisher}, "npm")
	// A sign-in here makes them count again, with its own values.
	in.ClaimValues = []string{"a"}
	if _, err := s.UpsertSSOUser(ctx, in, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	roles(bob.ID, map[string]RepositoryRole{"rt": RepositoryPublisher, "npm": RepositoryPublisher}, "npm")
	in.ClaimValues = nil
	if u, err := s.UpsertSSOUser(ctx, in, t0.Add(3*time.Hour)); err != nil || u.ClaimValues != nil || !u.ClaimsAsOf.Equal(u.LastSignInAt) {
		t.Fatalf("sign-in with no bound value = %+v, %v", u, err)
	}
	// A disabled user's row is left as it is by a sign-in.
	disabled, err := s.DisableUser(ctx, bob.ID, t0.Add(4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	in.ClaimValues = []string{"b"}
	if u, err := s.UpsertSSOUser(ctx, in, t0.Add(5*time.Hour)); err != nil || !sameUser(u, disabled) {
		t.Errorf("sign-in of a disabled user = %+v, %v; want %+v", u, err, disabled)
	}
	if bs, err := s.ListUserRoleBindings(ctx, bob.ID+1000); err != nil || len(bs) != 0 {
		t.Errorf("bindings of a missing user = %+v, %v", bs, err)
	}
	if _, _, err := s.GetUserRoles(ctx, bob.ID+1000); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user: %v, want ErrNotFound", err)
	}
	for _, v := range []string{"", "\x00"} {
		in.ClaimValues = []string{v}
		if _, err := s.UpsertSSOUser(ctx, in, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("claim value %q: %v, want ErrInvalid", v, err)
		}
	}
}

func testSignInRoles(t *testing.T, s Store) {
	ctx := context.Background()
	check := func(subject string, values, wantValues []string, want map[string]RepositoryRole) {
		t.Helper()
		got, err := s.SignInRoles(ctx, testIssuer, subject, values)
		if err != nil || !slices.Equal(got.ClaimValues, wantValues) || !maps.Equal(got.Bound.Resolve(fileNames("npm", "pypi")), want) ||
			got.Bound.Empty() != (len(want) == 0) {
			t.Errorf("%s with %q = %+v, %v; want %q and %v", subject, values, got, err, wantValues, want)
		}
	}
	check("new", []string{"a"}, nil, nil)
	bind(t, s, ClaimSubject(testIssuer, "a"), RepositoryInFile, "npm", RepositoryReader)
	bind(t, s, ClaimSubject(testIssuer, "a"), RepositoryInFile, "pypi", RepositoryReader)
	bind(t, s, ClaimSubject(testIssuer, "b"), RepositoryInFile, "npm", RepositoryPublisher)
	bind(t, s, ClaimSubject("https://other", "z"), RepositoryInFile, "npm", RepositoryMaintainer)
	check("new", nil, nil, nil)
	check("new", []string{"z", "A", "", "\x00", "\xff"}, nil, nil)
	check("new", []string{"b", "z", "a", "a", "\x00"}, []string{"a", "b"}, map[string]RepositoryRole{"npm": RepositoryPublisher, "pypi": RepositoryReader})

	bob, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "bob", Role: UserRoleViewer, ClaimValues: []string{"b"}}, t0)
	if err != nil {
		t.Fatal(err)
	}
	// What an earlier sign-in stored does not count, only what this one says.
	check("bob", nil, nil, nil)
	bind(t, s, UserSubject(bob.ID), RepositoryInFile, "npm", RepositoryMaintainer)
	check("bob", []string{"a"}, []string{"a"}, map[string]RepositoryRole{"npm": RepositoryMaintainer, "pypi": RepositoryReader})
	check("bob", nil, nil, map[string]RepositoryRole{"npm": RepositoryMaintainer})
	check("new", nil, nil, nil)
}

// testRobotTokenOwnerRoles: the owners a replica polls carry what their
// bindings give, and every change of it shows in BoundRoles.Equal without a
// new generation.
func testRobotTokenOwnerRoles(t *testing.T, s Store) {
	ctx := context.Background()
	r := mkRuntimeRepo(t, s, "rt", 0)
	in := User{Issuer: testIssuer, Subject: "bob", Role: UserRoleNone, ClaimValues: []string{"a"}}
	bob, err := s.UpsertSSOUser(ctx, in, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "bob-1", SHA256: hashOf("bob-1"), Repositories: []string{"rt"},
		Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "bob", OwnerUserID: bob.ID}); err != nil {
		t.Fatal(err)
	}
	gen, err := s.RobotTokenGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var last BoundRoles
	step := func(what string, changed bool, want map[string]RepositoryRole) {
		t.Helper()
		os, err := s.ListRobotTokenOwners(ctx)
		if err != nil || len(os) != 1 || os[0].UserID != bob.ID || os[0].Role != UserRoleNone {
			t.Fatalf("%s: owners = %+v, %v", what, os, err)
		}
		got := os[0].Bound
		if !maps.Equal(got.Resolve(fileNames("npm")), want) || got.Equal(last) == changed {
			t.Errorf("%s: roles %v, changed %t; want %v, %t", what, got, !got.Equal(last), want, changed)
		}
		if _, b, err := s.GetUserRoles(ctx, bob.ID); err != nil || !b.Equal(got) {
			t.Errorf("%s: GetUserRoles = %v, %v; owners have %v", what, b, err, got)
		}
		last = got
	}
	step("nothing", false, nil)
	bind(t, s, ClaimSubject(testIssuer, "a"), RepositoryAtRuntime, "rt", RepositoryReader)
	step("claim binding", true, map[string]RepositoryRole{"rt": RepositoryReader})
	b := bind(t, s, UserSubject(bob.ID), RepositoryInFile, "npm", RepositoryPublisher)
	step("user binding", true, map[string]RepositoryRole{"rt": RepositoryReader, "npm": RepositoryPublisher})
	if _, err := s.UpsertSSOUser(ctx, in, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	step("same sign-in again", false, map[string]RepositoryRole{"rt": RepositoryReader, "npm": RepositoryPublisher})
	if _, err := s.RecordSignInSuccess(ctx, bob.ID, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	step("sign-in without claims", true, map[string]RepositoryRole{"npm": RepositoryPublisher})
	if _, err := s.UpsertSSOUser(ctx, in, t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	step("sign-in with claims", true, map[string]RepositoryRole{"rt": RepositoryReader, "npm": RepositoryPublisher})
	if _, err := s.DeleteRoleBinding(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	step("binding deleted", true, map[string]RepositoryRole{"rt": RepositoryReader})
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "rt", Version: r.Version, Actor: "ada", Time: t0}); err != nil {
		t.Fatal(err)
	}
	step("repository deleted", true, nil)
	if g, err := s.RobotTokenGeneration(ctx); err != nil || g != gen {
		t.Errorf("generation = %d, %v; want %d", g, err, gen)
	}
}

// testRobotTokenOwnerLimits: a disabled owner gets no token, whose count
// has only active ones, and the unrevoked list leaves revoked ones out.
func testRobotTokenOwnerLimits(t *testing.T, s Store) {
	ctx := t.Context()
	u, err := s.UpsertSSOUser(ctx, User{Issuer: "https://idp.example", Subject: "limits", Role: UserRoleViewer}, t0)
	if err != nil {
		t.Fatal(err)
	}
	create := func(name string, expires time.Time) error {
		_, err := s.CreateRobotToken(ctx, RobotToken{Name: name, SHA256: hashOf(name), Repositories: []string{"*"}, Scopes: []string{"read"},
			CreatedAt: t0, CreatedBy: "ada", ExpiresAt: expires, OwnerUserID: u.ID})
		return err
	}
	if err := errors.Join(create("lim-a", time.Time{}), create("lim-b", t0.Add(time.Hour)), create("lim-c", time.Time{})); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeRobotToken(ctx, "lim-c", t0); err != nil {
		t.Fatal(err)
	}
	for at, want := range map[time.Time]int{t0: 2, t0.Add(time.Hour): 1} {
		if n, err := s.CountActiveRobotTokens(ctx, u.ID, at); err != nil || n != want {
			t.Errorf("active at %s = %d, %v; want %d", at, n, err, want)
		}
	}
	all, gen, err := s.ListRobotTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := slices.DeleteFunc(all, func(x RobotToken) bool { return !x.RevokedAt.IsZero() })
	if got, g, err := s.ListUnrevokedRobotTokens(ctx); err != nil || g != gen || !reflect.DeepEqual(got, want) {
		t.Errorf("unrevoked = %+v at %d, %v; want %+v at %d", got, g, err, want, gen)
	}
	if _, err := s.DisableUser(ctx, u.ID, t0); err != nil {
		t.Fatal(err)
	}
	if err := create("lim-d", time.Time{}); !errors.Is(err, ErrOwnerDisabled) {
		t.Errorf("a disabled owner's token: %v", err)
	}
	if _, g, err := s.ListRobotTokens(ctx); err != nil || g != gen {
		t.Errorf("a refused create moved the generation from %d to %d, %v", gen, g, err)
	}
}

func testRobotTokenGrants(t *testing.T, s Store) {
	ctx := context.Background()
	grants := []RobotGrant{{Repositories: []string{"a", `quo"te`}, Scopes: []string{"read", "write"}}, {Repositories: []string{"b"}, Scopes: []string{"read"}}}
	base := RobotToken{Name: "g", SHA256: hashOf("g"), Grants: grants, Paths: []string{"@acme/*"}, CreatedAt: t0, CreatedBy: "ada"}
	got, err := s.CreateRobotToken(ctx, base)
	if err != nil || !reflect.DeepEqual(got.Grants, grants) || got.Repositories == nil || len(got.Repositories) != 0 ||
		got.Scopes == nil || len(got.Scopes) != 0 || !slices.Equal(got.Paths, base.Paths) {
		t.Fatalf("create = %+v, %v", got, err)
	}
	old := RobotToken{Name: "old", SHA256: hashOf("old"), Repositories: []string{"a"}, Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "ada", Grants: []RobotGrant{}}
	if o, err := s.CreateRobotToken(ctx, old); err != nil || o.Grants != nil {
		t.Errorf("token without grants = %+v, %v; want nil Grants", o, err)
	}
	list, _, err := s.ListRobotTokens(ctx)
	if err != nil || len(list) != 2 || !reflect.DeepEqual(list[0], got) || list[1].Grants != nil {
		t.Errorf("list = %+v, %v", list, err)
	}
	if d, err := s.GetRobotTokenByDigest(ctx, base.SHA256); err != nil || !reflect.DeepEqual(d, got) {
		t.Errorf("by digest = %+v, %v", d, err)
	}
	if r, err := s.RevokeRobotToken(ctx, "g", t0); err != nil || !reflect.DeepEqual(r.Grants, grants) {
		t.Errorf("revoke = %+v, %v", r, err)
	}
	for name, edit := range map[string]func(*RobotToken){
		"neither":               func(x *RobotToken) { x.Grants = nil },
		"empty grants":          func(x *RobotToken) { x.Grants = []RobotGrant{} },
		"grants and both":       func(x *RobotToken) { x.Repositories, x.Scopes = []string{"a"}, []string{"read"} },
		"grants and scopes":     func(x *RobotToken) { x.Scopes = []string{"read"} },
		"grant of nothing":      func(x *RobotToken) { x.Grants = []RobotGrant{{Repositories: []string{"a"}}} },
		"grant on nothing":      func(x *RobotToken) { x.Grants = []RobotGrant{{Scopes: []string{"read"}}} },
		"empty repository name": func(x *RobotToken) { x.Grants = []RobotGrant{{Repositories: []string{""}, Scopes: []string{"read"}}} },
		"unstorable scope":      func(x *RobotToken) { x.Grants = []RobotGrant{{Repositories: []string{"a"}, Scopes: []string{"\x00"}}} },
	} {
		x := base
		x.Name, x.SHA256 = name, hashOf(name)
		edit(&x)
		if _, err := s.CreateRobotToken(ctx, x); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// testUserRoleNone: users of either kind may have role none, and it does
// not make a local user the admin a bootstrap looks for.
func testUserRoleNone(t *testing.T, s Store) {
	ctx := context.Background()
	if u := mustUser(t, s, localUser("nobody", UserRoleNone)); u.Role != UserRoleNone {
		t.Errorf("local user = %+v", u)
	}
	if u, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "s", Role: UserRoleNone}, t0); err != nil || u.Role != UserRoleNone {
		t.Errorf("sso user = %+v, %v", u, err)
	}
	if _, _, err := s.BootstrapLocalAdmin(ctx, localUser("root", UserRoleNone), [32]byte{1}, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("bootstrap with role none: %v, want ErrInvalid", err)
	}
	if _, ok, err := s.BootstrapLocalAdmin(ctx, localUser("root", UserRoleAdmin), [32]byte{1}, t0); err != nil || !ok {
		t.Errorf("bootstrap beside a user with role none = %t, %v; want the admin created", ok, err)
	}
	if _, err := s.CreateLocalUser(ctx, localUser("x", "reader")); !errors.Is(err, ErrInvalid) {
		t.Errorf("a repository role as a user's role: %v, want ErrInvalid", err)
	}
}

// TestRepositoryRoleOrder pins which role contains which, unknown ones
// containing and being contained in nothing.
func TestRepositoryRoleOrder(t *testing.T) {
	order := []RepositoryRole{RepositoryReader, RepositoryPublisher, RepositoryMaintainer}
	for i, a := range order {
		for j, b := range order {
			if a.AtLeast(b) != (i >= j) {
				t.Errorf("%s.AtLeast(%s) = %t", a, b, a.AtLeast(b))
			}
		}
		for _, x := range []RepositoryRole{"", "admin", "Reader"} {
			if x.Valid() || a.AtLeast(x) || x.AtLeast(a) || x.AtLeast(x) {
				t.Errorf("unknown role %q compares with %s", x, a)
			}
		}
	}
}

// TestRoleBindingsPostgres runs the conformance suite on Postgres.
func TestRoleBindingsPostgres(t *testing.T) {
	testDSN(t)
	for name, fn := range RoleBindingConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

// TestRoleBindingRacesRepositoryDelete: a binding created while its
// repository is being deleted either goes with it or is refused.
func TestRoleBindingRacesRepositoryDelete(t *testing.T) {
	s := newTestPostgres(t)
	ctx := context.Background()
	for i := range 20 {
		name := fmt.Sprintf("rt%d", i)
		r := mkRuntimeRepo(t, s, name, 0)
		done := make(chan error, 1)
		go func() {
			_, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: ClaimSubject(testIssuer, "a"), Source: RepositoryAtRuntime,
				Repository: name, Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"})
			done <- err
		}()
		if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: name, Version: r.Version, Actor: "ada", Time: t0}); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil && !errors.Is(err, ErrNotFound) {
			t.Errorf("create: %v", err)
		}
		countBindings(t, s, RepositoryAtRuntime, name, 0)
	}
}
