package meta

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// ProjectConformance exposes the tests of projects (ADR 0156) the way
// AccessConformance does.
var ProjectConformance = map[string]func(t *testing.T, s Store){
	"Projects":            testProjects,
	"ProjectRepositories": testProjectRepositories,
	"ProjectMembers":      testProjectMembers,
	"ProjectAccess":       testProjectAccess,
	"ProjectSharing":      testProjectSharing,
	"ProjectSignIn":       testProjectSignIn,
	"ProjectTokens":       testProjectTokens,
	"ProjectValidation":   testProjectValidation,
}

func mkProject(t *testing.T, s Store, key string) Project {
	t.Helper()
	p, err := s.CreateProject(context.Background(), Project{Key: key, Name: "Project " + key, CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatalf("create project %s: %v", key, err)
	}
	return p
}

func assign(t *testing.T, s Store, key, repo string, source RepositorySource) {
	t.Helper()
	if _, err := s.AddProjectRepository(context.Background(), ProjectRepository{Project: key, Repository: repo, Source: source, AddedAt: t0, AddedBy: "ada"}); err != nil {
		t.Fatalf("assign %s to %s: %v", repo, key, err)
	}
}

func join(t *testing.T, s Store, key string, sub RoleSubject, role RepositoryRole) ProjectMember {
	t.Helper()
	m, err := s.AddProjectMember(context.Background(), ProjectMember{Project: key, Subject: sub, Role: role, CreatedAt: t0, CreatedBy: "ada"})
	if err != nil {
		t.Fatalf("add %+v to %s as %s: %v", sub, key, role, err)
	}
	return m
}

func projectAccessOf(t *testing.T, s Store, user int64, files ...string) Access {
	t.Helper()
	_, b, err := s.GetUserRoles(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	return b.Access(fileNames(files...))
}

func testProjects(t *testing.T, s Store) {
	ctx := context.Background()
	in := Project{Key: "pay", Name: "Payments", Description: "the payments team", QuotaBytes: 1 << 30, MaxRepositories: 3, CreatedAt: t0, CreatedBy: "local:ada"}
	p, err := s.CreateProject(ctx, in)
	want := in
	want.CreatedAt, want.UpdatedAt = us(t0), us(t0)
	if err != nil || p != want {
		t.Fatalf("create = %+v, %v; want %+v", p, err, want)
	}
	if _, err := s.CreateProject(ctx, in); !errors.Is(err, ErrConflict) {
		t.Errorf("create twice: %v, want ErrConflict", err)
	}
	mkProject(t, s, "aa")
	if got, err := s.GetProject(ctx, "pay"); err != nil || got != want {
		t.Errorf("get = %+v, %v", got, err)
	}
	if list, err := s.ListProjects(ctx); err != nil || len(list) != 2 || list[0].Key != "aa" || list[1] != want {
		t.Errorf("list = %+v, %v", list, err)
	}
	later := t0.Add(time1h)
	up, err := s.UpdateProject(ctx, Project{Key: "pay", Name: "Pay", QuotaBytes: 5, CreatedBy: "ignored"}, later)
	want.Name, want.Description, want.QuotaBytes, want.MaxRepositories, want.UpdatedAt = "Pay", "", 5, 0, us(later)
	if err != nil || up != want {
		t.Errorf("update = %+v, %v; want %+v", up, err, want)
	}
	for _, key := range []string{"nope", "NOPE", ""} {
		if _, err := s.GetProject(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %q: %v, want ErrNotFound", key, err)
		}
	}
	if _, err := s.UpdateProject(ctx, Project{Key: "nope", Name: "x"}, later); !errors.Is(err, ErrNotFound) {
		t.Errorf("update a missing project: %v", err)
	}
	if _, err := s.DeleteProject(ctx, "nope", later); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete a missing project: %v", err)
	}
	// A project with repositories stays; without, it goes with its members
	// and with what was shared with it.
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	join(t, s, "pay", UserSubject(ann.ID), ProjectAdminRole)
	assign(t, s, "pay", "pay-npm", RepositoryInFile)
	assign(t, s, "aa", "aa-npm", RepositoryInFile)
	if _, err := s.ShareProjectRepository(ctx, "aa-npm", false, []string{"pay"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetProject(ctx, "pay"); got.Repositories != 1 || got.Members != 1 {
		t.Errorf("counts = %d repositories, %d members", got.Repositories, got.Members)
	}
	if _, err := s.DeleteProject(ctx, "pay", later); !errors.Is(err, ErrConflict) {
		t.Errorf("delete a project with repositories: %v, want ErrConflict", err)
	}
	if _, err := s.RemoveProjectRepository(ctx, "pay-npm"); err != nil {
		t.Fatal(err)
	}
	if gone, err := s.DeleteProject(ctx, "pay", later); err != nil || gone.Key != "pay" || gone.Members != 1 {
		t.Errorf("delete = %+v, %v", gone, err)
	}
	if ms, err := s.ListProjectMembers(ctx, "pay"); err != nil || len(ms) != 0 {
		t.Errorf("members of a deleted project = %+v, %v", ms, err)
	}
	if r, err := s.GetProjectRepository(ctx, "aa-npm"); err != nil || len(r.SharedWith) != 0 {
		t.Errorf("shared with a deleted project still: %+v, %v", r, err)
	}
	if a := projectAccessOf(t, s, ann.ID, "pay-npm"); !a.Empty() || len(a.Projects) != 0 {
		t.Errorf("access after the project's delete = %+v", a)
	}
}

const time1h = 3600e9

func testProjectRepositories(t *testing.T, s Store) {
	ctx := context.Background()
	mkProject(t, s, "pay")
	mkProject(t, s, "ops")
	mkRuntimeRepo(t, s, "pay-rt", 0)
	in := ProjectRepository{Project: "pay", Repository: "pay-rt", Source: RepositoryAtRuntime, AddedAt: t0, AddedBy: "ada"}
	r, err := s.AddProjectRepository(ctx, in)
	want := in
	want.AddedAt = us(t0)
	if err != nil || !sameProjectRepository(r, want) {
		t.Fatalf("add = %+v, %v; want %+v", r, err, want)
	}
	for name, bad := range map[string]ProjectRepository{
		"the same project": in,
		"another project":  {Project: "ops", Repository: "pay-rt", Source: RepositoryAtRuntime, AddedAt: t0, AddedBy: "ada"},
		"the other source": {Project: "ops", Repository: "pay-rt", Source: RepositoryInFile, AddedAt: t0, AddedBy: "ada"},
	} {
		if _, err := s.AddProjectRepository(ctx, bad); !errors.Is(err, ErrConflict) {
			t.Errorf("add again to %s: %v, want ErrConflict", name, err)
		}
	}
	if _, err := s.AddProjectRepository(ctx, ProjectRepository{Project: "pay", Repository: "pay-none", Source: RepositoryAtRuntime, AddedAt: t0, AddedBy: "ada"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("add a runtime repository that does not exist: %v, want ErrNotFound", err)
	}
	if _, err := s.AddProjectRepository(ctx, ProjectRepository{Project: "zz", Repository: "x", Source: RepositoryInFile, AddedAt: t0, AddedBy: "ada"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("add to a project that does not exist: %v, want ErrNotFound", err)
	}
	assign(t, s, "pay", "pay-file", RepositoryInFile)
	assign(t, s, "ops", "legacy", RepositoryInFile)
	list := func(key string) []string {
		t.Helper()
		rs, err := s.ListProjectRepositories(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, r := range rs {
			out = append(out, r.Project+"/"+r.Repository)
		}
		return out
	}
	if got := list("pay"); !slices.Equal(got, []string{"pay/pay-file", "pay/pay-rt"}) {
		t.Errorf("repositories of pay = %v", got)
	}
	if got := list(""); !slices.Equal(got, []string{"ops/legacy", "pay/pay-file", "pay/pay-rt"}) {
		t.Errorf("all repositories = %v", got)
	}
	// The limit counts every repository of the project.
	if _, err := s.UpdateProject(ctx, Project{Key: "pay", Name: "Pay", MaxRepositories: 2}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddProjectRepository(ctx, ProjectRepository{Project: "pay", Repository: "pay-third", Source: RepositoryInFile, AddedAt: t0, AddedBy: "ada"}); !errors.Is(err, ErrProjectFull) || !errors.Is(err, ErrConflict) {
		t.Errorf("add past the limit: %v, want ErrProjectFull", err)
	}
	// Deleting the runtime repository takes its row; one made again under
	// the name is in no project.
	rt, err := s.GetRuntimeRepository(ctx, "pay-rt")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "pay-rt", Version: rt.Version, Actor: "ada", Time: t0}); err != nil {
		t.Fatal(err)
	}
	mkRuntimeRepo(t, s, "pay-rt", 0)
	if _, err := s.GetProjectRepository(ctx, "pay-rt"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a repository made again is in a project: %v", err)
	}
	if got, err := s.RemoveProjectRepository(ctx, "pay-file"); err != nil || got.Project != "pay" {
		t.Errorf("remove = %+v, %v", got, err)
	}
	if _, err := s.RemoveProjectRepository(ctx, "pay-file"); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
}

func sameProjectRepository(a, b ProjectRepository) bool {
	return a.Project == b.Project && a.Repository == b.Repository && a.Source == b.Source && a.SharedAll == b.SharedAll &&
		slices.Equal(a.SharedWith, b.SharedWith) && a.AddedAt.Equal(b.AddedAt) && a.AddedBy == b.AddedBy
}

func testProjectMembers(t *testing.T, s Store) {
	ctx := context.Background()
	mkProject(t, s, "pay")
	mkProject(t, s, "ops")
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	g := mkGroup(t, s, "devs")
	mkRole(t, s, "qa", "read", "annotate")
	m := join(t, s, "pay", UserSubject(ann.ID), ProjectAdminRole)
	if m.ID < 1 || !m.Admin() || m.Allows() != RepositoryMaintainer.Actions() || !m.CreatedAt.Equal(us(t0)) {
		t.Errorf("member = %+v", m)
	}
	q := join(t, s, "pay", GroupSubject(g.ID), "qa")
	if q.Admin() || q.Allows() != NewRoleActions("read", "annotate") {
		t.Errorf("custom member = %+v", q)
	}
	// The same subject in another project is another membership.
	join(t, s, "ops", UserSubject(ann.ID), RepositoryReader)
	for name, bad := range map[string]ProjectMember{
		"twice":           {Project: "pay", Subject: UserSubject(ann.ID), Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"a group twice":   {Project: "pay", Subject: GroupSubject(g.ID), Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"no user":         {Project: "pay", Subject: UserSubject(999), Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"no group":        {Project: "pay", Subject: GroupSubject(999), Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"no project":      {Project: "zz", Subject: GroupSubject(g.ID), Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"no custom role":  {Project: "ops", Subject: GroupSubject(g.ID), Role: "nope", CreatedAt: t0, CreatedBy: "ada"},
		"a claim value":   {Project: "ops", Subject: ClaimSubject(testIssuer, "dev"), Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"a global role":   {Project: "ops", Subject: GroupSubject(g.ID), Role: "viewer", CreatedAt: t0, CreatedBy: "ada"},
		"user and group":  {Project: "ops", Subject: RoleSubject{UserID: ann.ID, GroupID: g.ID}, Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"nobody":          {Project: "ops", Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"},
		"without creator": {Project: "ops", Subject: GroupSubject(g.ID), Role: RepositoryReader, CreatedAt: t0},
	} {
		_, err := s.AddProjectMember(ctx, bad)
		if !errors.Is(err, ErrConflict) && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrInvalid) {
			t.Errorf("add %s: %v", name, err)
		}
	}
	if ms, err := s.ListProjectMembers(ctx, "pay"); err != nil || len(ms) != 2 || ms[0].ID != m.ID || ms[1].Actions != q.Actions {
		t.Errorf("members = %+v, %v", ms, err)
	}
	if got, err := s.GetProjectMember(ctx, q.ID); err != nil || got != q {
		t.Errorf("get = %+v, %v; want %+v", got, err, q)
	}
	got, was, err := s.SetProjectMemberRole(ctx, q.ID, ProjectAdminRole)
	if err != nil || was != "qa" || !got.Admin() || got.Actions != 0 {
		t.Errorf("set role = %+v, %q, %v", got, was, err)
	}
	if _, _, err := s.SetProjectMemberRole(ctx, q.ID, "nope"); !errors.Is(err, ErrInvalid) {
		t.Errorf("set a role that does not exist: %v", err)
	}
	if _, _, err := s.SetProjectMemberRole(ctx, q.ID, "viewer"); !errors.Is(err, ErrInvalid) {
		t.Errorf("set a global role: %v", err)
	}
	if _, _, err := s.SetProjectMemberRole(ctx, 999, RepositoryReader); !errors.Is(err, ErrNotFound) {
		t.Errorf("set the role of a missing member: %v", err)
	}
	// A custom role a member names cannot be deleted.
	if _, _, err := s.SetProjectMemberRole(ctx, q.ID, "qa"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteCustomRole(ctx, "qa"); !errors.Is(err, ErrConflict) {
		t.Errorf("delete a role a member names: %v, want ErrConflict", err)
	}
	// Deleting the group or the user removes the membership.
	if _, _, err := s.DeleteUserGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetProjectMember(ctx, q.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("the member of a deleted group: %v", err)
	}
	if _, _, err := s.DeleteUser(ctx, ann.ID, t0, AdminGuard{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetProjectMember(ctx, m.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("the member of a deleted user: %v", err)
	}
	if _, err := s.AddProjectMember(ctx, ProjectMember{Project: "pay", Subject: UserSubject(ann.ID), Role: RepositoryReader, CreatedAt: t0, CreatedBy: "ada"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("add a deleted user: %v, want ErrNotFound", err)
	}
	if gone, err := s.RemoveProjectMember(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove a missing member = %+v, %v", gone, err)
	}
}

func testProjectAccess(t *testing.T, s Store) {
	ctx := context.Background()
	mkProject(t, s, "pay")
	mkProject(t, s, "ops")
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	bea := mustUser(t, s, localUser("bea", UserRoleNone))
	cy := mustUser(t, s, localUser("cy", UserRoleNone))
	g := mkGroup(t, s, "devs")
	addMember(t, s, g.ID, bea.ID)
	mkRole(t, s, "qa", "read", "annotate")
	mkRuntimeRepo(t, s, "pay-rt", 0)
	assign(t, s, "pay", "pay-rt", RepositoryAtRuntime)
	assign(t, s, "pay", "pay-file", RepositoryInFile)
	assign(t, s, "ops", "ops-file", RepositoryInFile)
	files := []string{"pay-file", "ops-file"}

	// A member of an empty project that administers it has something; one
	// who does not, nothing yet.
	mkProject(t, s, "empty")
	e := join(t, s, "empty", UserSubject(cy.ID), RepositoryMaintainer)
	if a := projectAccessOf(t, s, cy.ID, files...); !a.Empty() || len(a.Projects) != 1 || a.Projects["empty"].Admin {
		t.Errorf("a member of an empty project = %+v", a)
	}
	if _, _, err := s.SetProjectMemberRole(ctx, e.ID, ProjectAdminRole); err != nil {
		t.Fatal(err)
	}
	if a := projectAccessOf(t, s, cy.ID, files...); a.Empty() || !a.Projects["empty"].Admin || len(a.Roles) != 0 {
		t.Errorf("the administrator of an empty project = %+v", a)
	}

	// An administrator is a maintainer of every repository of the project
	// and of none other.
	join(t, s, "pay", UserSubject(ann.ID), ProjectAdminRole)
	a := projectAccessOf(t, s, ann.ID, files...)
	if len(a.Roles) != 2 || a.Roles["pay-rt"] != RepositoryMaintainer || a.Roles["pay-file"] != RepositoryMaintainer || len(a.Grants) != 0 {
		t.Errorf("an administrator's roles = %+v", a)
	}
	if p := a.Projects["pay"]; !p.Admin || !slices.Equal(p.Repositories, []string{"pay-file", "pay-rt"}) || len(a.Projects) != 1 {
		t.Errorf("an administrator's projects = %+v", a.Projects)
	}
	// A file repository whose name left the file does not count, and one
	// declared at runtime does not while the file declares its name.
	a = projectAccessOf(t, s, ann.ID, "pay-rt")
	if len(a.Roles) != 0 || len(a.Projects["pay"].Repositories) != 0 || !a.Projects["pay"].Admin {
		t.Errorf("with another file = %+v", a)
	}

	// A group's membership with a custom role is a grant on each
	// repository, and adds to a binding of the member's own.
	join(t, s, "pay", GroupSubject(g.ID), "qa")
	bind(t, s, UserSubject(bea.ID), RepositoryInFile, "pay-file", RepositoryPublisher)
	a = projectAccessOf(t, s, bea.ID, files...)
	if a.Roles["pay-file"] != RepositoryPublisher || len(a.Roles) != 1 || len(a.Grants) != 2 ||
		a.Actions("pay-rt") != NewRoleActions("read", "annotate") || a.Actions("ops-file") != 0 || a.Projects["pay"].Admin {
		t.Errorf("a group member's access = %+v", a)
	}
	// The role's actions as they are now.
	if _, _, err := s.UpdateCustomRole(ctx, "qa", "", NewRoleActions("read", "annotate", "audit"), t0); err != nil {
		t.Fatal(err)
	}
	if a := projectAccessOf(t, s, bea.ID, files...); !a.Actions("pay-rt").Has(RoleAudit) {
		t.Errorf("after the role changed = %+v", a)
	}
	// Two memberships of one project: the higher role, and its
	// administrator if either is.
	join(t, s, "pay", UserSubject(bea.ID), RepositoryMaintainer)
	if a := projectAccessOf(t, s, bea.ID, files...); a.Roles["pay-rt"] != RepositoryMaintainer || a.Projects["pay"].Admin {
		t.Errorf("two memberships = %+v", a)
	}

	// Without the memberships there is what the bindings give.
	_, b, err := s.GetUserRoles(ctx, bea.ID)
	if err != nil {
		t.Fatal(err)
	}
	own := b.WithoutProjects().Access(fileNames(files...))
	if len(own.Roles) != 1 || own.Roles["pay-file"] != RepositoryPublisher || len(own.Grants) != 0 || own.Projects != nil {
		t.Errorf("without projects = %+v", own)
	}
	if b.Equal(b.WithoutProjects()) || !b.Equal(b) || b.Empty() {
		t.Error("Equal does not see the memberships")
	}

	// A repository taken out of the project is out of its members' reach
	// at the next read, and a new one in it.
	if _, err := s.RemoveProjectRepository(ctx, "pay-rt"); err != nil {
		t.Fatal(err)
	}
	assign(t, s, "pay", "late", RepositoryInFile)
	a = projectAccessOf(t, s, ann.ID, "pay-file", "late")
	if a.Roles["pay-rt"] != "" || a.Roles["late"] != RepositoryMaintainer {
		t.Errorf("after the repositories changed = %+v", a)
	}
	// What a personal token's owner is read as agrees.
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "t", SHA256: hashOf("t"), Repositories: []string{"late"}, Scopes: []string{"read"},
		CreatedAt: t0, CreatedBy: "ann", OwnerUserID: ann.ID}); err != nil {
		t.Fatal(err)
	}
	owners, err := s.ListRobotTokenOwners(ctx)
	_, want, _ := s.GetUserRoles(ctx, ann.ID)
	if err != nil || len(owners) != 1 || !owners[0].Bound.Equal(want) || owners[0].Bound.Empty() {
		t.Errorf("owners = %+v, %v", owners, err)
	}
}

func testProjectSharing(t *testing.T, s Store) {
	ctx := context.Background()
	for _, k := range []string{"pay", "ops", "web"} {
		mkProject(t, s, k)
	}
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	bea := mustUser(t, s, localUser("bea", UserRoleNone))
	out := mustUser(t, s, localUser("out", UserRoleNone))
	join(t, s, "ops", UserSubject(ann.ID), ProjectAdminRole)
	join(t, s, "web", UserSubject(bea.ID), RepositoryPublisher)
	assign(t, s, "pay", "pay-lib", RepositoryInFile)
	assign(t, s, "pay", "pay-own", RepositoryInFile)
	assign(t, s, "ops", "ops-own", RepositoryInFile)
	files := []string{"pay-lib", "pay-own", "ops-own"}
	bind(t, s, UserSubject(out.ID), RepositoryInFile, "ops-own", RepositoryReader)

	r, err := s.ShareProjectRepository(ctx, "pay-lib", false, []string{"ops"})
	if err != nil || r.SharedAll || !slices.Equal(r.SharedWith, []string{"ops"}) || !r.SharedTo("ops") || r.SharedTo("web") || r.SharedTo("pay") {
		t.Fatalf("share = %+v, %v", r, err)
	}
	// Shared is read, and nothing else; the other project's own stay
	// unreadable; and its administrator administers none of it.
	a := projectAccessOf(t, s, ann.ID, files...)
	if a.Roles["pay-lib"] != RepositoryReader || a.Roles["pay-own"] != "" || a.Roles["ops-own"] != RepositoryMaintainer {
		t.Errorf("shared with ops: %+v", a)
	}
	if p := a.Projects["ops"]; !slices.Equal(p.Shared, []string{"pay-lib"}) || !slices.Equal(p.Repositories, []string{"ops-own"}) || len(a.Projects) != 1 {
		t.Errorf("projects = %+v", a.Projects)
	}
	if a := projectAccessOf(t, s, bea.ID, files...); len(a.Roles) != 0 {
		t.Errorf("not shared with web: %+v", a)
	}
	// With all: every member of some project, and nobody who is in none.
	if _, err := s.ShareProjectRepository(ctx, "pay-lib", true, nil); err != nil {
		t.Fatal(err)
	}
	if a := projectAccessOf(t, s, bea.ID, files...); a.Roles["pay-lib"] != RepositoryReader || len(a.Roles) != 1 {
		t.Errorf("shared with all: %+v", a)
	}
	if a := projectAccessOf(t, s, out.ID, files...); len(a.Roles) != 1 || a.Roles["ops-own"] != RepositoryReader {
		t.Errorf("someone in no project reads what is shared with all: %+v", a)
	}
	for name, with := range map[string][]string{
		"its own project": {"pay"}, "unsorted": {"web", "ops"}, "twice": {"ops", "ops"}, "no key": {"OPS"},
	} {
		if _, err := s.ShareProjectRepository(ctx, "pay-lib", false, with); !errors.Is(err, ErrInvalid) {
			t.Errorf("share with %s: %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.ShareProjectRepository(ctx, "pay-lib", false, []string{"zz"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("share with a project that does not exist: %v", err)
	}
	if _, err := s.ShareProjectRepository(ctx, "nope", true, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("share a repository in no project: %v", err)
	}
	// The failed calls changed nothing.
	if r, err := s.GetProjectRepository(ctx, "pay-lib"); err != nil || !r.SharedAll || len(r.SharedWith) != 0 {
		t.Errorf("after refused shares = %+v, %v", r, err)
	}
	if _, err := s.ShareProjectRepository(ctx, "pay-lib", false, nil); err != nil {
		t.Fatal(err)
	}
	if a := projectAccessOf(t, s, ann.ID, files...); a.Roles["pay-lib"] != "" {
		t.Errorf("after the share ended: %+v", a)
	}
}

func testProjectSignIn(t *testing.T, s Store) {
	ctx := context.Background()
	mkProject(t, s, "pay")
	assign(t, s, "pay", "pay-npm", RepositoryInFile)
	devs := mkGroup(t, s, "devs", GroupMapping{testIssuer, "dev"})
	join(t, s, "pay", GroupSubject(devs.ID), RepositoryPublisher)
	check := func(subject string, values []string, want RepositoryRole) {
		t.Helper()
		got, err := s.SignInRoles(ctx, testIssuer, subject, values)
		if err != nil {
			t.Fatal(err)
		}
		a := got.Bound.Access(fileNames("pay-npm"))
		if a.Roles["pay-npm"] != want || (want != "") != (len(a.Projects) == 1) {
			t.Errorf("%s with %q = %+v, want %q", subject, values, a, want)
		}
	}
	check("new", []string{"other"}, "")
	// A group an identity provider's value maps to is a member through it.
	check("new", []string{"dev"}, RepositoryPublisher)
	bob, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "bob", Role: UserRoleNone}, t0)
	if err != nil {
		t.Fatal(err)
	}
	check("bob", nil, "")
	join(t, s, "pay", UserSubject(bob.ID), ProjectAdminRole)
	check("bob", nil, RepositoryMaintainer)
	// And at every request after it, while the value is of the last
	// sign-in.
	eve, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "eve", Role: UserRoleNone, ClaimValues: []string{"dev"}}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if a := projectAccessOf(t, s, eve.ID, "pay-npm"); a.Roles["pay-npm"] != RepositoryPublisher {
		t.Errorf("a mapped member's access = %+v", a)
	}
	if _, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "eve", Role: UserRoleNone}, t0.Add(time1h)); err != nil {
		t.Fatal(err)
	}
	if a := projectAccessOf(t, s, eve.ID, "pay-npm"); len(a.Roles) != 0 || len(a.Projects) != 0 {
		t.Errorf("after a sign-in without the value = %+v", a)
	}
}

func testProjectTokens(t *testing.T, s Store) {
	ctx := context.Background()
	mkProject(t, s, "pay")
	tok := RobotToken{Name: "pay-ci", SHA256: hashOf("pay-ci"), Repositories: []string{"pay-npm"}, Scopes: []string{"read"},
		CreatedAt: t0, CreatedBy: "ann", Project: "pay"}
	got, err := s.CreateRobotToken(ctx, tok)
	if err != nil || got.Project != "pay" {
		t.Fatalf("create = %+v, %v", got, err)
	}
	other := tok
	other.Name, other.SHA256, other.Project = "zz-ci", hashOf("zz-ci"), "zz"
	if _, err := s.CreateRobotToken(ctx, other); !errors.Is(err, ErrNotFound) {
		t.Errorf("a token of a project that does not exist: %v, want ErrNotFound", err)
	}
	ann := mustUser(t, s, localUser("ann", UserRoleNone))
	owned := tok
	owned.Name, owned.SHA256, owned.OwnerUserID = "mine", hashOf("mine"), ann.ID
	if _, err := s.CreateRobotToken(ctx, owned); !errors.Is(err, ErrInvalid) {
		t.Errorf("a project's token with an owner: %v, want ErrInvalid", err)
	}
	plain := tok
	plain.Name, plain.SHA256, plain.Project = "plain", hashOf("plain"), ""
	if _, err := s.CreateRobotToken(ctx, plain); err != nil {
		t.Fatal(err)
	}
	if read, err := s.GetRobotToken(ctx, "pay-ci"); err != nil || read.Project != "pay" {
		t.Errorf("get = %+v, %v", read, err)
	}
	_, before, err := s.ListRobotTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Deleting the project revokes its tokens and no other.
	at := t0.Add(time1h)
	if _, err := s.DeleteProject(ctx, "pay", at); err != nil {
		t.Fatal(err)
	}
	list, gen, err := s.ListRobotTokens(ctx)
	if err != nil || gen <= before {
		t.Fatalf("generation %d after %d, %v", gen, before, err)
	}
	for _, x := range list {
		if want := x.Name == "pay-ci"; x.RevokedAt.IsZero() == want || want && !x.RevokedAt.Equal(us(at)) {
			t.Errorf("%s revoked at %v", x.Name, x.RevokedAt)
		}
	}
}

func testProjectValidation(t *testing.T, s Store) {
	ctx := context.Background()
	for _, key := range []string{"", "a", "A1", "1a", "a-b", "a_b", "abcdefghijklmnopq", "pay\x00", "päy"} {
		if ValidProjectKey(key) {
			t.Errorf("%q is a valid key", key)
		}
		if _, err := s.CreateProject(ctx, Project{Key: key, Name: "x", CreatedAt: t0, CreatedBy: "ada"}); !errors.Is(err, ErrInvalid) {
			t.Errorf("create %q: %v, want ErrInvalid", key, err)
		}
	}
	for _, key := range []string{"ab", "a1", "abcdefghijklmnop"} {
		if !ValidProjectKey(key) {
			t.Errorf("%q is no valid key", key)
		}
	}
	for name, p := range map[string]Project{
		"no name":          {Key: "ok"},
		"a padded name":    {Key: "ok", Name: " x"},
		"a negative quota": {Key: "ok", Name: "x", QuotaBytes: -1},
		"a negative limit": {Key: "ok", Name: "x", MaxRepositories: -1},
		"a NUL":            {Key: "ok", Name: "x", Description: "a\x00"},
	} {
		p.CreatedAt, p.CreatedBy = t0, "ada"
		if _, err := s.CreateProject(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("create with %s: %v, want ErrInvalid", name, err)
		}
	}
	mkProject(t, s, "ok")
	for name, r := range map[string]ProjectRepository{
		"no repository": {Project: "ok", Source: RepositoryInFile, AddedAt: t0, AddedBy: "ada"},
		"patterns":      {Project: "ok", Repository: "x", Source: RepositoryPatterns, AddedAt: t0, AddedBy: "ada"},
		"nobody":        {Project: "ok", Repository: "x", Source: RepositoryInFile, AddedAt: t0},
		"its own share": {Project: "ok", Repository: "x", Source: RepositoryInFile, AddedAt: t0, AddedBy: "ada", SharedWith: []string{"ok"}},
	} {
		if _, err := s.AddProjectRepository(ctx, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("add with %s: %v, want ErrInvalid", name, err)
		}
	}
}

func TestProjectsPostgres(t *testing.T) {
	testDSN(t)
	for name, fn := range ProjectConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}
