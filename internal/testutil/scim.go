package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// scimUsers is the in-memory meta.SCIM of Store: the provisioned
// attributes by user ID. It is guarded by users.mu, as the users and the
// groups are.
type scimUsers map[int64]meta.SCIMUser

// provisioned returns the provisioned user id of issuer, if a client sees
// one. Call with users.mu held.
func (x *users) provisioned(issuer string, id int64) (meta.ProvisionedUser, bool) {
	rec, ok := x.scim[id]
	u := x.get(id)
	if !ok || u == nil || rec.Issuer != issuer || u.Deleted() {
		return meta.ProvisionedUser{}, false
	}
	return meta.ProvisionedUser{User: *u, SCIM: rec}, true
}

// scimTaken reports whether another provisioned user of rec's issuer than
// rec's has its user name or external ID. Call with users.mu held.
func (x *users) scimTaken(rec meta.SCIMUser) bool {
	for id, o := range x.scim {
		if id != rec.UserID && o.Issuer == rec.Issuer &&
			(asciiLower(o.UserName) == asciiLower(rec.UserName) || rec.ExternalID != "" && o.ExternalID == rec.ExternalID) {
			return true
		}
	}
	return false
}

// ProvisionSCIMUser implements meta.SCIM.
func (s *Store) ProvisionSCIMUser(_ context.Context, p meta.SCIMProvision) (meta.ProvisionedUser, bool, error) {
	if err := p.Validate(); err != nil {
		return meta.ProvisionedUser{}, false, err
	}
	x := &s.users
	x.mu.Lock()
	defer x.mu.Unlock()
	var u *meta.User
	for i := range x.byID {
		if o := &x.byID[i]; o.Kind == meta.UserSSO && o.Issuer == p.Issuer && o.Subject == p.Subject {
			u = o
		}
	}
	rec := meta.SCIMUser{Issuer: p.Issuer, UserName: p.UserName, ExternalID: p.ExternalID, GivenName: p.GivenName, FamilyName: p.FamilyName,
		CreatedAt: dbTime(p.At), UpdatedAt: dbTime(p.At)}
	if u != nil {
		rec.UserID = u.ID
	}
	switch {
	case u != nil && u.ProvisionedBy != "":
		return meta.ProvisionedUser{}, false, fmt.Errorf("provision user %q: provisioned already: %w", p.UserName, meta.ErrConflict)
	case x.scimTaken(rec):
		return meta.ProvisionedUser{}, false, fmt.Errorf("provision user %q: the user name or the external ID is another user's: %w", p.UserName, meta.ErrConflict)
	}
	adopted := u != nil
	if u == nil {
		x.byID = append(x.byID, meta.User{ID: int64(len(x.byID)) + 1, Kind: meta.UserSSO, Issuer: p.Issuer, Subject: p.Subject,
			Role: meta.UserRoleNone, CreatedAt: dbTime(p.At)})
		u = &x.byID[len(x.byID)-1]
		rec.UserID = u.ID
	}
	// Deleted no longer; still disabled, as the delete left them.
	u.ProvisionedBy, u.DisplayName, u.Email, u.DeletedAt = p.Client, p.DisplayName, p.Email, time.Time{}
	if x.scim == nil {
		x.scim = scimUsers{}
	}
	x.scim[u.ID] = rec
	return meta.ProvisionedUser{User: *u, SCIM: rec}, adopted, nil
}

// GetSCIMUser implements meta.SCIM.
func (s *Store) GetSCIMUser(_ context.Context, issuer string, id int64) (meta.ProvisionedUser, error) {
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	if p, ok := s.users.provisioned(issuer, id); ok {
		return p, nil
	}
	return meta.ProvisionedUser{}, notFound("provisioned user %d", id)
}

// page returns list[offset:offset+limit], within its bounds and never nil.
func page[T any](list []T, offset, limit int) []T {
	offset = min(offset, len(list))
	return append([]T{}, list[offset:min(len(list), offset+limit)]...)
}

// ListSCIMUsers implements meta.SCIM.
func (s *Store) ListSCIMUsers(_ context.Context, f meta.SCIMUserFilter) ([]meta.ProvisionedUser, int, error) {
	if err := f.Validate(); err != nil {
		return nil, 0, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	var all []meta.ProvisionedUser
	for id := range s.users.scim {
		p, ok := s.users.provisioned(f.Issuer, id)
		if ok && (f.UserName == "" || asciiLower(p.SCIM.UserName) == asciiLower(f.UserName)) && (f.ExternalID == "" || p.SCIM.ExternalID == f.ExternalID) {
			all = append(all, p)
		}
	}
	slices.SortFunc(all, func(a, b meta.ProvisionedUser) int { return cmp.Compare(a.User.ID, b.User.ID) })
	return page(all, f.Offset, f.Limit), len(all), nil
}

// UpdateSCIMUser implements meta.SCIM.
func (s *Store) UpdateSCIMUser(_ context.Context, up meta.SCIMUserUpdate) (meta.ProvisionedUser, error) {
	if err := up.Validate(); err != nil {
		return meta.ProvisionedUser{}, err
	}
	x := &s.users
	x.mu.Lock()
	defer x.mu.Unlock()
	p, ok := x.provisioned(up.Issuer, up.UserID)
	if !ok {
		return meta.ProvisionedUser{}, notFound("provisioned user %d", up.UserID)
	}
	rec := p.SCIM
	rec.UserName, rec.ExternalID, rec.GivenName, rec.FamilyName, rec.UpdatedAt = up.UserName, up.ExternalID, up.GivenName, up.FamilyName, dbTime(up.At)
	if x.scimTaken(rec) {
		return meta.ProvisionedUser{}, fmt.Errorf("update provisioned user %d: the user name or the external ID is another user's: %w", up.UserID, meta.ErrConflict)
	}
	u := x.get(up.UserID)
	u.DisplayName, u.Email = up.DisplayName, up.Email
	x.scim[up.UserID] = rec
	return meta.ProvisionedUser{User: *u, SCIM: rec}, nil
}

// ListSCIMGroups implements meta.SCIM.
func (s *Store) ListSCIMGroups(_ context.Context, f meta.SCIMGroupFilter) ([]meta.UserGroup, int, error) {
	if err := f.Validate(); err != nil {
		return nil, 0, err
	}
	s.users.mu.Lock()
	defer s.users.mu.Unlock()
	var all []meta.UserGroup
	for _, g := range s.users.groups.list { // By ID.
		_, member := g.members[f.MemberUserID]
		if g.ManagedBy == f.ManagedBy && (f.Name == "" || g.Name == f.Name) && (f.ExternalID == "" || g.ExternalID == f.ExternalID) &&
			(f.MemberUserID == 0 || member) {
			all = append(all, g.read())
		}
	}
	return page(all, f.Offset, f.Limit), len(all), nil
}

// ChangeSCIMGroupMembers implements meta.SCIM.
func (s *Store) ChangeSCIMGroupMembers(_ context.Context, c meta.SCIMMemberChange) (added, removed []int64, err error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	x := &s.users
	x.mu.Lock()
	defer x.mu.Unlock()
	g := x.groups.get(c.GroupID)
	if g == nil || g.ManagedBy != c.ManagedBy {
		return nil, nil, notFound("user group %d", c.GroupID)
	}
	add := slices.Clone(c.Add)
	slices.Sort(add)
	add = slices.Compact(add)
	for _, id := range add {
		if _, ok := x.provisioned(c.Issuer, id); !ok {
			return nil, nil, &meta.SCIMMemberError{UserID: id}
		}
	}
	added, removed = []int64{}, []int64{}
	for id := range g.members {
		if _, stays := slices.BinarySearch(add, id); !stays && (c.Replace || slices.Contains(c.Remove, id)) {
			removed = append(removed, id)
		}
	}
	for _, id := range removed {
		delete(g.members, id)
	}
	for _, id := range add {
		if _, ok := g.members[id]; !ok {
			g.members[id] = meta.GroupMember{GroupID: c.GroupID, UserID: id, AddedAt: dbTime(c.At), AddedBy: c.By}
			added = append(added, id)
		}
	}
	slices.Sort(removed)
	return added, removed, nil
}
