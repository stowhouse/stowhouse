package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ChangeEntry is one entry of the global changes log: a change of a
// runtime repository or rule, without its specification.
type ChangeEntry struct {
	// Kind is meta.ChangeKindRepository or meta.ChangeKindRule; a change
	// is identified by its Kind and ID together.
	Kind         string
	ID           int64
	Name         string
	Action       string
	RestoredFrom int64
	Actor        string
	Time         time.Time
}

// Cursor returns the position after e, from which Changes continues with
// the next (older) page.
func (e ChangeEntry) Cursor() meta.RuntimeChangeCursor {
	return meta.RuntimeChangeCursor{Time: e.Time, Kind: e.Kind, ID: e.ID}
}

// ChangeDetail is one change of a runtime repository or rule with what it
// changed.
type ChangeDetail struct {
	ChangeEntry
	// Spec is the stored specification of the change (for a delete, the
	// removed one) as JSON, indented by two spaces with sorted keys.
	Spec string
	// Repository (for kind repository) or Rule (for kind rule) is Spec
	// decoded; nil when it does not decode, with Problem saying why.
	Repository *config.Repository
	Rule       *config.Rule
	Problem    string
	// PreviousID is the ID of the object's change before this one, zero
	// when this is its first.
	PreviousID int64
	// Previous is the object as it was before the change, formatted as
	// Spec is: the previous change's specification, or "" when the object
	// did not exist (no previous change, or a delete).
	Previous string
	// Diff turns Previous into the object after the change: Spec, or ""
	// for a delete.
	Diff []DiffLine
}

// Changes returns a page of the global changes log of both kinds (or of
// kind, when not empty), newest first, continuing after before (the zero
// cursor starts at the newest change). A limit that is not positive means
// meta.DefaultChangeLimit. An unknown kind is a validation error on
// "kind".
func (s *Service) Changes(ctx context.Context, kind string, before meta.RuntimeChangeCursor, limit int) ([]ChangeEntry, error) {
	if err := checkKind(kind, true); err != nil {
		return nil, err
	}
	out := []ChangeEntry{}
	if !s.Enabled() {
		return out, nil
	}
	changes, err := s.store.ListRuntimeChanges(ctx, meta.RuntimeChangeFilter{Kind: kind, Before: before, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("admin: list changes: %w", err)
	}
	for _, c := range changes {
		out = append(out, entry(c))
	}
	return out, nil
}

// ChangeDetail returns the change id of the runtime object of kind named
// name. A change of another object, or an unknown id, is not found
// (ErrNotFound or ErrRuleNotFound); an unknown kind is a validation error
// on "kind".
func (s *Service) ChangeDetail(ctx context.Context, kind, name string, id int64) (ChangeDetail, error) {
	c, prev, err := s.change(ctx, kind, name, id)
	if err != nil {
		return ChangeDetail{}, err
	}
	d := ChangeDetail{ChangeEntry: entry(c), Spec: prettyJSON(c.Spec), PreviousID: prev.ID}
	if prev.ID != 0 && prev.Action != meta.ChangeDelete {
		d.Previous = prettyJSON(prev.Spec)
	}
	after := d.Spec
	if c.Action == meta.ChangeDelete {
		after = ""
	}
	d.Diff = diffLines(d.Previous, after)
	switch kind {
	case meta.ChangeKindRepository:
		if r, err := config.ParseRepositoryJSON(c.Spec); err != nil {
			d.Problem = err.Error()
		} else {
			d.Repository = &r
		}
	case meta.ChangeKindRule:
		if r, err := config.ParseRuleJSON(c.Spec); err != nil {
			d.Problem = err.Error()
		} else {
			d.Rule = &r
		}
	}
	return d, nil
}

// RestoreRepository writes the specification of change changeID of the
// runtime repository name back, through the same validation as any write
// (against today's file and rules). When the repository exists it is an
// update, which needs its current version; when it does not (it was
// deleted) it is a create, and version must be zero. Restoring a delete
// restores the specification it removed. The history records the write as
// meta.ChangeRestore. created reports whether the repository was created.
func (s *Service) RestoreRepository(ctx context.Context, actor, name string, changeID, version int64) (r Repository, created bool, err error) {
	if err := s.writable(actor); err != nil {
		return Repository{}, false, err
	}
	if _, ok := s.cfg.Repository(name); ok {
		return Repository{}, false, fmt.Errorf("admin: restore %q: %w", name, ErrReadOnly)
	}
	if err := s.checkNotReplicated(ctx, "restore", name); err != nil {
		return Repository{}, false, err
	}
	c, _, err := s.change(ctx, meta.ChangeKindRepository, name, changeID)
	if err != nil {
		return Repository{}, false, err
	}
	spec, err := config.ParseRepositoryJSON(c.Spec)
	if err != nil {
		return Repository{}, false, err
	}
	_, err = s.store.GetRuntimeRepository(ctx, name)
	exists := err == nil
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return Repository{}, false, storeError(err, "restore", name)
	}
	if err := restoreVersion(exists, version); err != nil {
		return Repository{}, false, fmt.Errorf("admin: restore %q: %w: %w", name, ErrConflict, err)
	}
	if !exists {
		if spec.Name == "" {
			spec.Name = name
		} else if spec.Name != name {
			return Repository{}, false, &config.FieldError{Path: "name", Msg: fmt.Sprintf("change %d is stored for %q but names %q", changeID, name, spec.Name)}
		}
		r, err := s.create(ctx, actor, spec, origin{restoredFrom: c.ID})
		return r, err == nil, err
	}
	r, err = s.update(ctx, actor, name, version, spec, origin{restoredFrom: c.ID})
	if errors.Is(err, ErrNotFound) {
		// Deleted since it was read: the version the caller holds is stale.
		err = fmt.Errorf("admin: restore %q: %w", name, ErrConflict)
	}
	return r, false, err
}

// RestoreRule is RestoreRepository for a runtime rule.
func (s *Service) RestoreRule(ctx context.Context, actor, name string, changeID, version int64) (r Rule, created bool, err error) {
	if err := s.writable(actor); err != nil {
		return Rule{}, false, err
	}
	if _, ok := s.cfg.Rule(name); ok {
		return Rule{}, false, fmt.Errorf("admin: restore rule %q: %w", name, ErrRuleReadOnly)
	}
	if err := s.checkRuleNotReplicated(ctx, "restore", name); err != nil {
		return Rule{}, false, err
	}
	c, _, err := s.change(ctx, meta.ChangeKindRule, name, changeID)
	if err != nil {
		return Rule{}, false, err
	}
	spec, err := config.ParseRuleJSON(c.Spec)
	if err != nil {
		return Rule{}, false, err
	}
	_, err = s.store.GetRuntimeRule(ctx, name)
	exists := err == nil
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return Rule{}, false, ruleStoreError(err, "restore", name)
	}
	if err := restoreVersion(exists, version); err != nil {
		return Rule{}, false, fmt.Errorf("admin: restore rule %q: %w: %w", name, ErrRuleConflict, err)
	}
	if !exists {
		if spec.Name == "" {
			spec.Name = name
		} else if spec.Name != name {
			return Rule{}, false, &config.FieldError{Path: "name", Msg: fmt.Sprintf("change %d is stored for %q but names %q", changeID, name, spec.Name)}
		}
		r, err := s.createRule(ctx, actor, spec, origin{restoredFrom: c.ID})
		return r, err == nil, err
	}
	r, err = s.updateRule(ctx, actor, name, version, spec, origin{restoredFrom: c.ID})
	if errors.Is(err, ErrRuleNotFound) {
		err = fmt.Errorf("admin: restore rule %q: %w", name, ErrRuleConflict)
	}
	return r, false, err
}

// restoreVersion checks the version a restore was given against whether
// its object exists: an update needs the current version, a create none.
func restoreVersion(exists bool, version int64) error {
	switch {
	case exists && version < 1:
		return ErrVersionRequired
	case !exists && version != 0:
		return errors.New("it was deleted since that version was read")
	}
	return nil
}

// change reads change id of kind and checks it is a change of name, with
// the change before it of the same object.
func (s *Service) change(ctx context.Context, kind, name string, id int64) (change, previous meta.RuntimeChange, err error) {
	if err := checkKind(kind, false); err != nil {
		return change, previous, err
	}
	notFound := ErrNotFound
	if kind == meta.ChangeKindRule {
		notFound = ErrRuleNotFound
	}
	if !s.Enabled() || id < 1 {
		return change, previous, fmt.Errorf("admin: %s %q change %d: %w", kind, name, id, notFound)
	}
	change, previous, err = s.store.GetRuntimeChange(ctx, kind, id)
	switch {
	case errors.Is(err, meta.ErrNotFound) || (err == nil && change.Name != name):
		return meta.RuntimeChange{}, meta.RuntimeChange{}, fmt.Errorf("admin: %s %q change %d: %w", kind, name, id, notFound)
	case err != nil:
		return meta.RuntimeChange{}, meta.RuntimeChange{}, fmt.Errorf("admin: %s %q change %d: %w", kind, name, id, err)
	}
	return change, previous, nil
}

// checkKind returns a validation error on "kind" unless kind is a change
// kind, or empty when empty is allowed.
func checkKind(kind string, emptyOK bool) error {
	switch {
	case kind == meta.ChangeKindRepository, kind == meta.ChangeKindRule, kind == "" && emptyOK:
		return nil
	}
	return &config.FieldError{Path: "kind", Msg: fmt.Sprintf("must be %s or %s, got %q", meta.ChangeKindRepository, meta.ChangeKindRule, kind)}
}

func entry(c meta.RuntimeChange) ChangeEntry {
	return ChangeEntry{Kind: c.Kind, ID: c.ID, Name: c.Name, Action: c.Action, RestoredFrom: c.RestoredFrom, Actor: c.Actor, Time: c.Time}
}

// prettyJSON formats a stored JSON specification with two-space indents
// and sorted keys, so two versions diff line by line. Numbers keep their
// text. A specification that does not decode is returned as stored.
func prettyJSON(b []byte) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return string(b)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return string(b)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}
