package ui

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestTokenFormErrorMapping spreads each kind of create error over the
// token form, including kinds the service does not return today: a
// problem without a field, and a field the form does not show.
func TestTokenFormErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		fields  map[string]string
		general []string
	}{
		{"indexed fields", errors.Join(&config.FieldError{Path: "scopes[1]", Msg: "a"}, &config.FieldError{Path: "scopes[2]", Msg: "b"},
			&config.FieldError{Path: "expires_at", Msg: "c"}), map[string]string{"scopes": "a; b", "expires": "c"}, nil},
		{"field the form lacks", fmt.Errorf("x: %w", &config.FieldError{Path: "sha256", Msg: "bad"}),
			map[string]string{}, []string{"sha256: bad"}},
		{"taken name", fmt.Errorf("x: %w", admin.ErrTokenConflict), map[string]string{"name": admin.ErrTokenConflict.Error()}, nil},
		{"no field", admin.ErrDisabled, map[string]string{}, []string{admin.ErrDisabled.Error()}},
	} {
		fields, general := tokenFormErrors(tc.err)
		if fmt.Sprint(fields) != fmt.Sprint(tc.fields) || fmt.Sprint(general) != fmt.Sprint(tc.general) {
			t.Errorf("%s: fields %v general %v, want %v %v", tc.name, fields, general, tc.fields, tc.general)
		}
	}
}

// TestTokenFormGrants: repositories with the same scopes share a grant.
func TestTokenFormGrants(t *testing.T) {
	f := tokenForm{Grants: []string{"npm:read", "npm:write", "junk", "pypi:read", "files:read", "files:write", "npm:read"}}
	want := []meta.RobotGrant{{Repositories: []string{"npm", "files"}, Scopes: []string{"read", "write"}},
		{Repositories: []string{"pypi"}, Scopes: []string{"read"}}}
	if got := f.grants(); !reflect.DeepEqual(got, want) {
		t.Errorf("grants = %+v, want %+v", got, want)
	}
	if got := (tokenForm{}).grants(); got == nil || len(got) != 0 {
		t.Errorf("no box = %#v, want an empty list, which the service refuses", got)
	}
}
