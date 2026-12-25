package meta

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

// LogLevelConformance exposes the runtime log level tests the way
// HeldNameConformance does.
var LogLevelConformance = map[string]func(t *testing.T, s RuntimeLogLevels){
	"SetAndGet":  testLogLevelSetAndGet,
	"Validation": testLogLevelValidation,
}

// TestPostgresLogLevel runs the suite against Postgres.
func TestPostgresLogLevel(t *testing.T) {
	testDSN(t)
	for name, fn := range LogLevelConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

func testLogLevelSetAndGet(t *testing.T, s RuntimeLogLevels) {
	ctx := context.Background()
	got, err := s.GetRuntimeLogLevel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != 0 || got.Level != "" || len(got.Components) != 0 || !got.ExpiresAt.IsZero() {
		t.Fatalf("before any write: %+v", got)
	}
	at := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	want := RuntimeLogLevel{Level: "debug", Components: map[string]string{"oidc": "debug", "blob move": "error"},
		ExpiresAt: at.Add(time.Hour), UpdatedBy: "alice", UpdatedAt: at}
	set, err := s.SetRuntimeLogLevel(ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	if set.Generation != 1 {
		t.Fatalf("generation = %d, want 1", set.Generation)
	}
	got, err = s.GetRuntimeLogLevel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Level != "debug" || !maps.Equal(got.Components, want.Components) || !got.ExpiresAt.Equal(want.ExpiresAt) ||
		got.UpdatedBy != "alice" || !got.UpdatedAt.Equal(at) || got.Generation != 1 {
		t.Fatalf("read back %+v", got)
	}
	// A reset is a write of nothing: the generation moves so that every
	// replica sees it.
	set, err = s.SetRuntimeLogLevel(ctx, RuntimeLogLevel{UpdatedBy: "bob", UpdatedAt: at.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if set.Generation != 2 || set.Level != "" || len(set.Components) != 0 || !set.ExpiresAt.IsZero() {
		t.Fatalf("after reset: %+v", set)
	}
}

func testLogLevelValidation(t *testing.T, s RuntimeLogLevels) {
	at := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	many := map[string]string{}
	for i := range MaxLogLevelComponents + 1 {
		many["c"+string(rune('a'+i))] = "debug"
	}
	for name, l := range map[string]RuntimeLogLevel{
		"no actor":          {Level: "debug", UpdatedAt: at},
		"no time":           {Level: "debug", UpdatedBy: "a"},
		"unknown level":     {Level: "trace", UpdatedBy: "a", UpdatedAt: at},
		"upper case level":  {Level: "DEBUG", UpdatedBy: "a", UpdatedAt: at},
		"component level":   {Components: map[string]string{"oidc": "loud"}, UpdatedBy: "a", UpdatedAt: at},
		"component name":    {Components: map[string]string{"OIDC": "debug"}, UpdatedBy: "a", UpdatedAt: at},
		"component colon":   {Components: map[string]string{"a:b": "debug"}, UpdatedBy: "a", UpdatedAt: at},
		"component empty":   {Components: map[string]string{"": "debug"}, UpdatedBy: "a", UpdatedAt: at},
		"component long":    {Components: map[string]string{strings.Repeat("a", MaxLogLevelComponent+1): "debug"}, UpdatedBy: "a", UpdatedAt: at},
		"too many":          {Components: many, UpdatedBy: "a", UpdatedAt: at},
		"expires in past":   {Level: "debug", ExpiresAt: at.Add(-time.Second), UpdatedBy: "a", UpdatedAt: at},
		"expires at once":   {Level: "debug", ExpiresAt: at, UpdatedBy: "a", UpdatedAt: at},
		"actor with a NUL":  {Level: "debug", UpdatedBy: "a\x00b", UpdatedAt: at},
		"actor not utf-8":   {Level: "debug", UpdatedBy: "a\xffb", UpdatedAt: at},
		"trailing space":    {Components: map[string]string{"oidc ": "debug"}, UpdatedBy: "a", UpdatedAt: at},
		"leading separator": {Components: map[string]string{"-oidc": "debug"}, UpdatedBy: "a", UpdatedAt: at},
	} {
		if _, err := s.SetRuntimeLogLevel(context.Background(), l); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	got, err := s.GetRuntimeLogLevel(context.Background())
	if err != nil || got.Generation != 0 {
		t.Fatalf("a refused write moved the generation: %+v, %v", got, err)
	}
}
