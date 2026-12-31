package admin

import (
	"context"
	"fmt"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// BenchmarkList lists 200 runtime repositories, 20 of them groups. Every
// page and search of the API and the UI that covers more than one
// repository starts with it, and it decodes and validates each of them.
func BenchmarkList(b *testing.B) {
	s, _, _ := newService(b, "")
	ctx := context.Background()
	for i := range 180 {
		if _, err := s.Create(ctx, "alice", npmRepo(fmt.Sprintf("npm-%03d", i), "https://registry.example.com")); err != nil {
			b.Fatal(err)
		}
	}
	for i := range 20 {
		g := config.Repository{Name: fmt.Sprintf("group-%02d", i), Format: config.FormatNPM, Type: config.TypeGroup,
			Group: &config.Group{Members: []string{fmt.Sprintf("npm-%03d", i), fmt.Sprintf("npm-%03d", i+100)}}}
		if _, err := s.Create(ctx, "alice", g); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		rs, err := s.List(ctx)
		if err != nil || len(rs) < 200 {
			b.Fatal(len(rs), err)
		}
	}
}
