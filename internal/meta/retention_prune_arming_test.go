package meta

import (
	"context"
	"errors"
	"testing"
	"time"
)

// testRetentionPruneArming checks PruneRetentionArming drops the arming of
// repositories no longer listed, so a block added back is armed anew.
func testRetentionPruneArming(t *testing.T, s Store) {
	ctx := context.Background()
	for _, repo := range []string{"kept", "dropped"} {
		if _, err := s.ArmRetention(ctx, repo, "h", t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PruneRetentionArming(ctx, []string{"kept"}); err != nil {
		t.Fatal(err)
	}
	later := t0.Add(time.Hour)
	if since, _ := s.ArmRetention(ctx, "kept", "h", later); !since.Equal(us(t0)) {
		t.Errorf("a listed repository lost its arming: %v", since)
	}
	if since, _ := s.ArmRetention(ctx, "dropped", "h", later); !since.Equal(us(later)) {
		t.Errorf("a pruned repository kept its arming: %v", since)
	}
	if err := s.PruneRetentionArming(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if since, _ := s.ArmRetention(ctx, "kept", "h", later); !since.Equal(us(later)) {
		t.Errorf("pruning everything kept an arming: %v", since)
	}
}

// testRetentionPruneArmingSuffix checks PruneRetentionArmingSuffix drops
// only the keys that end in the suffix and are not kept.
func testRetentionPruneArmingSuffix(t *testing.T, s Store) {
	ctx := context.Background()
	const suffix = "/cache-evict"
	keys := []string{"npm", "npm" + suffix, "pypi" + suffix, "100%" + suffix, "cache-evict", "x/cache-evict2"}
	for _, key := range keys {
		if _, err := s.ArmRetention(ctx, key, "h", t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PruneRetentionArmingSuffix(ctx, "", nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("an empty suffix = %v", err)
	}
	if err := s.PruneRetentionArmingSuffix(ctx, suffix, []string{"npm" + suffix}); err != nil {
		t.Fatal(err)
	}
	later := t0.Add(time.Hour)
	for key, kept := range map[string]bool{"npm": true, "npm" + suffix: true, "pypi" + suffix: false, "100%" + suffix: false,
		"cache-evict": true, "x/cache-evict2": true} {
		since, err := s.ArmRetention(ctx, key, "h", later)
		if err != nil {
			t.Fatal(err)
		}
		if since.Equal(us(t0)) != kept {
			t.Errorf("%s: armed since %v, want kept %v", key, since, kept)
		}
	}
	if err := s.PruneRetentionArmingSuffix(ctx, suffix, nil); err != nil {
		t.Fatal(err)
	}
	if since, _ := s.ArmRetention(ctx, "npm"+suffix, "h", later.Add(time.Hour)); since.Equal(us(t0)) {
		t.Error("pruning every key of the suffix kept one")
	}
	if since, _ := s.ArmRetention(ctx, "npm", "h", later); !since.Equal(us(t0)) {
		t.Error("pruning by suffix dropped a key without it")
	}
}
