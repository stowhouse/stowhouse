package config

import "time"

// Trash configures the trash can (ADR 0137): a delete in a hosted
// repository it is on for keeps what it removed, restorable, until
// Retention has passed. The block is read from the file only and applied
// on restart. It is validated whether or not Enabled is set, because a
// repository may turn the trash on for itself.
type Trash struct {
	// Enabled turns the trash on for every hosted repository that does
	// not say otherwise in its own trash block. Off by default: a delete
	// is then final, as it was before the trash existed.
	Enabled bool `yaml:"enabled"`
	// Retention is how long a deleted version or file stays in the trash
	// before the purge job deletes it for good; at least MinTrashRetention.
	// It is fixed for an entry when it is made: changing it later affects
	// only later deletes. Default 14d.
	Retention Duration `yaml:"retention"`
	// PurgeInterval is the time between runs of the job that purges
	// expired entries; at least 1m. Default 1h.
	PurgeInterval Duration `yaml:"purge_interval"`
}

// RepositoryTrash is a hosted repository's trash block: it overrides the
// installation's trash block for this repository.
type RepositoryTrash struct {
	// Enabled turns the trash on or off for the repository. Unset (nil)
	// inherits trash.enabled.
	Enabled *bool `yaml:"enabled,omitempty"`
	// Retention is how long the repository's entries stay; at least
	// MinTrashRetention. Unset (0) inherits trash.retention.
	Retention Duration `yaml:"retention,omitempty"`
}

const (
	// MinTrashRetention is the shortest trash retention.
	MinTrashRetention = time.Hour
	// MaxTrashRetention is the longest: an entry keeps its blobs from
	// garbage collection for as long, outside every quota.
	MaxTrashRetention = 3650 * 24 * time.Hour

	defaultTrashRetention = 14 * 24 * time.Hour
	defaultTrashPurge     = time.Hour
	minTrashPurge         = time.Minute
)

func defaultTrash() Trash {
	return Trash{Retention: Duration(defaultTrashRetention), PurgeInterval: Duration(defaultTrashPurge)}
}

// DefaultTrash returns the trash block's defaults, as a configuration
// file that omits the block has them.
func DefaultTrash() Trash { return defaultTrash() }

// TrashCovers reports whether the trash can hold what is deleted from
// repo: a hosted repository of any format but oci that is no replication
// target. A proxy's cache fills again from its upstream, a group holds
// nothing, a replication target only mirrors its source's deletes, and an
// image's manifests, tags and blob links are not covered (ADR 0137).
func TrashCovers(repo Repository) bool {
	return repo.Type == TypeHosted && repo.Format != FormatOCI && repo.Replication == nil
}

// TrashFor returns how long a delete in repo keeps what it removed in the
// trash, and whether it does at all: repo's own trash block where it
// speaks, otherwise the installation's, and never for a repository
// TrashCovers excludes.
func (c *Config) TrashFor(repo Repository) (time.Duration, bool) {
	on, keep := c.Trash.Enabled, c.Trash.Retention.Std()
	if t := repo.Trash; t != nil {
		if t.Enabled != nil {
			on = *t.Enabled
		}
		if t.Retention > 0 {
			keep = t.Retention.Std()
		}
	}
	if !on || keep <= 0 || !TrashCovers(repo) {
		return 0, false
	}
	return keep, true
}

// trash validates the installation's trash block.
func (v *validator) trash(t *Trash) {
	v.trashRetention("trash.retention", t.Retention)
	v.gcAtLeast("trash.purge_interval", t.PurgeInterval, minTrashPurge)
}

func (v *validator) trashRetention(path string, d Duration) {
	switch {
	case d.Std() < MinTrashRetention:
		v.add(path, "must be at least %s, got %s", Duration(MinTrashRetention), d)
	case d.Std() > MaxTrashRetention:
		v.add(path, "must be at most %s, got %s", Duration(MaxTrashRetention), d)
	}
}

// repositoryTrash validates r's trash block at path.
func (v *validator) repositoryTrash(path string, r *Repository) {
	t := r.Trash
	if t == nil {
		return
	}
	if t.Retention != 0 {
		v.trashRetention(path+".trash.retention", t.Retention)
	}
	if t.Enabled == nil || !*t.Enabled {
		return
	}
	switch {
	case r.Type != TypeHosted:
		v.add(path+".trash.enabled", "set only when type is %s: a proxy's cache fills again from its upstream, and a group holds nothing", TypeHosted)
	case r.Format == FormatOCI:
		v.add(path+".trash.enabled", "the trash does not cover format %s yet: a deleted manifest or tag is final", FormatOCI)
	case r.Replication != nil:
		v.add(path+".trash.enabled", "not with a replication block: a replication target mirrors its source's deletes")
	}
}
