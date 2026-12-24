package migrate

import (
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
)

// What becomes of a repository definition.
const (
	// ActionCreate: a runtime repository is created (or would be).
	ActionCreate = "create"
	// ActionExists: the target has a repository of the name, type and
	// format; it is used as it is.
	ActionExists = "exists"
	// ActionFile: the repository can only be defined in the configuration
	// file, by the operator.
	ActionFile = "file"
	// ActionSkip: the repository is not migrated.
	ActionSkip = "skip"
)

// RepoReport is what a run did, or a plan would do, with one repository of
// the source.
type RepoReport struct {
	Source SourceRepo
	// Target is the repository's name here, Format and Type what it is
	// here; Format is "" for a format there is none of.
	Target, Format, Type string
	Action               string
	// Reason says why for ActionFile and ActionSkip.
	Reason string
	// Notes are what the operator should know of or supply.
	Notes []string
	// Definition is the repository's definition for ActionCreate, and for
	// ActionFile where one can be written.
	Definition *config.Repository
	// Content counts the files of a hosted repository; nil when they were
	// not listed.
	Content *Counts
}

// Counts count the files of one repository, the images' manifests for oci.
type Counts struct {
	// Files and Bytes are what the source lists and the format stores.
	// Unsized are the files whose size it does not state.
	Files, Bytes, Unsized int64
	// Held are the files the target held already.
	Held int64
	// Planned are the files a plan would copy, and PlannedBytes their
	// stated size.
	Planned, PlannedBytes int64
	// Copied are the files applied in this run.
	Copied, CopiedBytes int64
	// Conflicts are files the target holds with other content, Refused
	// those its policy or quota refused, Failed those that could not be
	// read, checked or stored.
	Conflicts, Refused, Failed int64
	// Unsupported are files the format has no place for, and Generated
	// indexes, checksums and the like that are not copied because the
	// target makes its own.
	Unsupported, Generated int64
	// Tags are the npm dist-tags applied.
	Tags int64
}

// Item statuses of the detail stream.
const (
	StatusCopied      = "copied"
	StatusHeld        = "held"
	StatusPlanned     = "planned"
	StatusConflict    = "conflict"
	StatusRefused     = "refused"
	StatusFailed      = "failed"
	StatusUnsupported = "unsupported"
)

// Item is what happened to one file, tag or image.
type Item struct {
	Repo   string `json:"repo"`
	Path   string `json:"path"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// maxItems bounds the items a Report keeps; the detail stream has all.
const maxItems = 100

// Report is what a run did or a plan would do.
type Report struct {
	Product, Version string
	Applied          bool
	Repositories     []*RepoReport
	// Items are the first of the items that need attention: conflicts,
	// refusals, failures and unsupported files.
	Items []Item
	// MoreItems is how many more there were.
	MoreItems int64
}

// Incomplete reports whether something of a repository that is migrated
// did not arrive.
func (r *Report) Incomplete() bool {
	for _, rr := range r.Repositories {
		if c := rr.Content; c != nil && c.Conflicts+c.Refused+c.Failed > 0 {
			return true
		}
	}
	return false
}

// recorder counts items and passes them on. It is safe for concurrent use.
type recorder struct {
	mu     sync.Mutex
	rep    *Report
	detail func(Item) error
	err    error
}

// add records it for repo with size bytes.
func (r *recorder) add(c *Counts, it Item, size int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	size = max(size, 0)
	attention := true
	switch it.Status {
	case StatusCopied:
		c.Copied++
		c.CopiedBytes += size
		attention = false
	case StatusHeld:
		c.Held++
		attention = false
	case StatusPlanned:
		c.Planned++
		c.PlannedBytes += size
		attention = false
	case StatusConflict:
		c.Conflicts++
	case StatusRefused:
		c.Refused++
	case StatusFailed:
		c.Failed++
	case StatusUnsupported:
		c.Unsupported++
	}
	if attention {
		if len(r.rep.Items) < maxItems {
			r.rep.Items = append(r.rep.Items, it)
		} else {
			r.rep.MoreItems++
		}
	}
	if r.detail != nil && r.err == nil {
		r.err = r.detail(it)
	}
}

// listed counts a file the source lists.
func (r *recorder) listed(c *Counts, size int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c.Files++
	if size < 0 {
		c.Unsized++
		return
	}
	c.Bytes += size
}

func (r *recorder) generated(c *Counts) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c.Generated++
}

// failure is the first error of the detail stream.
func (r *recorder) failure() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}
