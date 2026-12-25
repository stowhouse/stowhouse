package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// BuildArtifact names what a build published: a version, or with Path a
// file of a generic repository, by SHA256 if given.
type BuildArtifact struct {
	Repository string `json:"repository"`
	Package    string `json:"package,omitempty"`
	Version    string `json:"version,omitempty"`
	Path       string `json:"path,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Module     string `json:"module,omitempty"`
}

// BuildDependency is one thing a build used.
type BuildDependency struct {
	Module     string `json:"module,omitempty"`
	Repository string `json:"repository,omitempty"`
	Package    string `json:"package"`
	Version    string `json:"version,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

// BuildVCS is where a build's source is.
type BuildVCS struct {
	URL    string `json:"url,omitempty"`
	Branch string `json:"branch,omitempty"`
}

// BuildAgent is the CI system of a build.
type BuildAgent struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// BuildIssue is a ticket a build resolves.
type BuildIssue struct {
	Key     string `json:"key,omitempty"`
	URL     string `json:"url,omitempty"`
	Summary string `json:"summary,omitempty"`
}

// BuildDocument is what records a build (ADR 0112, 0145).
type BuildDocument struct {
	StartedAt    *time.Time        `json:"started_at,omitempty"`
	FinishedAt   *time.Time        `json:"finished_at,omitempty"`
	URL          string            `json:"url,omitempty"`
	Revision     string            `json:"revision,omitempty"`
	VCS          *BuildVCS         `json:"vcs,omitempty"`
	Agent        *BuildAgent       `json:"agent,omitempty"`
	Environment  map[string]string `json:"environment,omitempty"`
	Issues       []BuildIssue      `json:"issues,omitempty"`
	Artifacts    []BuildArtifact   `json:"artifacts"`
	Dependencies []BuildDependency `json:"dependencies,omitempty"`
}

// BuildRecorded is an artifact of a build as the server shows it.
type BuildRecorded struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	Package    string `json:"package,omitempty"`
	Version    string `json:"version,omitempty"`
	Tag        string `json:"tag,omitempty"`
	Path       string `json:"path,omitempty"`
	State      string `json:"state,omitempty"`
	Module     string `json:"module,omitempty"`
	Files      []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"files,omitempty"`
}

// Build is a build record as the server shows it to the caller.
type Build struct {
	Name               string            `json:"name"`
	Number             string            `json:"number"`
	StartedAt          *time.Time        `json:"started_at,omitempty"`
	FinishedAt         *time.Time        `json:"finished_at,omitempty"`
	DurationSeconds    *float64          `json:"duration_seconds,omitempty"`
	URL                string            `json:"url,omitempty"`
	Revision           string            `json:"revision,omitempty"`
	RecordedAt         time.Time         `json:"recorded_at"`
	RecordedBy         string            `json:"recorded_by,omitempty"`
	VCS                *BuildVCS         `json:"vcs,omitempty"`
	Agent              *BuildAgent       `json:"agent,omitempty"`
	Environment        map[string]string `json:"environment,omitempty"`
	Issues             []BuildIssue      `json:"issues,omitempty"`
	Artifacts          []BuildRecorded   `json:"artifacts"`
	Hidden             int               `json:"hidden_artifacts,omitempty"`
	Dependencies       []BuildDependency `json:"dependencies,omitempty"`
	HiddenDependencies int               `json:"hidden_dependencies,omitempty"`
}

// BuildDiff is what differs between two builds of a name.
type BuildDiff struct {
	Name string `json:"name"`
	From struct {
		Number   string `json:"number"`
		Revision string `json:"revision,omitempty"`
		Hidden   int    `json:"hidden_artifacts,omitempty"`
	} `json:"from"`
	To struct {
		Number   string `json:"number"`
		Revision string `json:"revision,omitempty"`
		Hidden   int    `json:"hidden_artifacts,omitempty"`
	} `json:"to"`
	Added   []BuildRecorded `json:"added"`
	Removed []BuildRecorded `json:"removed"`
	Changed []struct {
		From BuildRecorded `json:"from"`
		To   BuildRecorded `json:"to"`
	} `json:"changed"`
	Unchanged    int `json:"unchanged"`
	Dependencies struct {
		Added   []BuildDependency `json:"added"`
		Removed []BuildDependency `json:"removed"`
		Changed []struct {
			From BuildDependency `json:"from"`
			To   BuildDependency `json:"to"`
		} `json:"changed"`
		Unchanged int `json:"unchanged"`
	} `json:"dependencies"`
}

func buildPath(name, number string) string {
	return "/api/v1/builds/" + url.PathEscape(name) + "/" + url.PathEscape(number)
}

// RecordBuild records a build, or returns the one there is with the same
// contents; created says which.
func (c *Client) RecordBuild(ctx context.Context, name, number string, d BuildDocument) (b Build, err error) {
	err = c.Do(ctx, Call{Method: http.MethodPut, Path: buildPath(name, number), Repeat: true, MaxBytes: maxPage, Body: d}, &b)
	return b, err
}

// Build returns a build record.
func (c *Client) Build(ctx context.Context, name, number string) (b Build, err error) {
	err = c.Do(ctx, Call{Method: http.MethodGet, Path: buildPath(name, number), MaxBytes: maxPage}, &b)
	return b, err
}

// DiffBuilds compares the builds from and to of name.
func (c *Client) DiffBuilds(ctx context.Context, name, from, to string) (d BuildDiff, err error) {
	err = c.Do(ctx, Call{Method: http.MethodGet, Path: buildPath(name, to) + "/diff", Query: url.Values{"from": {from}}, MaxBytes: maxPage}, &d)
	return d, err
}

// PromoteBuild promotes every version and file of a build, or none. It is
// sent once; sending it again is safe. With an error the outcome says what
// stands in the way of each version, when the server got that far.
func (c *Client) PromoteBuild(ctx context.Context, name, number string, routes []ReleaseRoute) (ReleasePromoted, error) {
	var out ReleasePromoted
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: buildPath(name, number) + "/promotions", MaxBytes: maxPage, FailureToo: true,
		Body: map[string][]ReleaseRoute{"promotions": routes}}, &out)
	return out, err
}
