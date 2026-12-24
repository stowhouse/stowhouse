package ui

import (
	"fmt"
	"html/template"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// funcs are the template functions. Each returns plain text, which
// html/template escapes like any other value.
var funcs = template.FuncMap{
	"when":      when,
	"iso":       iso,
	"ago":       ago,
	"duration":  durationText,
	"lifetime":  lifetimeText,
	"size":      size,
	"digest":    shortDigest,
	"downloads": newDownloads,
	"folder":    newFolderData,
	"properties": func(p *propertyPanel, csrfField, csrf string) propertiesView {
		return propertiesView{p, csrfField, csrf}
	},
	"title": titleCase,
	"join":  strings.Join,
	"risk":  riskText,
	// vexstatus is a VEX status in words: "not affected".
	"vexstatus": func(s string) string { return strings.ReplaceAll(s, "_", " ") },
	"rulescope": ruleScopeText,
	"rulestages": func(r config.Rule) string {
		return strings.Join(slices.DeleteFunc(slices.Clone(config.RuleStages), func(s string) bool { return !r.JudgesAt(s) }), ", ")
	},
	"has":   slices.Contains[[]string],
	"field": newField,
	"anon":  newAnonField,
	// pathseg escapes one URL path segment, "/" included (a scoped npm
	// name), for a link to an API route.
	"pathseg": url.PathEscape,
}

// maxScopePackages is how many package patterns of a rule a table names.
const maxScopePackages = 3

// ruleScopeText is what a rule is narrowed to (ADR 0113), for a table: "only
// at promote, only for acme-*", or "".
func ruleScopeText(r config.Rule) string {
	var parts []string
	if len(r.Stages) > 0 {
		parts = append(parts, "only at "+strings.Join(r.Stages, " and "))
	}
	if ps := r.Packages; len(ps) > maxScopePackages {
		parts = append(parts, fmt.Sprintf("only for %s and %d more patterns", strings.Join(ps[:maxScopePackages], ", "), len(ps)-maxScopePackages))
	} else if len(ps) > 0 {
		parts = append(parts, "only for "+strings.Join(ps, ", "))
	}
	return strings.Join(parts, ", ")
}

// riskText is what a finding is judged by besides its severity (ADR 0099):
// "CVSS 9.8 (v3.1), EPSS 0.94", or "". Its KEV entry is a badge.
func riskText(f meta.ScanFinding, e api.Exploit) string {
	var parts []string
	if f.CVSS != nil {
		parts = append(parts, fmt.Sprintf("CVSS %.1f (v%s)", f.CVSS.Score, f.CVSS.Version))
	}
	if e.HasEPSS {
		parts = append(parts, "EPSS "+strconv.FormatFloat(e.EPSS, 'f', -1, 64))
	}
	return strings.Join(parts, ", ")
}

// fieldView is one text field of a form, for the "field" template.
type fieldView struct {
	Key, Label, Value, Hint, Error string
}

// newField builds a fieldView, taking the field's error from errs.
func newField(key, label, value, hint string, errs map[string]string) fieldView {
	return fieldView{Key: key, Label: label, Value: value, Hint: hint, Error: errs[key]}
}

// when formats t for a table cell in UTC, or "never" for the zero time.
func when(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// iso formats t for a <time datetime> attribute.
func iso(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// ago says how long before now t was, coarsely ("4m ago"), or "never".
func ago(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm ago", int(d/time.Hour), int(d%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
	}
}

// downloadsView is a version's or file's download count, for the
// "downloads" template. Text is empty where downloads are not counted.
type downloadsView struct{ Text, Title string }

// newDownloads says how often a version or file was downloaded and when
// last (ADR 0081). One stored before counting began says since when its
// downloads were counted, so that a low count is not read as its history.
func newDownloads(now time.Time, c *api.DownloadCount) downloadsView {
	if c == nil {
		return downloadsView{}
	}
	text := "no downloads"
	switch {
	case c.Count == 1:
		text = "1 download"
	case c.Count > 1:
		text = strconv.FormatInt(c.Count, 10) + " downloads"
	}
	if !c.Whole {
		text += " since " + c.Since.UTC().Format(time.DateOnly)
	} else if c.Count == 0 {
		text += " yet"
	}
	title := "counted since " + when(c.Since)
	if c.Count > 0 {
		text += ", last " + ago(now, c.Last)
		title = "last " + when(c.Last) + ", " + title
	}
	return downloadsView{text, title}
}

// durationText formats a configuration or standard duration as it would
// be written in the file.
func durationText(d any) string {
	switch v := d.(type) {
	case config.Duration:
		return shortDuration(v.Std())
	case time.Duration:
		return shortDuration(v)
	}
	return fmt.Sprint(d)
}

// size formats a byte count in binary units.
func size(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

// shortDigest shortens "sha256:<64 hex>" to its algorithm and first 12
// hex digits; the full digest goes in a title attribute.
func shortDigest(d fmt.Stringer) string {
	s := d.String()
	alg, hex, ok := strings.Cut(s, ":")
	if !ok || len(hex) <= 12 {
		return s
	}
	return alg + ":" + hex[:12] + "…"
}

// titleCase capitalises the first letter of an ASCII word.
func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// anonView is the anonymous read choice of a repository form, for the
// "anon" template.
type anonView struct {
	// Value is the submitted choice, Global auth.anonymous_read and Group
	// whether the form is a group's.
	Value         string
	Global, Group bool
	Error         string
}

func newAnonField(value string, global, group bool, errs map[string]string) anonView {
	return anonView{Value: value, Global: global, Group: group, Error: errs["anonymous_read"]}
}
