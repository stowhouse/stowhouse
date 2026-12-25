package ui

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// SettingsPath shows the global settings of the effective configuration,
// read-only (ADR 0015, as amended): they are the configuration file's
// (ADR 0007).
const SettingsPath = "/ui/settings"

// settingsTab is one tab of the settings page and the top-level keys of
// the configuration file it shows.
type settingsTab struct {
	ID, Label string
	Sections  []string
}

// settingsTabs are the tabs in order. The first also takes every section
// no other tab names, so a section added to the schema later is shown.
var settingsTabs = []settingsTab{
	{ID: "general", Label: "General"},
	{ID: "identity", Label: "OIDC & identity", Sections: []string{"auth", "ui"}},
	{ID: "usage", Label: "Usage & export", Sections: []string{"usage", "access", "replication"}},
	{ID: "retention", Label: "Retention & GC", Sections: []string{"retention", "gc"}},
}

// settingsLinks are the pages that list what a counted setting counts.
var settingsLinks = map[string]string{
	"policy.rules":       PoliciesPath,
	"auth.federation":    FederationPath,
	"webhooks.endpoints": WebhooksPath,
}

type settingRow struct {
	Key, Source string
	// Text is the value as text; empty when Redacted or Unset.
	Text string
	// Redacted is whether the whole value is withheld; Partial, whether
	// a part of it (a URL's credentials or query) is.
	Redacted, Partial bool
	// Unset is whether the block or value is not configured.
	Unset bool
	// Link is the page that lists what the value counts, or "".
	Link string
}

type settingsGroup struct {
	Section string
	Rows    []settingRow
}

type settingsPage struct {
	Tabs   []settingsTab
	Tab    string
	Groups []settingsGroup
	// Takes is the state of replication.config, on its tab.
	Takes *configReplicationView
	// LogLevel is the level of the operational log, on the first tab.
	LogLevel *logLevelView
}

// configReplicationView is how taking over another installation's runtime
// configuration goes (ADR 0125).
type configReplicationView struct {
	SourceURL string
	// Found says whether a round has run; State is what it left.
	Found bool
	State meta.ConfigReplicationState
}

func (h *Handler) settingsRoutes() []route {
	return []route{{"GET " + SettingsPath, h.settings}, {"POST " + LogLevelPath, h.setLogLevel}}
}

// settingText renders a setting's value as the file would hold it. A
// list is in brackets with its strings quoted, so that an empty list
// reads "[]" rather than as unset and ["a, b"] differs from ["a", "b"].
func settingText(v any) string {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice {
		return fmt.Sprint(v)
	}
	parts := make([]string, rv.Len())
	for i := range parts {
		if e := rv.Index(i); e.Kind() == reflect.String {
			parts[i] = strconv.Quote(e.String())
		} else {
			parts[i] = fmt.Sprint(e.Interface())
		}
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func (h *Handler) settings(w http.ResponseWriter, r *http.Request, id session.Identity) {
	all, err := h.svc.Settings(id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := settingsPage{Tabs: settingsTabs, Tab: settingsTabs[0].ID}
	tabOf := map[string]string{}
	for _, t := range settingsTabs {
		if t.ID == r.URL.Query().Get("tab") {
			p.Tab = t.ID
		}
		for _, s := range t.Sections {
			tabOf[s] = t.ID
		}
	}
	for _, s := range all {
		tab, ok := tabOf[s.Section]
		if !ok {
			tab = settingsTabs[0].ID
		}
		if tab != p.Tab {
			continue
		}
		row := settingRow{Key: s.Key, Source: s.Source, Link: settingsLinks[s.Key]}
		switch {
		case s.Value == nil && s.Redacted:
			row.Redacted = true
		case s.Value == nil:
			row.Unset = true
		default:
			row.Text, row.Partial = settingText(s.Value), s.Redacted
			row.Unset = s.Value == ""
		}
		if n := len(p.Groups); n == 0 || p.Groups[n-1].Section != s.Section {
			p.Groups = append(p.Groups, settingsGroup{Section: s.Section})
		}
		g := &p.Groups[len(p.Groups)-1]
		g.Rows = append(g.Rows, row)
	}
	if p.Tab == settingsTabs[0].ID {
		p.LogLevel = h.logLevelView(id)
	}
	if p.Tab == tabOf["replication"] {
		p.Takes = h.configReplicationView(r.Context())
	}
	v := view{Title: "Global settings", Nav: "settings", ID: id, Page: p}
	switch r.URL.Query().Get("done") {
	case "set":
		v.Notice = "The log level was changed. Other replicas follow within 30 seconds."
	case "reset":
		v.Notice = "The log level override was removed. Other replicas follow within 30 seconds."
	}
	h.render(w, r, http.StatusOK, "settings.html", v)
}

// configReplicationView returns the state of replication.config, or nil
// without one or when it cannot be read.
func (h *Handler) configReplicationView(ctx context.Context) *configReplicationView {
	c := h.cfg.Replication.Config
	if c == nil || h.repl == nil {
		return nil
	}
	st, err := h.repl.GetConfigReplicationState(ctx)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		h.log.LogAttrs(ctx, slog.LevelWarn, "ui: reading the state of replicated configuration", slog.String("error", err.Error()))
		return nil
	}
	return &configReplicationView{SourceURL: c.SourceURL, Found: err == nil, State: st}
}
